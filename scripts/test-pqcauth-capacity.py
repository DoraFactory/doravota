#!/usr/bin/env python3
"""Offline regression tests for the capacity observer; no network/node claims."""
from concurrent.futures import Future
import copy
from functools import partial
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error

spec = importlib.util.spec_from_file_location("capacity", Path(__file__).with_name("rehearse-pqcauth-capacity.py"))
capacity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capacity)


class Clock:
    def __init__(self):
        self.value = 0.0
        self.sleeps = []

    def now(self):
        return self.value

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.value += seconds


def missing(height=18, status=500, data=None):
    if data is None:
        data = f"could not find results for height #{height}"
    body = json.dumps({"jsonrpc": "2.0", "error": {"code": -32603, "message": "Internal error", "data": data}}).encode()
    return urllib.error.HTTPError("http://127.0.0.1/block_results", status, "error", {}, io.BytesIO(body))


class Node:
    def __init__(self, directory, replies, count=1):
        self.evidence = Path(directory)
        self.processes = {}
        self.replies = list(replies)
        self.calls = []
        self.block = {"header": {"height": "18"}, "data": {"txs": ["synthetic"] * count or None}}

    def rpc(self, path, node=0, timeout=5):
        self.calls.append((path, timeout))
        if path == "status":
            return {"sync_info": {"latest_block_height": "18"}}
        if path.startswith("block?"):
            return {"block": self.block}
        response = self.replies.pop(0)
        if isinstance(response, Exception):
            raise response
        if callable(response):
            return response()
        return response

    def save(self, name, value):
        (self.evidence / (name + ".json")).write_text(json.dumps(value))


class CapacityObserverTests(unittest.TestCase):
    def fixture(self, *payloads):
        rows = []
        for raw in payloads:
            encoded = capacity.base64.b64encode(raw).decode()
            rows.append({"tx": encoded, "hash": capacity.tx_hash(encoded), "bytes": len(raw)})
        Path(self.tmp.name, "load-txs.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
        return rows

    def test_block_time_rfc3339nano(self):
        for stamp, epoch in (
            ("2026-12-05T08:07:00.123456789Z", 1796458020.123456789),
            ("1970-01-01T00:00:00.000000008Z", 8e-9),
            ("1970-01-01T01:00:00.1+01:00", 0.1),
            ("1969-12-31T23:00:00.12-01:00", 0.12),
            ("1969-12-31T23:59:59.999999Z", -1e-6),
            ("1970-01-01T00:00:00Z", 0),
        ):
            with self.subTest(stamp=stamp):
                self.assertEqual(capacity.block_time({"header": {"time": stamp}}), epoch)
        for width in range(1, 10):
            fraction = "123456789"[:width]
            stamp = f"1970-01-01T00:00:00.{fraction}Z"
            with self.subTest(width=width):
                self.assertEqual(capacity.block_time({"header": {"time": stamp}}), float("0." + fraction))

    def test_live_tracks_confirmations_and_rss_during_slow_admission(self):
        tx, = self.fixture(b"slow callback")
        r = Node(self.tmp.name, [])
        r.base = 28657
        issued = capacity.threading.Event()
        observed = capacity.threading.Event()
        captured_rss = capacity.threading.Event()

        def sample(node):
            value = 800 if issued.is_set() and not captured_rss.is_set() else 100
            if value == 800:
                captured_rss.set()
            return {"sample_monotonic": capacity.time.monotonic(), "total_bytes": value}

        def reply(request, timeout):
            self.assertEqual(json.loads(request.data)["params"]["tx"], tx["tx"])
            issued.set()
            self.assertTrue(observed.wait(5), "observer did not finish during broadcast")
            self.assertTrue(captured_rss.wait(5), "RSS not sampled during broadcast")
            return io.BytesIO(json.dumps({"result": {"code": 0, "hash": tx["hash"]}}).encode())

        def rpc(path, timeout):
            if path == "status":
                return {"sync_info": {"latest_block_height": 18 if issued.is_set() else 17}}
            if path == "block?height=18":
                return {"block": {"header": {"height": 18, "time": "2000-01-01T00:00:00Z"},
                                  "data": {"txs": [tx["tx"]]}}}
            self.assertEqual(path, "block_results?height=18")
            return self.receipt

        r.rpc = rpc
        def save(name, value):
            if name == "loaded-blocks":
                observed.set()
        r.save = save
        args = SimpleNamespace(target_tps=100, count=1, signers=3, timeout=5)
        result = {}
        with patch.object(capacity, "rss_sample", side_effect=sample), \
             patch.object(capacity.urllib.request, "urlopen", side_effect=reply) as send:
            blocks, count, peak = capacity.measure_load(r, args, None, 17, result)
        send.assert_called_once()
        self.assertEqual((count, peak), (1, 800))
        self.assertEqual(blocks[0]["timestamp"], 946684800)
        admit = json.loads((r.evidence / "admission.jsonl").read_text())
        confirmed = json.loads((r.evidence / "confirmations.jsonl").read_text())
        self.assertEqual(admit["hash"], confirmed["hash"])
        start, end = admit["broadcast_start_monotonic"], admit["broadcast_response_monotonic"]
        when = confirmed["confirmation_observed_monotonic"]
        self.assertEqual(confirmed["broadcast_start_monotonic"], start)
        self.assertEqual(confirmed["confirmation_latency_seconds"], when - start)
        self.assertLess(start, when)
        self.assertLess(when, end)
        self.assertEqual(result["confirmed_tps_over_observed_run"], 1 / (when - start))
        self.assertEqual(result["broadcast_tps"], 1 / (end - start))
        self.assertEqual(result["drain_seconds"], 0)
        self.assertIn("before first live broadcast", result["rss_sample_window"])

    def test_drain_deadline_is_anchored_to_broadcast_completion(self):
        tx, = self.fixture(b"late confirmation")
        args = SimpleNamespace(count=1, signers=2, timeout=1)
        for confirms in (True, False):
            with self.subTest(confirms=confirms):
                clock = Clock()
                clock.value = 10
                sender, rss = Future(), Future()
                starts = capacity.SimpleQueue()
                starts.put((tx["hash"], 9))
                node = Node(self.tmp.name, [self.receipt])
                node.block["data"]["txs"] = [tx["tx"]]
                node.block["header"]["time"] = "2000-01-01T00:00:00Z"
                rpc = node.rpc
                poll_timeouts = []

                def poll(path, timeout):
                    if path != "status":
                        return rpc(path, timeout=timeout)
                    self.assertLess(clock.now(), 11, "poll issued beyond the fixed drain deadline")
                    if not sender.done():
                        # The observer only learns of this completion on the next poll.
                        sender.set_result(({tx["hash"]: (9, 10)}, clock.now()))
                    poll_timeouts.append(timeout)
                    height = 18 if confirms and clock.now() == 10.75 else 17
                    return {"sync_info": {"latest_block_height": height}}

                node.rpc = poll
                read = partial(capacity.read_finalized_block, now=clock.now, sleep=clock.sleep)
                with patch.object(capacity, "time", monotonic=clock.now, sleep=clock.sleep), \
                     patch.object(capacity, "read_finalized_block", read):
                    if confirms:
                        _, seen = capacity.observe_blocks(node, args, 17, sender, rss, None, starts)
                        self.assertEqual(seen, {tx["hash"]: 10.75})
                        self.assertEqual(node.calls, [("block?height=18", .25), ("block_results?height=18", .25)])
                    else:
                        with self.assertRaisesRegex(TimeoutError, "observed 0/1 confirmed before drain deadline"):
                            capacity.observe_blocks(node, args, 17, sender, rss, None, starts)
                        self.assertEqual(clock.now(), 11)
                self.assertEqual(poll_timeouts, [1, .75, .5, .25])

    def test_live_worker_failure_stops_peer_before_pool_exit(self):
        args = SimpleNamespace(target_tps=100, count=1, timeout=1)
        for failed in ("rss", "sender"):
            with self.subTest(failed=failed):
                rss, sender = Future(), Future()
                error = OSError(f"{failed} failed")
                (rss if failed == "rss" else sender).set_exception(error)
                node = Node(self.tmp.name, [])
                node.rpc = Mock(side_effect=AssertionError("polled after worker failure"))
                with patch.object(capacity, "ThreadPoolExecutor") as executor, \
                     patch.object(capacity, "rss_sample", return_value={"total_bytes": 100}):
                    manager = executor.return_value
                    pool = manager.__enter__.return_value
                    pool.submit.side_effect = [rss, sender]

                    def check_shutdown(exc_type, exc, tb):
                        self.assertIs(exc, error)
                        sampler, broadcaster = pool.submit.call_args_list
                        stop = sampler.args[2]
                        self.assertIs(sampler.args[0], capacity.track_rss)
                        self.assertIs(broadcaster.args[0], capacity.broadcast)
                        self.assertIs(broadcaster.args[5], stop)
                        self.assertTrue(stop.is_set(), "peer must be signaled before the executor joins it")
                        return False

                    manager.__exit__.side_effect = check_shutdown
                    with self.assertRaises(OSError) as caught:
                        capacity.measure_load(node, args, None, 17, {})
                    self.assertIs(caught.exception, error)
                    manager.__exit__.assert_called_once()
                    node.rpc.assert_not_called()

    def test_observed_run_joins_out_of_order_hashes_and_drops_trailing_work(self):
        admissions = {"a": (10, 11), "b": (12, 14), "c": (16, 17)}
        stats = capacity.observed_metrics(admissions, {"c": 21, "a": 13, "b": 23})
        self.assertEqual(stats["confirmed_tps_over_observed_run"], 3 / 13)
        self.assertEqual(stats["confirmation_latency_p95_seconds"], 11)
        self.assertEqual(stats["drain_seconds"], 6)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            capacity.observed_metrics(admissions, {"c": 21, "a": 13, "d": 23})
        with self.assertRaisesRegex(ValueError, "before transaction broadcast"):
            capacity.observed_metrics(admissions, {"c": 15, "a": 13, "b": 23})

    def test_confirmation_percentiles_use_individual_hash_latencies(self):
        admissions = {i: (100 + i, 101 + i) for i in range(1, 101)}
        confirmed = {i: 100 + 2 * i for i in reversed(range(1, 101))}
        stats = capacity.observed_metrics(admissions, confirmed)
        for percentile in (50, 95, 99):
            self.assertEqual(stats[f"confirmation_latency_p{percentile}_seconds"], percentile)

    def test_broadcast_rejection_transport_failure_and_duplicate_never_resubmit(self):
        r = Node(self.tmp.name, [])
        r.base = 28657
        cases = [(OSError("lost response"), OSError, "lost response"),
                 ({"error": "unavailable"}, ValueError, "RPC failed"),
                 ({"result": {"code": 7}}, ValueError, "CheckTx rejected"),
                 ({"result": {"code": 0, "hash": "wrong"}}, ValueError, "hash mismatch")]
        for reply, error, message in cases:
            tx, = self.fixture(b"once")
            with self.subTest(message=message), patch.object(capacity.urllib.request, "urlopen") as send:
                if isinstance(reply, Exception):
                    send.side_effect = reply
                else:
                    send.return_value = io.BytesIO(json.dumps(reply).encode())
                with self.assertRaisesRegex(error, message):
                    capacity.broadcast(r, 1, 100, False, capacity.threading.Event(), capacity.SimpleQueue())
                send.assert_called_once()
                record = json.loads((r.evidence / "admission.jsonl").read_text())
                self.assertEqual(record["hash"], tx["hash"])
                self.assertIn(message, record["error"])
                self.assertGreaterEqual(record["error_monotonic"], record["broadcast_start_monotonic"])
        tx, _ = self.fixture(b"once", b"once")
        reply = io.BytesIO(json.dumps({"result": {"code": 0, "hash": tx["hash"]}}).encode())
        with patch.object(capacity.urllib.request, "urlopen", return_value=reply) as send:
            with self.assertRaisesRegex(ValueError, "duplicate fixture"):
                capacity.broadcast(r, 2, None, False, capacity.threading.Event(), capacity.SimpleQueue())
            send.assert_called_once()

    def test_prefill_still_submits_same_order_once_to_each_requested_pool(self):
        r = Node(self.tmp.name, [])
        r.base = 28657
        rows = self.fixture(b"first", b"second")
        calls = []
        def reply(request, timeout):
            encoded = json.loads(request.data)["params"]["tx"]
            calls.append((request.full_url, encoded))
            return io.BytesIO(json.dumps({"result": {"code": 0, "hash": capacity.tx_hash(encoded)}}).encode())
        for all_pools in (True, False):
            with self.subTest(all_pools=all_pools), patch.object(capacity.urllib.request, "urlopen", side_effect=reply):
                calls.clear()
                records, _ = capacity.broadcast(r, 2, None, all_pools, capacity.threading.Event(), capacity.SimpleQueue())
                self.assertEqual(list(records), [row["hash"] for row in rows])
                self.assertEqual(calls, [(f"http://127.0.0.1:{28657 + 100*i}/", row["tx"])
                                         for row in rows for i in range(4 if all_pools else 1)])

    def test_prefill_samples_rss_after_quorum_release(self):
        for all_pools in (True, False):
            with self.subTest(all_pools=all_pools):
                tx, = self.fixture(b"offline")
                r = Node(self.tmp.name, [self.receipt])
                r.base = 28657
                r.block["header"]["time"] = "2000-01-01T00:00:00Z"
                r.block["data"]["txs"] = [tx["tx"]]
                gate = Mock()
                rpc = r.rpc
                r.rpc = lambda path, timeout=5: {"n_txs": "1"} if path == "num_unconfirmed_txs" else rpc(path, timeout=timeout)
                r.start = Mock()
                def sample(node):
                    if all_pools:
                        gate.resume.assert_called_once()
                        r.start.assert_not_called()
                    else:
                        self.assertEqual([call.args for call in r.start.call_args_list], [(1,), (2,), (3,)])
                    return {"sample_monotonic": capacity.time.monotonic(), "total_bytes": 100}

                def reply(request, timeout):
                    return io.BytesIO(json.dumps({"result": {"code": 0, "hash": tx["hash"]}}).encode())
                args = SimpleNamespace(target_tps=None, all_validator_pools=all_pools, count=1, signers=3, timeout=5)
                result = {}
                with patch.object(capacity, "rss_sample", side_effect=sample), \
                     patch.object(capacity, "verify_isolated_pools", return_value=[]) as verify, \
                     patch.object(capacity.urllib.request, "urlopen", side_effect=reply):
                    _, count, peak = capacity.measure_load(r, args, gate, 17, result)
                self.assertEqual((count, peak), (1, 100))
                self.assertEqual(verify.call_count, int(all_pools))
                self.assertIn("after offline prefill and quorum release", result["rss_sample_window"])
                self.assertNotIn("confirmed_tps_over_observed_run", result)

    def test_gate_pause_disconnects_flows_and_resume_reenables_acceptance(self):
        gate = object.__new__(capacity.LoopbackGate)
        gate.lock = capacity.threading.Lock()
        gate.enabled = True
        flow = (Mock(), Mock())
        gate.flows = {flow}
        gate.pause()
        self.assertFalse(gate.enabled)
        for sock in flow:
            sock.shutdown.assert_called_once_with(capacity.socket.SHUT_RDWR)
            sock.close.assert_called_once()
        gate.resume()
        self.assertTrue(gate.enabled)

    def test_isolated_prefill_checks_every_pool(self):
        r = Mock()
        def reply(path, node):
            return {"status": {"sync_info": {"latest_block_height": "50"}},
                    "net_info": {"n_peers": "0"}, "num_unconfirmed_txs": {"n_txs": "5000"}}[path]
        r.rpc.side_effect = reply
        self.assertEqual(len(capacity.verify_isolated_pools(r, 50, 5000)), 4)
        self.assertEqual(r.rpc.call_count, 12)
        for path, value in [("status", {"sync_info": {"latest_block_height": "51"}}),
                            ("net_info", {"n_peers": "1"}),
                            ("num_unconfirmed_txs", {"n_txs": "4999"})]:
            with self.subTest(path=path):
                r.rpc.side_effect = lambda p, n: value if p == path and n == 3 else reply(p, n)
                with self.assertRaises(ValueError):
                    capacity.verify_isolated_pools(r, 50, 5000)

    def test_forwarding_is_opt_in_loopback_only_and_no_unsafe_rpc(self):
        with tempfile.TemporaryDirectory() as directory:
            r = object.__new__(capacity.lifecycle.Rehearsal)
            r.ids = ["test" + str(i) for i in range(4)]
            r.evidence = r.root = Path(directory)
            r.binary = Path("/synthetic/dorad")
            r.base, r.epoch = 28657, 0
            r.logs, r.processes, r.env = [], {}, {}
            try:
                with patch.object(capacity.lifecycle.subprocess, "Popen") as popen:
                    r.start(0)
                    regular = popen.call_args.args[0]
                    self.assertNotIn("--rpc.unsafe=true", regular)
                    self.assertTrue(regular[regular.index("--p2p.persistent_peers") + 1])
                    r.start(0, peer_ports=[29656, 29756, 29856, 29956])
                    isolated = popen.call_args.args[0]
                    self.assertNotIn("--rpc.unsafe=true", isolated)
                    self.assertIn("--p2p.pex=false", isolated)
                    self.assertEqual(isolated[isolated.index("--p2p.persistent_peers") + 1],
                                     "test1@127.0.0.1:29756,test2@127.0.0.1:29856,test3@127.0.0.1:29956")
                    self.assertEqual(isolated[isolated.index("--rpc.laddr") + 1], "tcp://127.0.0.1:28657")
            finally:
                for log in r.logs:
                    log.close()

    def test_hybrid_genesis_installs_only_fixture_owner_keys(self):
        owners = [f"owner{i}" for i in range(7)]
        keys = {owner: {"@type": "/cosmos.crypto.secp256k1.PubKey", "key": owner} for owner in owners}
        generated = {"addresses": owners, "account_public_keys": keys}
        accounts = [{"@type": "/cosmos.auth.v1beta1.BaseAccount", "address": owner,
                     "pub_key": None, "sequence": "0"} for owner in owners + ["untouched"]]
        genesis = {"app_state": {"auth": {"accounts": accounts}}}
        capacity.install_hybrid_public_keys(genesis, generated)
        for account in accounts[:7]:
            self.assertEqual(account["pub_key"], keys[account["address"]])
            self.assertEqual(account["sequence"], "0")
        self.assertIsNone(accounts[-1]["pub_key"])
        with self.assertRaises(ValueError):
            capacity.install_hybrid_public_keys(genesis, generated)

    def test_hybrid_genesis_rejects_missing_or_wrong_fixture_keys(self):
        owners = [f"owner{i}" for i in range(7)]
        keys = {owner: {"@type": "/cosmos.crypto.secp256k1.PubKey", "key": owner} for owner in owners}
        generated = {"addresses": owners, "account_public_keys": keys}
        empty = {"app_state": {"auth": {"accounts": []}}}
        with self.assertRaises(ValueError):
            capacity.install_hybrid_public_keys(empty, generated)
        missing = copy.deepcopy(generated)
        missing["account_public_keys"].pop(owners[0])
        with self.assertRaises(ValueError):
            capacity.install_hybrid_public_keys(empty, missing)
        wrong = {"app_state": {"auth": {"accounts": [
            {"@type": "/unsupported.Account", "address": owners[0], "pub_key": None}]}}}
        with self.assertRaises(ValueError):
            capacity.install_hybrid_public_keys(wrong, generated)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()
        self.receipt = {"height": "18", "txs_results": [{"code": 0, "gas_used": "123"}]}

    def read(self, node, deadline=2):
        return capacity.read_finalized_block(node, 18, deadline, now=self.clock.now, sleep=self.clock.sleep)

    def test_missing_results_retry_same_height_then_advance_cursor(self):
        node = Node(self.tmp.name, [missing(), missing(), self.receipt])
        scanned = 17
        def sleep(seconds):
            self.assertEqual(scanned, 17)
            self.clock.sleep(seconds)
        block, receipt = capacity.read_finalized_block(node, scanned + 1, 2, now=self.clock.now, sleep=sleep)
        scanned += 1
        self.assertEqual(scanned, 18)
        self.assertEqual(receipt, self.receipt)
        self.assertEqual(block, node.block)
        self.assertEqual([p for p, _ in node.calls if p.startswith("block_results")], ["block_results?height=18"] * 3)
        records = [json.loads(line) for line in (node.evidence / "block-results-errors.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 2)
        self.assertTrue(all(x["retryable"] and x["http_status"] == 500 for x in records))
        self.assertIn("could not find results for height #18", records[0]["body"])
        self.assertIn("node0_status", records[0])

    def test_permanently_missing_results_timeout_not_pass(self):
        node = Node(self.tmp.name, [missing() for _ in range(4)])
        scanned = 17
        with self.assertRaises(TimeoutError):
            self.read(node, .6)
            scanned += 1
        self.assertEqual(scanned, 17)
        self.assertAlmostEqual(self.clock.value, .6)
        self.assertFalse((node.evidence / "result.json").exists())
        self.assertEqual(len([p for p, _ in node.calls if p.startswith("block_results")]), 3)

    def test_only_exact_missing_result_is_retryable(self):
        cases = [missing(19), missing(status=404), missing(data="ABCI responses not persisted"),
                 missing(data="database corrupted"), missing(data="could not find results for height #18 extra")]
        for error in cases:
            with self.subTest(error=error), self.assertRaises(urllib.error.HTTPError):
                self.read(Node(self.tmp.name, [error, self.receipt]))
        self.assertEqual(self.clock.sleeps, [])

    def test_html_and_malformed_json_errors_are_not_retried(self):
        for body in [b"<html>server failed</html>", b"{", b"null", b'{"error":null}', b'{"error":{"code":0,"data":"could not find results for height #18"}}']:
            error = urllib.error.HTTPError("http://127.0.0.1", 500, "error", {}, io.BytesIO(body))
            with self.subTest(body=body), self.assertRaises(urllib.error.HTTPError):
                self.read(Node(self.tmp.name, [error]))
        self.assertEqual(self.clock.sleeps, [])

    def test_error_body_is_bounded_and_not_retried_when_truncated(self):
        body = b"x" * 100000
        error = urllib.error.HTTPError("http://127.0.0.1", 500, "error", {}, io.BytesIO(body))
        node = Node(self.tmp.name, [error])
        with self.assertRaises(urllib.error.HTTPError):
            self.read(node)
        record = json.loads((node.evidence / "block-results-errors.jsonl").read_text())
        self.assertEqual(len(record["body"]), 65536)
        self.assertTrue(record["body_truncated"])
        self.assertFalse(record["retryable"])

    def test_diagnostic_failure_does_not_hide_original_error(self):
        node = Node(self.tmp.name, [missing(data="corrupt")])
        rpc = node.rpc
        def fail_status(path, **kwargs):
            if path == "status":
                raise OSError("status unavailable")
            return rpc(path, **kwargs)
        node.rpc = fail_status
        with self.assertRaises(urllib.error.HTTPError):
            self.read(node)
        record = json.loads((node.evidence / "block-results-errors.jsonl").read_text())
        self.assertIn("status unavailable", record["status_error"])
        self.assertFalse(record["retryable"])

    def test_network_or_unexpected_rpc_error_fails_without_retry(self):
        for error in [urllib.error.URLError("connection refused"), TimeoutError("RPC timeout"), KeyError("result")]:
            with self.subTest(error=error), self.assertRaises(type(error)):
                self.read(Node(self.tmp.name, [error]))
        self.assertEqual(self.clock.sleeps, [])

    def test_wrong_result_height_is_not_accepted(self):
        receipt = {**self.receipt, "height": "17"}
        with self.assertRaisesRegex(ValueError, "height mismatch"):
            self.read(Node(self.tmp.name, [receipt]))

    def test_wrong_block_height_is_not_accepted(self):
        node = Node(self.tmp.name, [self.receipt])
        node.block["header"]["height"] = "19"
        with self.assertRaisesRegex(ValueError, "block height mismatch"):
            self.read(node)
        self.assertEqual(len(node.replies), 1)

    def test_missing_or_wrong_result_count_is_not_an_empty_block(self):
        for outcomes in [None, [], {}, [{"code": 0}, {"code": 0}]]:
            with self.subTest(outcomes=outcomes), self.assertRaisesRegex(ValueError, "count mismatch"):
                self.read(Node(self.tmp.name, [{**self.receipt, "txs_results": outcomes}]))
        self.assertTrue(Path(self.tmp.name, "invalid-results-18.json").exists())

    def test_missing_result_field_is_not_an_empty_block(self):
        with self.assertRaises(KeyError):
            self.read(Node(self.tmp.name, [{"height": "18"}], count=0))

    def test_real_empty_block_is_accepted(self):
        for outcomes in [None, []]:
            node = Node(self.tmp.name, [{**self.receipt, "txs_results": outcomes}], count=0)
            _, receipt = self.read(node)
            self.assertEqual(receipt["txs_results"], outcomes)

    def test_failed_transaction_fails_and_saves_receipt(self):
        receipt = copy.deepcopy(self.receipt)
        receipt["txs_results"][0]["code"] = 11
        node = Node(self.tmp.name, [receipt])
        with self.assertRaisesRegex(ValueError, "failed transaction"):
            self.read(node)
        self.assertEqual(json.loads((node.evidence / "failed-transactions-18.json").read_text()), receipt)

    def test_deadline_before_query_does_not_query(self):
        node = Node(self.tmp.name, [self.receipt])
        with self.assertRaises(TimeoutError):
            self.read(node, 0)
        self.assertEqual(node.calls, [])

    def test_success_arriving_after_deadline_is_not_pass(self):
        def late():
            self.clock.value = 3
            return self.receipt
        with self.assertRaises(TimeoutError):
            self.read(Node(self.tmp.name, [late]), 2)

    def test_rpc_timeouts_respect_remaining_deadline(self):
        node = Node(self.tmp.name, [self.receipt])
        self.read(node, .1)
        self.assertTrue(all(0 < timeout <= .1 for _, timeout in node.calls))


if __name__ == "__main__":
    unittest.main()
