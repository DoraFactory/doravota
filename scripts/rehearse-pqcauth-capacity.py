#!/usr/bin/env python3
"""Opt-in, localhost-only four-validator load experiment using PUBLIC test keys.

Requires a fresh directory, candidate dorad, and `go test -c ./app` fixture binary.
No external RPC, production wallet or mainnet snapshot is accepted. Preserves
evidence, stops only children it started. Throughput is NOT a hardware guarantee.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
from queue import SimpleQueue
import re
import select
import socket
import subprocess
import threading
import time
import traceback
import urllib.error
import urllib.request

spec = importlib.util.spec_from_file_location("lifecycle", Path(__file__).with_name("rehearse-pqcauth-lifecycle.py"))
lifecycle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lifecycle)


def percentile(values, p):
    return sorted(values)[max(0, math.ceil(len(values) * p) - 1)] if values else None


def account_number(value):
    if isinstance(value, dict):
        if "account_number" in value:
            return int(value["account_number"])
        for nested in value.values():
            result = account_number(nested)
            if result is not None:
                return result
    return None


def block_time(block):
    stamp = block["header"]["time"].replace("Z", "+00:00")
    # Python 3.10 accepts only 3 or 6 fractional digits. Parse the seconds and
    # offset together, retaining the fraction up to the timestamp float's precision.
    match = re.fullmatch(r"(.+T[0-9]{2}:[0-9]{2}:[0-9]{2})\.([0-9]{1,9})([+-][0-9]{2}:[0-9]{2})?", stamp)
    if match:
        seconds, fraction, offset = match.groups()
        whole = datetime.datetime.fromisoformat(seconds + (offset or "")).timestamp()
        nanoseconds = int(whole) * 1_000_000_000 + int(fraction.ljust(9, "0"))
        return nanoseconds / 1_000_000_000
    return datetime.datetime.fromisoformat(stamp).timestamp()


def verify_isolated_pools(r, height, count):
    """Fail closed if any test node has peers, a different state, or wrong backlog."""
    states = []
    for i in range(4):
        state = {"node": i, "height": int(r.rpc("status", i)["sync_info"]["latest_block_height"]),
                 "peers": int(r.rpc("net_info", i)["n_peers"]),
                 "transactions": int(r.rpc("num_unconfirmed_txs", i)["n_txs"])}
        states.append(state)
        if state["height"] != height or state["peers"] != 0 or state["transactions"] != count:
            raise ValueError(f"isolated prefill invariant failed: {state}; expected height={height}, count={count}")
    return states


class LoopbackGate:
    """Test-only TCP forwarding; pause links without restarting any application.

    Baseline and loaded phases both traverse the same loopback forwarders.
    No payload changes, unsafe RPC, host firewall changes or external sockets.
    """
    def __init__(self, base):
        ephemeral_path = Path("/proc/sys/net/ipv4/ip_local_port_range")
        ephemeral = tuple(map(int, ephemeral_path.read_text().split())) if ephemeral_path.exists() else None
        self.ports = lifecycle.rehearsal_ports(base + 1000, ephemeral)[::2]
        lifecycle.check_listener_ports(self.ports)
        self.lock = threading.Lock()
        self.enabled = True
        self.stopped = threading.Event()
        self.flows, self.listeners = set(), []
        try:
            for i, port in enumerate(self.ports):
                listener = socket.socket()
                self.listeners.append(listener)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", port))
                listener.listen(16)
                listener.settimeout(.2)
                threading.Thread(target=self.accept, args=(listener, base + 100*i - 1), daemon=True).start()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def disconnect(flow):
        for sock in flow:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def accept(self, listener, target):
        while not self.stopped.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                if not self.enabled:
                    client.close()
                    continue
            try:
                upstream = socket.create_connection(("127.0.0.1", target), timeout=5)
            except OSError:
                client.close()
                continue
            flow = (client, upstream)
            with self.lock:
                if not self.enabled or self.stopped.is_set():
                    self.disconnect(flow)
                    continue
                self.flows.add(flow)
            threading.Thread(target=self.forward, args=(flow,), daemon=True).start()

    def forward(self, flow):
        try:
            for sock in flow:
                sock.settimeout(5)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while not self.stopped.is_set():
                ready, _, _ = select.select(flow, [], [], .2)
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    destination = flow[1] if source is flow[0] else flow[0]
                    destination.sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            with self.lock:
                self.flows.discard(flow)
                self.disconnect(flow)

    def pause(self):
        with self.lock:
            self.enabled = False
            for flow in self.flows:
                self.disconnect(flow)

    def resume(self):
        with self.lock:
            self.enabled = True

    def close(self):
        self.stopped.set()
        self.pause()
        for listener in self.listeners:
            listener.close()


def install_hybrid_public_keys(genesis, generated, signer_count=7):
    """A pre-enrolled synthetic owner must already have its classic SDK key."""
    owners = set(generated["addresses"])
    keys = generated["account_public_keys"]
    if len(owners) != signer_count or set(keys) != owners:
        raise ValueError("hybrid fixture must contain one owner public key per requested signer")
    matched = set()
    for account in genesis["app_state"]["auth"]["accounts"]:
        owner = account.get("address")
        if owner not in owners:
            continue
        key = keys[owner]
        if (owner in matched or account.get("@type") != "/cosmos.auth.v1beta1.BaseAccount"
                or account.get("pub_key") is not None
                or key.get("@type") != "/cosmos.crypto.secp256k1.PubKey" or not key.get("key")):
            raise ValueError(f"unexpected hybrid fixture account/key: {owner}")
        account["pub_key"] = dict(key)
        matched.add(owner)
    if matched != owners:
        raise ValueError("hybrid fixture owner missing from auth genesis")


def results_not_saved_yet(status, body, height):
    """Only retry CometBFT v0.40's exact missing-result response for THIS height.

    Do not retry arbitrary 500s, pruned/corrupt data or disabled result storage.
    Even a matching error is only presumed transient until the deadline.
    """
    if status != 500:
        return False
    try:
        error = json.loads(body)["error"]
        return (error["code"] == -32603 and
                error["data"] == f"could not find results for height #{height}")
    except (ValueError, KeyError, TypeError):
        return False


def record_results_error(r, height, error, body, truncated, retryable, deadline, now):
    record = {"height": height, "path": f"block_results?height={height}",
              "http_status": error.code, "body": body.decode("utf-8", errors="replace"),
              "body_truncated": truncated, "retryable": retryable,
              "remaining_seconds": max(0, deadline - now()),
              "process_exit_codes": {str(i): p.poll() for i, p in r.processes.items()}}
    # A diagnostic failure must not convert a permanent query error into a retry.
    remaining = deadline - now()
    if remaining > 0:
        try:
            record["node0_status"] = r.rpc("status", timeout=min(.5, remaining))
        except Exception as diagnostic_error:
            record["status_error"] = repr(diagnostic_error)
    with (r.evidence / "block-results-errors.jsonl").open("a") as log:
        log.write(json.dumps(record) + "\n")


def read_finalized_block(r, height, deadline, *, now=time.monotonic, sleep=time.sleep, check_workers=lambda: None):
    """Read one complete height, or fail without advancing the caller's cursor."""
    remaining = deadline - now()
    if remaining <= 0:
        raise TimeoutError(f"deadline before block {height}")
    block = r.rpc(f"block?height={height}", timeout=min(5, remaining))["block"]
    if int(block["header"]["height"]) != height:
        raise ValueError(f"block height mismatch at {height}")
    transactions = block["data"]["txs"]
    if transactions is not None and not isinstance(transactions, list):
        raise ValueError(f"invalid block transaction list at {height}")
    expected = len(transactions or [])
    while True:
        check_workers()
        remaining = deadline - now()
        if remaining <= 0:
            raise TimeoutError(f"deadline waiting for execution results at height {height}")
        try:
            receipt = r.rpc(f"block_results?height={height}", timeout=min(5, remaining))
        except urllib.error.HTTPError as error:
            body = error.read(65537)
            error.close()
            truncated = len(body) > 65536
            body = body[:65536]
            retryable = not truncated and results_not_saved_yet(error.code, body, height)
            record_results_error(r, height, error, body, truncated, retryable, deadline, now)
            if not retryable:
                raise
            remaining = deadline - now()
            if remaining <= 0:
                raise TimeoutError(f"deadline waiting for execution results at height {height}") from error
            sleep(min(.25, remaining))
            continue
        if now() >= deadline:
            raise TimeoutError(f"execution results arrived after deadline at height {height}")
        if int(receipt["height"]) != height:
            raise ValueError(f"execution result height mismatch at {height}")
        outcomes = receipt["txs_results"]
        if outcomes is None:
            outcomes = []
        if not isinstance(outcomes, list) or len(outcomes) != expected:
            r.save(f"invalid-results-{height}", {"block": block, "receipt": receipt})
            raise ValueError(f"execution result count mismatch at height {height}: expected {expected}")
        if any(int(x["code"]) != 0 for x in outcomes):
            r.save(f"failed-transactions-{height}", receipt)
            raise ValueError(f"failed transaction at height {height}")
        return block, receipt


def tx_hash(encoded):
    return hashlib.sha256(base64.b64decode(encoded, validate=True)).hexdigest().upper()


def broadcast(r, count, target_tps, all_pools, stop, starts):
    """Submit each signed fixture once per intended pool, preserving account sequence."""
    admissions = {}
    begin = time.monotonic()
    with (r.evidence / "load-txs.jsonl").open() as txs, (r.evidence / "admission.jsonl").open("w") as log:
        for index, line in enumerate(txs):
            tx = json.loads(line)
            digest = tx_hash(tx["tx"])
            if index >= count or digest != tx["hash"] or digest in admissions:
                raise ValueError(f"unexpected, mismatched or duplicate fixture at index {index}: {digest}")
            payload = json.dumps({"jsonrpc": "2.0", "id": index, "method": "broadcast_tx_sync",
                                  "params": {"tx": tx["tx"]}}).encode()
            if target_tps:
                stop.wait(max(0, begin + index / target_tps - time.monotonic()))
            for node in range(4 if all_pools else 1):
                if stop.is_set():
                    raise InterruptedError("broadcast stopped by observer")
                req = urllib.request.Request(f"http://127.0.0.1:{r.base + 100*node}/", payload,
                                             {"Content-Type": "application/json"})
                record = {"index": index, "hash": digest, "node": node, "bytes": tx["bytes"]}
                start = time.monotonic()
                record["broadcast_start_monotonic"] = start
                if node == 0:
                    starts.put((digest, start))
                try:
                    with urllib.request.urlopen(req, timeout=30) as response:
                        data = json.load(response)
                    end = time.monotonic()
                    record.update(response=data, broadcast_response_monotonic=end, seconds=end - start)
                    if "result" not in data:
                        raise ValueError(f"broadcast RPC failed for {digest} on node {node}: {data}")
                    if int(data["result"]["code"]) != 0:
                        raise ValueError(f"CheckTx rejected {digest} on node {node}: {data['result']}")
                    if data["result"]["hash"].upper() != digest:
                        raise ValueError(f"broadcast hash mismatch for {digest} on node {node}")
                except Exception as error:
                    record.update(error=repr(error), error_monotonic=time.monotonic())
                    raise
                finally:
                    log.write(json.dumps(record) + "\n")
                if node == 0:
                    admissions[digest] = (start, end)
            if (index + 1) % 500 == 0:
                print("admitted", index + 1, "seconds", round(time.monotonic() - begin, 2), flush=True)
    if len(admissions) != count:
        raise ValueError(f"admitted {len(admissions)}/{count} fixtures")
    return admissions, time.monotonic()


def rss_sample(r):
    by_node = {}
    for node in range(4):
        path = Path(f"/proc/{r.processes[node].pid}/status")
        for line in path.read_text().splitlines():
            if line.startswith("VmRSS:"):
                by_node[node] = int(line.split()[1]) * 1024
                break
        else:
            raise ValueError(f"missing VmRSS in {path}")
    return {"sample_monotonic": time.monotonic(), "rss_bytes_by_node": by_node, "total_bytes": sum(by_node.values())}


def track_rss(r, stop, initial):
    peak = initial["total_bytes"]
    with (r.evidence / "rss.jsonl").open("w") as log:
        log.write(json.dumps(initial) + "\n")
        while True:
            finished = stop.wait(.5)
            sample = rss_sample(r)
            peak = max(peak, sample["total_bytes"])
            log.write(json.dumps(sample) + "\n")
            if finished:
                break
    return peak


def observe_blocks(r, args, height, sender, rss, drain_start, starts):
    blocks, confirmed, pending = [], {}, {}

    def check_workers():
        if rss.done():
            rss.result()
        if sender is not None and sender.done():
            sender.result()

    with (r.evidence / "confirmations.jsonl").open("w") as log:
        while len(confirmed) < args.count:
            check_workers()
            if drain_start is None and sender.done():
                _, drain_start = sender.result()
            now = time.monotonic()
            deadline = (now if drain_start is None else drain_start) + args.timeout
            if now >= deadline:
                raise TimeoutError(f"observed {len(confirmed)}/{args.count} confirmed before drain deadline")
            status = r.rpc("status", timeout=min(5, deadline - now))
            current = int(status["sync_info"]["latest_block_height"])
            if height == current:
                time.sleep(min(.25, max(0, deadline - time.monotonic())))
                continue
            if height > current:
                raise ValueError(f"node height regressed from {height} to {current}")
            while height < current:
                block, receipt = read_finalized_block(r, height + 1, deadline, check_workers=check_workers)
                observed = time.monotonic()
                height += 1
                outcomes = receipt["txs_results"] or []
                while not starts.empty():
                    digest, start = starts.get_nowait()
                    pending[digest] = start
                for encoded in block["data"]["txs"] or []:
                    digest = tx_hash(encoded)
                    if digest not in pending:
                        raise ValueError(f"unexpected or duplicate committed transaction {digest} at {height}")
                    start = pending.pop(digest)
                    confirmed[digest] = observed
                    log.write(json.dumps({"hash": digest, "height": height, "broadcast_start_monotonic": start,
                                          "confirmation_observed_monotonic": observed,
                                          "confirmation_latency_seconds": observed - start}) + "\n")
                blocks.append({"height": height, "time": block["header"]["time"], "timestamp": block_time(block),
                               "transactions": len(outcomes), "signature_verifications": len(outcomes) * args.signers,
                               "gas_used": sum(int(x["gas_used"]) for x in outcomes)})
                print("block", height, "committed", len(confirmed), flush=True)
                if len(confirmed) >= args.count:
                    break
    r.save("loaded-blocks", blocks)
    return blocks, confirmed


def observed_metrics(admissions, confirmed):
    if admissions.keys() != confirmed.keys():
        raise ValueError(f"confirmation hash mismatch: {len(admissions.keys() - confirmed.keys())} missing, "
                         f"{len(confirmed.keys() - admissions.keys())} unexpected")
    latencies = [confirmed[digest] - start for digest, (start, _) in admissions.items()]
    if min(latencies) < 0:
        raise ValueError("confirmation observed before transaction broadcast")
    first = min(start for start, _ in admissions.values())
    last_response = max(end for _, end in admissions.values())
    last_confirmed = max(confirmed.values())
    return {"admission_seconds": last_response - first, "broadcast_tps": len(admissions) / (last_response - first),
            "confirmation_observation_seconds": last_confirmed - first,
            "confirmed_tps_over_observed_run": len(confirmed) / (last_confirmed - first),
            "confirmation_latency_p50_seconds": percentile(latencies, .50),
            "confirmation_latency_p95_seconds": percentile(latencies, .95),
            "confirmation_latency_p99_seconds": percentile(latencies, .99),
            "drain_seconds": max(0, last_confirmed - last_response)}


def measure_load(r, args, gate, start_height, result):
    stop = threading.Event()
    starts = SimpleQueue()
    sender = None
    drain_start = None

    with ThreadPoolExecutor(max_workers=2) as workers:
        try:
            if not args.target_tps:
                admissions, end = broadcast(r, args.count, None, args.all_validator_pools, stop, starts)
                pool = r.rpc("num_unconfirmed_txs")
                if int(pool["n_txs"]) != args.count:
                    raise ValueError(f"incomplete node0 prefill: {pool}")
                r.save("full-mempool", pool)
                if args.all_validator_pools:
                    r.save("isolated-full-pools", verify_isolated_pools(r, start_height, args.count))
                    gate.resume()
                else:
                    for i in (1, 2, 3):
                        r.start(i)
                drain_start = time.monotonic()
            # Capture all four nodes before the first live RPC, then sample even
            # while admissions, block reads or result persistence retries block.
            result["rss_sample_window"] = (
                "before first live broadcast through completion of admission and confirmation observation"
                if args.target_tps else "after offline prefill and quorum release through confirmation observation"
            )
            rss = workers.submit(track_rss, r, stop, rss_sample(r))
            if args.target_tps:
                sender = workers.submit(broadcast, r, args.count, args.target_tps, False, stop, starts)
            blocks, confirmed = observe_blocks(r, args, start_height, sender, rss, drain_start, starts)
            if sender is not None:
                admissions, end = sender.result()
                result.update(observed_metrics(admissions, confirmed))
                result["confirmation_tps_scope"] = (
                    "first node0 broadcast start to last successful block result observed locally, monotonic seconds"
                )
            else:
                if admissions.keys() != confirmed.keys():
                    raise ValueError("prefill confirmation hash mismatch")
                start = min(t[0] for t in admissions.values())
                result.update(admission_seconds=end - start, broadcast_tps=args.count / (end - start),
                              drain_seconds=max(confirmed.values()) - drain_start)
            result["admission_p95_seconds"] = percentile([end - start for start, end in admissions.values()], .95)
        finally:
            stop.set()
    return blocks, len(confirmed), rss.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--fixture-binary", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--kind", choices=["hybrid", "classic", "native"], required=True)
    parser.add_argument("--algorithm", choices=["ML-DSA-65", "SLH-DSA-SHA2-128s", "mixed"], help="PQC factor for hybrid classic accounts")
    parser.add_argument("--signers", type=int, choices=range(2, 9), default=7)
    parser.add_argument("--independent-payer", action="store_true", help="use the final signer exclusively as fee payer")
    parser.add_argument("--test-auth-sig-limit", type=int, choices=[7, 8],
                        help="override x/auth signature count in this isolated genesis")
    parser.add_argument("--count", type=int, default=5000)
    parser.add_argument("--rpc-port", type=int, default=28657)
    parser.add_argument("--target-tps", type=float, help="pace submissions with all validators producing blocks")
    parser.add_argument("--baseline-blocks", type=int, default=12)
    parser.add_argument("--fixture-timeout", type=int, help="offline fixture generation limit in seconds (600 for ML, 21600 with SLH)")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--all-validator-pools", action="store_true",
                        help="offline test only: prefill every validator, then reconnect over loopback")
    args = parser.parse_args()
    if args.fixture_timeout is None:
        args.fixture_timeout = 21600 if args.algorithm in ("mixed", "SLH-DSA-SHA2-128s") else 600
    if not 1 <= args.count <= 5000 or args.baseline_blocks < 3 or args.timeout <= 0 or args.fixture_timeout <= 0:
        parser.error("count must be 1..5000; baseline-blocks >= 3; timeout > 0")
    if args.target_tps is not None and (not math.isfinite(args.target_tps) or args.target_tps <= 0 or args.all_validator_pools):
        parser.error("--target-tps must be positive and requires live consensus")
    if args.algorithm and args.kind != "hybrid":
        parser.error("--algorithm requires --kind hybrid")
    args.rounds = 1
    fixture = Path(args.fixture_binary).resolve(strict=True)
    r = lifecycle.Rehearsal(args)
    gate = None
    result = {"kind": args.kind, "algorithm": (args.algorithm or "ML-DSA-65") if args.kind == "hybrid" else None, "requested_txs": args.count, "signers_per_tx": args.signers, "independent_payer": args.independent_payer, "declared_gas_per_tx": 3000000,
              "prefill_mode": "live" if args.target_tps else ("all-validator-pools" if args.all_validator_pools else "node0-only"),
              "target_tps": args.target_tps,
              "admission_rpc_requests": args.count * (4 if args.all_validator_pools else 1),
              "admission_p95_scope": "node0 broadcast_tx_sync requests only",
              "limitations": ["single shared host, not minimum hardware certification",
                              "synthetic funded accounts, no fee economics conclusion",
                              "homogeneous valid load, not exhaustive malicious admission testing"],
              "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest()}
    def generate(config):
        r.save("load-config", config)
        with (r.evidence / ("fixture-" + config["phase"] + ".log")).open("w") as log:
            subprocess.run([str(fixture), "-test.run=^TestPQCAuthGenerateNetworkLoad$", "-test.v", f"-test.timeout={args.fixture_timeout}s"],
                           env={**r.env, "PQC_NETWORK_LOAD_DIR": str(r.evidence)}, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=args.fixture_timeout + 10)
    try:
        r.setup()
        if args.all_validator_pools:
            gate = LoopbackGate(r.base)
            r.save("loopback-gate", {"ports": gate.ports, "scope": "same forwarders for baseline and load; no unsafe RPC"})
        gp = r.root / "node0/config/genesis.json"
        genesis = json.loads(gp.read_text())
        config = {"chain_id": r.chain, "kind": args.kind, "algorithm": args.algorithm or "", "phase": "prepare", "count": args.count,
                  "signers": args.signers, "independent_payer": args.independent_payer,
                  "params": genesis["app_state"]["pqcauth"]["params"]}
        generate(config)
        generated = json.loads((r.evidence / "load-genesis.json").read_text())
        for address in generated["addresses"]:
            r.cli("genesis", "add-genesis-account", address, "100000000000000000000000000peaka")
        genesis = json.loads(gp.read_text())
        if args.kind == "hybrid":
            install_hybrid_public_keys(genesis, generated, args.signers)
        auth = genesis["app_state"]["auth"]["params"]
        if args.test_auth_sig_limit is not None:
            auth["tx_sig_limit"] = str(args.test_auth_sig_limit)
        result["sdk_tx_sig_limit"] = int(auth["tx_sig_limit"])
        genesis["app_state"]["pqcauth"] = generated["pqcauth"]
        genesis["consensus"]["params"]["block"].update(max_gas="600000000", max_bytes="22020096")
        # These are declared experiment settings, not a query of mainnet.
        result["block_settings"] = {"max_gas": 600000000, "max_bytes": 22020096, "timeout_commit_seconds": 5}
        for i in range(4):
            (r.root / f"node{i}/config/genesis.json").write_text(json.dumps(genesis))
            cp = r.root / f"node{i}/config/config.toml"
            cp.write_text(cp.read_text().replace('timeout_commit = "1s"', 'timeout_commit = "5s"'))
            r.start(i, peer_ports=gate.ports if gate else None)
        r.ready()
        if args.all_validator_pools:
            warmup = r.height()
            r.wait(lambda: r.height() >= warmup + 3)
        first = r.height()
        r.wait(lambda: r.height() >= first + args.baseline_blocks, seconds=180)
        baseline = [r.rpc(f"block?height={h}")["block"] for h in range(first, first + args.baseline_blocks + 1)]
        intervals = [block_time(b) - block_time(a) for a, b in zip(baseline, baseline[1:])]
        result["baseline_intervals_seconds"] = intervals
        config.update(phase="sign", params=r.query("pqcauth", "params")["params"], account_numbers={address: account_number(r.query("auth", "account", address))
                                                    for address in generated["addresses"]})
        assert all(v is not None for v in config["account_numbers"].values())
        signing_start = time.monotonic()
        generate(config)
        result["fixture_signing_seconds"] = time.monotonic() - signing_start
        # Temporarily remove quorum so initial CheckTx genuinely fills the pool.
        # All validators and all funds are synthetic and owned by this process.
        if args.all_validator_pools:
            before_pause = r.height()
            r.wait(lambda: all(int(r.rpc("status", i)["sync_info"]["latest_block_height"]) > before_pause for i in range(4)))
            gate.pause()
            r.wait(lambda: all(int(r.rpc("net_info", i)["n_peers"]) == 0 for i in range(4)))
        elif not args.target_tps:
            for i in (1, 2, 3):
                r.stop(i)
        start_height = r.height()
        if args.all_validator_pools:
            r.save("isolated-empty-pools", verify_isolated_pools(r, start_height, 0))
        blocks, committed, peak_rss = measure_load(r, args, gate, start_height, result)
        r.agreement("final-four-validator-agreement")
        for address in generated["addresses"]:
            account = r.query("auth", "account", address)
            r.save("account-" + address, account)
        loaded = [b["timestamp"] - a["timestamp"] for a, b in zip(blocks, blocks[1:]) if a["transactions"] and b["transactions"]]
        result.update(committed=committed, peak_four_process_rss_bytes=peak_rss,
                      loaded_intervals_seconds=loaded, baseline_p95_seconds=percentile(intervals, .95),
                      loaded_p95_seconds=percentile(loaded, .95),
                      max_verifications_in_block=max(b["signature_verifications"] for b in blocks),
                      functional_pass=True)
        result["p95_within_15_percent_baseline"] = bool(loaded and result["loaded_p95_seconds"] <= 1.15 * result["baseline_p95_seconds"])
        result["loaded_interval_count"] = len(loaded)
        # These are RAW header-time intervals, not steady-state timings: a header
        # may derive its timestamp from votes preceding the injected partition,
        # so even the first adjacent nonempty-block interval can include the pause.
        # Preserve the raw samples; do not infer isolated recheck CPU or release
        # acceptance from this comparison.
        r.save("result", result)
        print(json.dumps(result, indent=2), flush=True)
    except BaseException:
        result.update(functional_pass=False, failure=traceback.format_exc())
        r.save("result", result)
        raise
    finally:
        if gate:
            gate.close()
        for i in list(r.processes):
            r.stop(i)
        for log in r.logs:
            log.close()


if __name__ == "__main__":
    main()
