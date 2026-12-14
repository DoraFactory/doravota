#!/usr/bin/env python3
"""Four local validators with synthetic funds; never connects to a public chain.

Requires a NEW work directory and a locally executable candidate binary.
Preserves logs/receipts on failure and stops only processes this script started.
The shortened recovery delay is a test-only genesis setting. No PQC quotas.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import socket
import subprocess
import time
import traceback
import urllib.request


DEFAULT_RPC_PORT = 28657


def rehearsal_ports(base, ephemeral_range=None, registration_simulation=False, *, nodes=4):
    """Keep restart listeners out of the kernel's outgoing-port allocation pool."""
    ports = [base + 100 * i + offset for i in range(nodes) for offset in (-1, 0)]
    if registration_simulation:
        ports.append(base + 1)
    if any(not 1024 <= port <= 65535 for port in ports):
        raise ValueError("all nodes' RPC/P2P ports must be within 1024..65535")
    if ephemeral_range is not None:
        low, high = ephemeral_range
        if not 1 <= low <= high <= 65535:
            raise ValueError("invalid kernel ephemeral port range")
        if any(low <= port <= high for port in ports):
            raise ValueError("RPC/P2P ports overlap kernel ephemeral range; select another --rpc-port")
    return ports


def check_listener_ports(ports):
    for port in ports:
        with socket.socket() as sock:
            # Match Go's listener behaviour: permit reuse of a closed socket's
            # TIME_WAIT port, but never share an active listener (no REUSEPORT).
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            sock.listen(1)


class Rehearsal:
    def __init__(self, args):
        self.candidate = Path(args.binary).resolve(strict=True)
        self.binary = Path(args.upgrade_from).resolve(strict=True) if getattr(args, "upgrade_from", None) else self.candidate
        self.root = Path(args.work_dir).resolve()
        self.base = args.rpc_port
        self.rounds = args.rounds
        self.slh_upgrade = getattr(args, "slh_upgrade", False)
        self.chain = "pqc-isolated-" + self.root.name
        self.processes = {}
        self.logs = []
        self.addresses = {}
        self.records = []
        self.epoch = 0
        self.root.mkdir(mode=0o700)  # Deliberately refuse to overwrite a run.
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.env = {**os.environ, "GOMAXPROCS": "2"}

    def save(self, name, value):
        path = self.evidence / (name + ".json")
        path.write_text(json.dumps(value, indent=2) + "\n")
        return path

    def run(self, *args, node=0, stdin=None):
        result = subprocess.run(
            [str(self.binary), *map(str, args), "--home", str(self.root / f"node{node}")],
            text=True, capture_output=True, input=stdin, timeout=90, env=self.env,
        )
        return result

    def cli(self, *args, node=0, stdin=None):
        result = self.run(*args, node=node, stdin=stdin)
        if result.returncode:
            raise RuntimeError(f"{args[:3]}: {result.stderr[:2000]}")
        return result.stdout

    def rpc(self, path, node=0, timeout=5):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.base + node * 100}/{path}", timeout=timeout) as r:
            return json.load(r)["result"]

    def query(self, *args):
        return json.loads(self.cli("query", *args, "--node", self.endpoint, "--output", "json"))

    @property
    def endpoint(self):
        return f"tcp://127.0.0.1:{self.base}"

    @property
    def tx_flags(self):
        return ["--chain-id", self.chain, "--node", self.endpoint,
                "--keyring-backend", "test", "--gas", "4000000",
                "--fees", "100000peaka", "-y", "--output", "json"]

    @property
    def bundle_flags(self):
        # Bundles already bind gas/fees; their commands reject mutation flags.
        return ["--chain-id", self.chain, "--node", self.endpoint,
                "--keyring-backend", "test", "--from", "owner", "-y", "--output", "json"]

    def wait(self, predicate, seconds=120):
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                value = predicate()
                if value:
                    return value
            except (OSError, ValueError, KeyError, RuntimeError) as err:
                last = err
            time.sleep(0.3)
        raise RuntimeError(f"readiness timeout: {last}")

    def height(self):
        return int(self.rpc("status")["sync_info"]["latest_block_height"])

    def ready(self):
        self.wait(lambda: all(
            not self.rpc("status", i)["sync_info"]["catching_up"]
            for i in self.processes))
        old = self.height()
        self.wait(lambda: self.height() > old)

    def receipt(self, label, output):
        response = json.loads(output)
        assert int(response.get("code", 0)) == 0, response
        result = self.wait(lambda: self.query("tx", response["txhash"]))
        self.save(label, result)
        assert int(result["code"]) == 0, result
        self.records.append({"operation": label, "txhash": result["txhash"],
                             "height": result["height"], "code": result["code"]})
        print(label, result["txhash"], flush=True)
        return result

    def tx(self, label, *args, sender="owner", stdin=None):
        return self.receipt(label, self.cli("tx", *args, "--from", sender, *self.tx_flags, stdin=stdin))

    def reject(self, label, args, reason):
        result = self.run(*args)
        try:
            response = json.loads(result.stdout)
        except ValueError:
            response = {}
        assert result.returncode != 0 or int(response.get("code", 0)) != 0, result.stdout
        assert reason.lower() in (result.stderr + result.stdout).lower(), (label, result.stderr, response)
        self.save(label, {"returncode": result.returncode, "response": response, "stderr": result.stderr})
        self.records.append({"operation": label, "expected_rejection": reason})

    def key(self, name, algorithm="secp256k1", node=0):
        result = json.loads(self.cli("keys", "add", name, "--key-type", algorithm,
                                     "--keyring-backend", "test", "--no-backup", "--output", "json", node=node))
        self.addresses[name] = result["address"]

    def setup(self):
        ephemeral_path = Path("/proc/sys/net/ipv4/ip_local_port_range")
        ephemeral = tuple(map(int, ephemeral_path.read_text().split())) if ephemeral_path.exists() else None
        ports = rehearsal_ports(self.base, ephemeral, registration_simulation=self.binary != self.candidate,
                                nodes=5 if self.slh_upgrade else 4)
        self.save("listener-ports", {"ports": ports, "kernel_ephemeral_range": ephemeral})
        check_listener_ports(ports)
        for i in range(4):
            self.cli("init", f"validator{i}", "--chain-id", self.chain, "--default-denom", "peaka", node=i)
            self.key(f"val{i}", node=i)
        self.key("owner")
        self.key("recipient")
        if self.binary != self.candidate:
            self.key("enrollee")
            self.key("enrollee-signing", "ml_dsa_65")
            self.key("enrollee-recovery", "ml_dsa_65")
        for name in ["factor0", "factor1", "factor2", "factor3", "recovery0", "recovery1"] + [f"native{i}" for i in range(8)]:
            self.key(name, "ml_dsa_65")
        genesis_path = self.root / "node0/config/genesis.json"
        genesis = json.loads(genesis_path.read_text())
        params = genesis["app_state"]["pqcauth"]["params"]
        params.update(recovery_delay_blocks="90" if self.slh_upgrade else "12")
        if self.binary != self.candidate:
            gov = genesis["app_state"]["gov"]["params"]
            gov.update(min_deposit=[{"denom": "peaka", "amount": "1"}], voting_period="18s", expedited_voting_period="6s")
        genesis_path.write_text(json.dumps(genesis))
        self.save("test-only-params", params)
        for address in self.addresses.values():
            self.cli("genesis", "add-genesis-account", address, "100000000000000000000000000peaka")
        for i in range(4):
            if i:
                (self.root / f"node{i}/config/genesis.json").write_bytes(genesis_path.read_bytes())
            self.cli("genesis", "gentx", f"val{i}", "1000000000000000000000000peaka",
                     "--chain-id", self.chain, "--keyring-backend", "test", node=i)
            if i:
                for path in (self.root / f"node{i}/config/gentx").glob("*.json"):
                    (self.root / "node0/config/gentx" / path.name).write_bytes(path.read_bytes())
        self.cli("genesis", "collect-gentxs")
        for i in range(4):
            (self.root / f"node{i}/config/genesis.json").write_bytes(genesis_path.read_bytes())
            if self.slh_upgrade:
                app_config = self.root / f"node{i}/config/app.toml"
                updated, count = re.subn(r"(?m)^snapshot-interval = [0-9]+$", "snapshot-interval = 5", app_config.read_text())
                if count != 1:
                    raise ValueError("could not configure validator snapshot interval")
                app_config.write_text(updated)
            config = self.root / f"node{i}/config/config.toml"
            config.write_text(config.read_text().replace('timeout_commit = "5s"', 'timeout_commit = "1s"')
                              .replace("allow_duplicate_ip = false", "allow_duplicate_ip = true")
                              .replace("addr_book_strict = true", "addr_book_strict = false"))
        self.ids = [self.cli("comet", "show-node-id", node=i).strip() for i in range(4)]
        self.save("binary", {"sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
                             "version": self.cli("version").strip(), "chain_id": self.chain})

    def start(self, i, peer_ports=None, registration_simulation=False):
        ports = peer_ports if peer_ports is not None else [self.base + 100*j - 1 for j in range(4)]
        peers = ",".join(f"{self.ids[j]}@127.0.0.1:{ports[j]}" for j in range(4) if j != i)
        # Test-only forwarding mode must not discover direct paths around gates.
        extra = ["--p2p.pex=false"] if peer_ports is not None else []
        log = (self.evidence / f"node{i}-{self.epoch}.log").open("w")
        self.logs.append(log)
        port = self.base + 100 * i
        grpc = ["--grpc.enable=false"]
        if registration_simulation:
            grpc = ["--grpc.enable=true", "--grpc.address", f"127.0.0.1:{port+1}"]
        self.processes[i] = subprocess.Popen(
            [str(self.binary), "start", "--home", str(self.root / f"node{i}"),
             "--minimum-gas-prices", "0peaka", "--rpc.laddr", f"tcp://127.0.0.1:{port}",
             "--p2p.laddr", f"tcp://127.0.0.1:{port-1}", "--p2p.persistent_peers", peers,
             *grpc, "--grpc-web.enable=false", "--api.enable=false", "--rpc.pprof_laddr", "", *extra],
            env=self.env, stdout=log, stderr=subprocess.STDOUT)
        self.epoch += 1

    def stop(self, i):
        process = self.processes.pop(i)
        process.terminate()
        try:
            process.wait(20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def agreement(self, label):
        self.ready()
        height = self.height()
        self.wait(lambda: all(int(self.rpc("status", i)["sync_info"]["latest_block_height"]) > height for i in range(4)))
        hashes = [self.rpc(f"block?height={height+1}", i)["block"]["header"]["app_hash"] for i in range(4)]
        assert len(set(hashes)) == 1, hashes
        self.save(label, {"state_height": height, "hashes": hashes})

    def policy(self):
        return self.query("pqcauth", "account", self.addresses["owner"])["policy"]

    def activated(self, field, key_id):
        self.wait(lambda: int(self.policy()[field]) == key_id)

    def proof(self, name, key_id, role, purpose, policy_version, password=None, *, owner="owner"):
        params = self.query("pqcauth", "params")["params"]
        return json.loads(self.cli("tx", "pqcauth", "create-key-proof", name,
                         self.addresses[owner], key_id, role, purpose,
                         "--policy-version", policy_version, "--network-id-base64", params["network_id"],
                         "--chain-id", self.chain, "--keyring-backend", "test",
                         *(["--encrypted-key-file"] if password else []), stdin=password))

    def bundle(self, label, factor, broadcast=True, password=None):
        unsigned = self.evidence / (label + "-unsigned.json")
        unsigned.write_text(self.cli("tx", "bank", "send", self.addresses["owner"],
                           self.addresses["recipient"], "7peaka", "--from", "owner", *self.tx_flags, "--generate-only"))
        prepared = self.evidence / (label + "-prepared.json")
        signed = self.evidence / (label + "-signed.json")
        self.cli("tx", "pqcauth", "prepare-bundle", unsigned, prepared, *self.bundle_flags)
        # No RPC is supplied to the offline signing step.
        self.cli("tx", "pqcauth", "sign-bundle", prepared, factor, signed, "--keyring-backend", "test", "-y",
                 *(["--encrypted-key-file"] if password else []), stdin=password)
        if broadcast:
            return self.receipt(label, self.cli("tx", "pqcauth", "broadcast-bundle", signed, *self.bundle_flags))
        return signed

    def delegated_use(self, label):
        # Phase one deliberately preserves delegated ordinary operations, even
        # after enrollment/recovery. Only the grantee signs this execution.
        unsigned = self.evidence / (label + "-authz.json")
        unsigned.write_text(self.cli("tx", "bank", "send", self.addresses["owner"],
                           self.addresses["recipient"], "2peaka", "--from", "owner",
                           *self.tx_flags, "--generate-only"))
        self.tx(label + "-authz", "authz", "exec", unsigned, sender="recipient")
        before = self.balance(self.addresses["owner"])
        self.tx(label + "-feegrant", "bank", "send", self.addresses["recipient"],
                self.addresses["recipient"], "1peaka", "--fee-granter",
                self.addresses["owner"], sender="recipient")
        assert before - self.balance(self.addresses["owner"]) == 100000

    def upgrade_registered_account(self):
        source = "v1.2.0" if self.slh_upgrade else "v1.1.1"
        assert self.cli("version").strip() == source
        target = (Path(__file__).resolve().parents[1] / "UPGRADE_PLAN").read_text().strip() if self.slh_upgrade else "v1.2.0"
        before = self.policy()
        keys = [self.query("pqcauth", "key", self.addresses["owner"], str(i)) for i in (1, 2)]
        height = self.height() + 50
        gov = self.query("auth", "module-account", "gov")["account"]
        gov = gov.get("value", gov)
        authority = gov.get("base_account", gov)["address"]
        proposal = self.save("upgrade-proposal", {
            "messages": [{"@type": "/cosmos.upgrade.v1beta1.MsgSoftwareUpgrade",
                          "authority": authority, "plan": {"name": target, "height": str(height)}}],
            "deposit": "1peaka", "metadata": "", "title": "Isolated PQCAuth upgrade",
            "summary": "Activate the new transaction validation rules", "expedited": False})
        # The validator account pays governance fees independently of the transfer fixture.
        self.tx("submit-upgrade", "gov", "submit-proposal", proposal, sender="val0")
        for i in range(4):
            self.receipt(f"vote-{i}", self.cli("tx", "gov", "vote", "1", "yes", "--from", f"val{i}", *self.tx_flags, node=i))
        self.wait(lambda: self.query("gov", "proposal", "1")["proposal"]["status"] == "PROPOSAL_STATUS_PASSED")
        self.stop(3)
        previous = self.binary
        self.binary = self.candidate
        try:
            self.start(3)
            assert self.processes[3].wait(timeout=15) != 0
            assert "requires its scheduled upgrade" in Path(self.logs[-1].name).read_text()
        finally:
            self.stop(3)
            self.binary = previous
        self.start(3)
        def halted():
            for i in range(4):
                path = self.root / f"node{i}/data/upgrade-info.json"
                if not path.exists():
                    return False
                plan = json.loads(path.read_text())
                if plan["name"] != target or int(plan["height"]) != height:
                    return False
            return True
        self.wait(halted)
        for i in list(self.processes):
            self.stop(i)
        self.binary = self.candidate
        if not self.slh_upgrade:
            assert self.cli("version").strip() == target
        for i in range(4):
            self.start(i, registration_simulation=i == 0)
        self.wait(lambda: self.height() >= height + 2)
        self.agreement("upgrade-agreement")
        assert self.policy() == before
        assert keys == [self.query("pqcauth", "key", self.addresses["owner"], str(i)) for i in (1, 2)]
        self.save("upgrade-result", {"height": height, "from": source, "to": target,
                  "premature_start_rejected": True, "registered_policy_and_keys_preserved": True,
                  "candidate_sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest()})

    def check_registration_cli(self):
        owner = "enrollee"
        address = self.addresses[owner]
        signing = self.proof("enrollee-signing", 1, "signing", "register-signing", 0, owner=owner)
        recovery = self.proof("enrollee-recovery", 2, "recovery", "register-recovery", 0, owner=owner)
        args = ["tx", "pqcauth", "register-key", "1", signing["public_key_base64"], signing["proof_base64"],
                "--recovery-public-key-base64", recovery["public_key_base64"],
                "--recovery-proof-base64", recovery["proof_base64"]]
        before = self.query("auth", "account", address)
        unsigned = json.loads(self.cli(*args, "--from", owner, *self.tx_flags, "--generate-only"))
        assert unsigned["body"]["messages"][0]["owner"] == address
        self.cli(*args, "--from", address, *self.tx_flags, "--dry-run", "--acknowledge-independent-factors")
        args += ["--from", owner]
        flags = [flag for flag in self.tx_flags if flag != "-y"]
        cancelled = self.run(*args, *flags, stdin="n\n")
        assert cancelled.returncode != 0 and "registration broadcast cancelled" in cancelled.stderr

        # An intentionally unaffordable fee yields an ordinary CheckTx rejection.
        flags = self.tx_flags
        flags[flags.index("--fees") + 1] = "100000000000000000000000001peaka"
        rejected = self.run(*args, *flags)
        response = json.loads(rejected.stdout)
        assert rejected.returncode != 0 and int(response["code"]) != 0
        assert "insufficient" in response["raw_log"].lower(), response["raw_log"]
        assert self.query("auth", "account", address) == before
        receipt = self.receipt("register-after-upgrade", self.cli(*args, *self.tx_flags))
        self.wait(lambda: self.height() > int(receipt["height"]))
        policy = self.query("pqcauth", "account", address)["policy"]
        assert policy["self_enforced"] and int(policy["current_signing_key_id"]) == 1 and int(policy["recovery_key_id"]) == 2
        self.save("registration-cli", {"generate_only": True, "dry_run": True, "cancel_exit": cancelled.returncode,
                  "rejected_exit": rejected.returncode, "check_tx_code": response["code"], "codespace": response["codespace"],
                  "account_unchanged_before_broadcast": True, "registration_txhash": receipt["txhash"], "active_policy": policy})

    def rehearse_slh_upgrade(self):
        owner = self.addresses["owner"]
        p = self.proof("factor0", 1, "signing", "register-signing", 0)
        r = self.proof("recovery0", 2, "recovery", "register-recovery", 0)
        self.tx("register-legacy", "pqcauth", "register-key", "1", p["public_key_base64"], p["proof_base64"],
                "--recovery-public-key-base64", r["public_key_base64"], "--recovery-proof-base64", r["proof_base64"])
        self.activated("current_signing_key_id", 1)
        p = self.proof("factor1", 3, "signing", "recover-signing", self.policy()["policy_version"])
        self.tx("recover-before-upgrade", "pqcauth", "recover-key", "2", "3", p["public_key_base64"],
                p["proof_base64"], "--recovery-key", "recovery0")
        pending = self.policy()
        effective = int(pending["pending_effective_height"])
        self.upgrade_registered_account()
        params = self.query("pqcauth", "params")["params"]
        assert int(params["slh_verification_gas_floor"]) > 0
        assert self.height() < effective
        self.activated("current_signing_key_id", 3)
        for h, expected in [(effective - 1, 1), (effective, 3)]:
            historical = self.query("pqcauth", "account", owner, "--height", str(h))
            assert int(historical["active_signing_key"]["key_id"]) == expected
        self.reject("retired-legacy-factor", ["tx", "pqcauth", "set-protection", "true", "--pqc-key", "factor0",
                    "--from", "owner", *self.tx_flags], "does not match")
        self.bundle("legacy-replacement-transfer", "factor1")

        # Synthetic key restricted to this rehearsal. Pass its password on stdin.
        password = os.urandom(24).hex() + "A1!\n"
        def new_slh_factor(name, role):
            path = self.root / (name + ".key")
            public = json.loads(self.cli("tx", "pqcauth", "pqc-key", "generate", path, owner, role, "--encrypt",
                                "--algorithm", "SLH-DSA-SHA2-128s", "--network-id-base64", params["network_id"],
                                "--chain-id", self.chain, stdin=password * 2))
            return path, public["public_key_sha256"]

        factor, public_hash = new_slh_factor("slh-signing", "signing")
        proof = self.proof(factor, 4, "signing", "rotate-signing", self.policy()["policy_version"], password)
        assert public_hash == proof["public_key_sha256"]
        self.tx("switch-to-slh", "pqcauth", "rotate-key", "4", proof["public_key_base64"], proof["proof_base64"],
                "--new-algorithm", "SLH-DSA-SHA2-128s", "--pqc-key", "factor1", "--acknowledge-independent-factors")
        self.activated("current_signing_key_id", 4)
        self.bundle("slh-transfer", factor, password=password)
        before = self.policy()
        for i in list(self.processes):
            self.stop(i)
        for i in range(4):
            self.start(i)
        self.ready()
        assert self.policy() == before
        self.bundle("slh-after-restart", factor, password=password)
        self.agreement("slh-restart-agreement")
        self.sync_slh_observer()

        ml, slh = "ALGORITHM_ML_DSA_65", "ALGORITHM_SLH_DSA_SHA2_128S"
        recovery, recovery_hash = new_slh_factor("slh-recovery", "recovery")
        proof = self.proof(recovery, 5, "recovery", "rotate-recovery", self.policy()["policy_version"], password)
        assert recovery_hash == proof["public_key_sha256"] and recovery_hash != public_hash
        self.tx("install-slh-recovery", "pqcauth", "rotate-recovery-key", "5", proof["public_key_base64"],
                proof["proof_base64"], "--new-algorithm", "SLH-DSA-SHA2-128s", "--pqc-key", factor,
                "--encrypted-key-file", "--acknowledge-independent-factors", stdin=password)
        self.activated("recovery_key_id", 5)
        self.cross_algorithm_recovery("slh-to-ml", 5, recovery, proof["public_key_base64"], slh,
                                      6, "factor2", ml, factor, password)

        proof = self.proof("recovery1", 7, "recovery", "rotate-recovery", self.policy()["policy_version"])
        self.tx("install-ml-recovery", "pqcauth", "rotate-recovery-key", "7", proof["public_key_base64"],
                proof["proof_base64"], "--pqc-key", "factor2", "--acknowledge-independent-factors")
        self.activated("recovery_key_id", 7)
        replacement, _ = new_slh_factor("replacement-slh-signing", "signing")
        self.cross_algorithm_recovery("ml-to-slh", 7, "recovery1", proof["public_key_base64"], ml,
                                      8, replacement, slh, "factor2", password)

    def transfer_state(self):
        owner = self.addresses["owner"]
        account = self.query("auth", "account-info", owner)["info"]
        assert account["address"] == owner
        return {"sequence": int(account["sequence"]), "owner": self.balance(owner),
                "recipient": self.recipient_balance()}

    def signed_pending_transfer(self, label, factor, password, active, policy):
        owner = self.addresses["owner"]
        signed = self.bundle(label, factor, broadcast=False, password=password)
        signature = json.loads(signed.read_text())["signature_base64"]
        unsigned = json.loads((self.evidence / (label + "-unsigned.json")).read_text())
        assert not unsigned["body"]["extension_options"]
        unsigned["body"]["extension_options"] = [{
            "@type": "/doravota.pqcauth.v1.ExtensionPQCAuth", "format_version": 1,
            "signatures": [{"signer": owner, "signer_index": 0, "key_id": active["key_id"],
                            "algorithm": active["algorithm"], "policy_version": policy["policy_version"],
                            "signature": signature}]}]
        attached = self.save(label + "-attached", unsigned)
        tx = json.loads(self.cli("tx", "sign", attached, "--from", "owner", "--chain-id", self.chain,
                                 "--node", self.endpoint, "--keyring-backend", "test"))
        path = self.save(label + "-classically-signed", tx)
        encoded = self.cli("tx", "encode", path).strip()
        return path, encoded, int(tx["auth_info"]["signer_infos"][0]["sequence"])

    def raw_tx_rpc(self, method, encoded, node):
        request = urllib.request.Request(f"http://127.0.0.1:{self.base + 100 * node}/",
                  json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                              "params": {"tx": encoded}}).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.load(response)["result"]

    def cross_algorithm_recovery(self, label, recovery_id, recovery, recovery_pub, old_algo,
                                 new_id, replacement, new_algo, old_signer, password):
        owner = self.addresses["owner"]
        slh = "ALGORITHM_SLH_DSA_SHA2_128S"
        old_password = password if old_algo == slh else None
        new_password = password if new_algo == slh else None
        account = self.query("pqcauth", "account", owner)
        old = account["active_signing_key"]
        registered = self.query("pqcauth", "key", owner, recovery_id)["key"]
        assert int(account["policy"]["recovery_key_id"]) == recovery_id
        assert registered["role"] == "KEY_ROLE_RECOVERY" and registered["algorithm"] == old_algo
        assert registered["public_key"] == recovery_pub and registered["status"] == "KEY_STATUS_LIVE"
        assert old["role"] == "KEY_ROLE_SIGNING" and old["algorithm"] == old_algo
        assert old["public_key"] != recovery_pub
        proof = self.proof(replacement, new_id, "signing", "recover-signing",
                           account["policy"]["policy_version"], new_password)
        start = self.transfer_state()
        receipt = self.tx(label + "-recover", "pqcauth", "recover-key", recovery_id, new_id,
                          proof["public_key_base64"], proof["proof_base64"], "--new-algorithm",
                          "SLH-DSA-SHA2-128s" if new_password else "ML-DSA-65", "--recovery-key", recovery,
                          "--acknowledge-independent-factors", *(["--encrypted-key-file"] if old_password else []),
                          stdin=old_password)
        msg = receipt["tx"]["body"]["messages"][0]
        pending = self.policy()
        effective = int(pending["pending_effective_height"])
        assert effective == int(receipt["height"]) + int(msg["expected_recovery_delay_blocks"])
        assert int(msg["recovery_key_id"]) == recovery_id and msg["recovery_signature"]
        assert int(pending["pending_signing_key_id"]) == new_id
        waiting = self.transfer_state()
        assert waiting == {"sequence": start["sequence"] + 1, "owner": start["owner"] - 100000,
                           "recipient": start["recipient"]}
        path, raw, seq = self.signed_pending_transfer(label + "-old-transfer", old_signer, old_password, old, pending)
        digest = hashlib.sha256(base64.b64decode(raw, validate=True)).hexdigest().upper()
        assert seq == waiting["sequence"]
        # Direct ABCI CheckTx on one validator checks both signatures without adding to its mempool.
        before = self.raw_tx_rpc("check_tx", raw, 3)
        assert int(before.get("code", 0)) == 0, before
        checked_height = int(self.rpc("status", 3)["sync_info"]["latest_block_height"])
        assert checked_height < effective
        self.activated("current_signing_key_id", new_id)
        boundaries = []
        for h, key_id, algo, public in [(effective - 1, int(old["key_id"]), old_algo, old["public_key"]),
                                        (effective, new_id, new_algo, proof["public_key_base64"])]:
            historical = self.query("pqcauth", "account", owner, "--height", h)
            key = historical["active_signing_key"]
            assert (int(key["key_id"]), key["algorithm"], key["public_key"]) == (key_id, algo, public)
            assert key["role"] == "KEY_ROLE_SIGNING" and int(historical["policy"]["recovery_key_id"]) == recovery_id
            boundaries.append({"height": h, "key_id": key_id, "algorithm": algo,
                               "public_key_sha256": hashlib.sha256(base64.b64decode(public)).hexdigest()})
        assert self.transfer_state() == waiting
        self.cli("tx", "validate-signatures", path, "--chain-id", self.chain, "--node", self.endpoint)
        rejected = self.raw_tx_rpc("broadcast_tx_sync", raw, 0)
        assert rejected["hash"] == digest and int(rejected["code"]) == 12, rejected
        assert rejected["codespace"] == "pqcauth" and "key or policy mismatch at signer index 0" in rejected["log"]
        assert self.transfer_state() == waiting
        delivered = self.bundle(label + "-new-transfer", replacement, password=new_password)
        auth, = delivered["tx"]["body"]["extension_options"][0]["signatures"]
        assert (int(auth["key_id"]), auth["algorithm"]) == (new_id, new_algo)
        assert int(delivered["tx"]["auth_info"]["signer_infos"][0]["sequence"]) == seq
        end = self.transfer_state()
        assert end == {"sequence": seq + 1, "owner": waiting["owner"] - 100007, "recipient": waiting["recipient"] + 7}
        self.agreement(label + "-agreement")
        self.save(label + "-boundary", {"boundaries": boundaries, "recovery_key_id": recovery_id,
                  "recovery_algorithm": registered["algorithm"], "recovery_role": registered["role"],
                  "recovery_public_key_sha256": hashlib.sha256(base64.b64decode(recovery_pub)).hexdigest(),
                  "recovery_tx": receipt["txhash"], "old_tx": digest, "preswitch_check_height": checked_height,
                  "preswitch_check_code": 0, "classic_signature_verified_after_switch": True, "sequence": seq,
                  "rejected": rejected, "new_tx": delivered["txhash"], "before_request": start,
                  "after_request_and_rejection": waiting, "after_transfer": end})

    def sync_slh_observer(self):
        # A fifth, empty, non-voting node must restore from a served snapshot.
        floor_height = self.height()
        self.wait(lambda: self.height() >= floor_height + 10)
        height = self.height() - 2
        trust_hash = self.rpc(f"block?height={height}")["block_id"]["hash"]
        self.cli("init", "snapshot-observer", "--chain-id", self.chain, "--default-denom", "peaka", node=4)
        config = self.root / "node4/config"
        (config / "genesis.json").write_bytes((self.root / "node0/config/genesis.json").read_bytes())
        path = config / "config.toml"
        text = path.read_text().replace("allow_duplicate_ip = false", "allow_duplicate_ip = true").replace("addr_book_strict = true", "addr_book_strict = false")
        start = text.index("[statesync]")
        end = text.index("\n[", start + 1)
        section = text[start:end]
        for field, value in {
            "enable": "true", "rpc_servers": f'"http://127.0.0.1:{self.base},http://127.0.0.1:{self.base+100}"',
            "trust_height": str(height), "trust_hash": f'"{trust_hash}"', "discovery_time": '"5s"',
        }.items():
            section, count = re.subn(rf"(?m)^{field} = .*?$", f"{field} = {value}", section)
            if count != 1:
                raise ValueError(f"could not configure state sync field {field}")
        path.write_text(text[:start] + section + text[end:])
        self.start(4)
        log = Path(self.logs[-1].name)
        self.wait(lambda: "Snapshot restored" in log.read_text(), seconds=180)
        agreed = self.height()
        self.wait(lambda: int(self.rpc("status", 4)["sync_info"]["latest_block_height"]) > agreed)
        reference = self.rpc(f"block?height={agreed+1}")["block"]["header"]["app_hash"]
        assert self.rpc(f"block?height={agreed+1}", 4)["block"]["header"]["app_hash"] == reference
        query = ["query", "pqcauth", "account", self.addresses["owner"], "--height", str(agreed), "--output", "json"]
        observed = json.loads(self.cli(*query, "--node", f"tcp://127.0.0.1:{self.base+400}", node=4))
        assert observed == json.loads(self.cli(*query, "--node", self.endpoint))
        assert int(observed["active_signing_key"]["key_id"]) == 4
        self.save("slh-state-sync", {"trusted_height": height, "trusted_hash": trust_hash,
                                     "state_height": agreed, "app_hash": reference, "account": observed})

    def lifecycle(self):
        self.tx("pre-enrollment-authz", "authz", "grant", self.addresses["recipient"],
                "generic", "--msg-type", "/cosmos.bank.v1beta1.MsgSend")
        self.tx("pre-enrollment-feegrant", "feegrant", "grant", self.addresses["owner"],
                self.addresses["recipient"], "--spend-limit", "1000000peaka")
        p = self.proof("factor0", 1, "signing", "register-signing", 0)
        r = self.proof("recovery0", 2, "recovery", "register-recovery", 0)
        self.tx("register", "pqcauth", "register-key", "1", p["public_key_base64"], p["proof_base64"],
                "--recovery-public-key-base64", r["public_key_base64"], "--recovery-proof-base64", r["proof_base64"])
        self.activated("current_signing_key_id", 1)
        if self.binary != self.candidate:
            self.upgrade_registered_account()
            self.check_registration_cli()
        self.delegated_use("after-enrollment")
        self.bundle("offline-transfer", "factor0")
        stale = self.bundle("pre-rotation", "factor0", broadcast=False)
        p = self.proof("factor1", 3, "signing", "rotate-signing", self.policy()["policy_version"])
        self.tx("rotate-signing", "pqcauth", "rotate-key", "3", p["public_key_base64"], p["proof_base64"], "--pqc-key", "factor0")
        self.activated("current_signing_key_id", 3)
        self.reject("stale-bundle-rejected", ["tx", "pqcauth", "broadcast-bundle", stale, *self.bundle_flags], "sequence")
        self.reject("old-factor-rejected", ["tx", "pqcauth", "set-protection", "true", "--pqc-key", "factor0", "--from", "owner", *self.tx_flags], "does not match")
        self.bundle("rotated-transfer", "factor1")
        p = self.proof("recovery1", 4, "recovery", "rotate-recovery", self.policy()["policy_version"])
        self.tx("rotate-recovery", "pqcauth", "rotate-recovery-key", "4", p["public_key_base64"], p["proof_base64"], "--pqc-key", "factor1")
        self.activated("recovery_key_id", 4)
        p = self.proof("factor2", 5, "signing", "recover-signing", self.policy()["policy_version"])
        args = ["pqcauth", "recover-key", "4", "5", p["public_key_base64"], p["proof_base64"]]
        self.reject("old-recovery-rejected", ["tx", *args, "--recovery-key", "recovery0", "--from", "owner", *self.tx_flags], "does not match")
        self.tx("request-recovery-cancel", *args, "--recovery-key", "recovery1")
        pending = self.policy()
        assert int(pending["current_signing_key_id"]) == 3
        self.tx("cancel-recovery", "pqcauth", "cancel-recovery", "5", pending["pending_policy_version"], "--pqc-key", "factor1")
        cancel_height = int(pending["pending_effective_height"])
        self.wait(lambda: self.height() > cancel_height)
        assert int(self.policy()["current_signing_key_id"]) == 3
        p = self.proof("factor3", 6, "signing", "recover-signing", self.policy()["policy_version"])
        self.tx("request-recovery-activate", "pqcauth", "recover-key", "4", "6", p["public_key_base64"], p["proof_base64"], "--recovery-key", "recovery1")
        pending = self.policy()
        assert int(pending["current_signing_key_id"]) == 3
        self.save("pending-recovery", pending)
        self.reject("early-factor-rejected", ["tx", "pqcauth", "set-protection", "true", "--pqc-key", "factor3", "--from", "owner", *self.tx_flags], "does not match")
        # Restart while the recovery is pending, then wait for the exact boundary.
        for i in list(self.processes):
            self.stop(i)
        for i in range(4):
            self.start(i)
        self.ready()
        self.activated("current_signing_key_id", 6)
        self.bundle("recovered-transfer", "factor3")
        self.delegated_use("after-recovery-and-restart")
        self.reject("pre-recovery-factor-rejected", ["tx", "pqcauth", "set-protection", "true", "--pqc-key", "factor1", "--from", "owner", *self.tx_flags], "does not match")
        self.reject("classic-only-rejected", ["tx", "bank", "send", self.addresses["owner"], self.addresses["recipient"], "1peaka", "--from", "owner", *self.tx_flags], "PQC")
        self.agreement("lifecycle-agreement")

    def load(self):
        started = time.monotonic()
        first_height = self.height()
        for round_id in range(self.rounds):
            if round_id == 1:
                self.stop(3)
            if round_id == 3:
                self.start(3)
                self.ready()
            def native(i):
                return self.tx(f"load-{round_id}-native-{i}", "bank", "send", self.addresses[f"native{i}"],
                               self.addresses["recipient"], "1peaka", sender=f"native{i}")
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(native, range(8)))
            self.tx(f"load-{round_id}-classic", "bank", "send", self.addresses["val0"], self.addresses["recipient"], "1peaka", sender="val0")
            self.bundle(f"load-{round_id}-hybrid", "factor3")
        self.agreement("load-agreement")
        last_height = self.height()
        blocks = []
        for height in range(first_height + 1, last_height + 1):
            block = self.rpc(f"block?height={height}")["block"]
            blocks.append({"height": height, "time": block["header"]["time"], "tx_count": len(block["data"].get("txs") or [])})
        self.save("load-metrics", {"rounds": self.rounds, "successful_transfers": self.rounds * 10,
                  "elapsed_seconds": time.monotonic() - started, "blocks": blocks,
                  "scope": "bounded mixed traffic with 1 of 4 validators offline during rounds 1 and 2; not a throughput benchmark or long soak"})
        native_per_height = {}
        for record in self.records:
            if record["operation"].startswith("load-") and "-native-" in record["operation"]:
                height = record["height"]
                native_per_height[height] = native_per_height.get(height, 0) + 1
        self.save("native-inclusion-counts", native_per_height)

    def history_churn(self):
        # Keep key 6 active while newer cancelled recovery keys exceed the
        # default retention (16), then retire key 6 after those higher IDs.
        for key_id in range(7, 24):
            factor = f"cancelled-{key_id}"
            self.key(factor, "ml_dsa_65")
            p = self.proof(factor, key_id, "signing", "recover-signing", self.policy()["policy_version"])
            self.tx(f"history-request-{key_id}", "pqcauth", "recover-key", "4", str(key_id),
                    p["public_key_base64"], p["proof_base64"], "--recovery-key", "recovery1")
            pending = self.policy()
            self.tx(f"history-cancel-{key_id}", "pqcauth", "cancel-recovery", str(key_id),
                    pending["pending_policy_version"], "--pqc-key", "factor3")
        account = self.query("pqcauth", "account", self.addresses["owner"])
        self.save("history-before-rotation", account)
        assert int(account["next_key_id"]) == 24, account
        assert int(account["policy"]["current_signing_key_id"]) == 6
        history = next(h for h in account["key_histories"] if h["role"] == "KEY_ROLE_SIGNING")
        assert int(history["last_compacted_key_id"]) > 6, history
        count_before = int(history["compacted_count"])
        old_factor = "factor3"
        for key_id in (24, 25):
            factor = f"history-final-{key_id}"
            self.key(factor, "ml_dsa_65")
            p = self.proof(factor, key_id, "signing", "rotate-signing", self.policy()["policy_version"])
            self.tx(f"history-rotate-{key_id}", "pqcauth", "rotate-key", str(key_id),
                    p["public_key_base64"], p["proof_base64"], "--pqc-key", old_factor)
            self.activated("current_signing_key_id", key_id)
            old_factor = factor
        self.bundle("history-post-rotation-transfer", old_factor)
        account = self.query("pqcauth", "account", self.addresses["owner"])
        keys = self.query("pqcauth", "keys", self.addresses["owner"])
        self.save("history-after-rotation", {"account": account, "keys": keys})
        history = next(h for h in account["key_histories"] if h["role"] == "KEY_ROLE_SIGNING")
        assert int(history["compacted_count"]) > count_before, history
        assert all(int(k["key_id"]) != 6 for k in keys["keys"]), keys
        assert not keys.get("pagination", {}).get("next_key"), keys
        self.agreement("history-agreement")
        for i in list(self.processes):
            self.stop(i)
        for i in range(4):
            self.start(i)
        self.ready()
        assert self.query("pqcauth", "account", self.addresses["owner"]) == account
        self.agreement("history-restart-agreement")

    def balance(self, address):
        balances = self.query("bank", "balances", address)["balances"]
        return sum(int(coin["amount"]) for coin in balances if coin["denom"] == "peaka")

    def recipient_balance(self):
        return self.balance(self.addresses["recipient"])

    def execute(self):
        try:
            self.setup()
            for i in range(4):
                self.start(i)
            self.ready()
            self.agreement("initial-agreement")
            if self.slh_upgrade:
                self.rehearse_slh_upgrade()
                self.save("result", {"status": "PASS", "records": self.records})
                return
            balance_before = self.recipient_balance()
            self.lifecycle()
            self.load()
            self.history_churn()
            balance_after = self.recipient_balance()
            # Two delegated sends add 4; their grantee pays 2 * 100000 fees.
            expected = 4 * 7 + self.rounds * (8 + 1 + 7) + 4 - 2 * 100000
            assert balance_after - balance_before == expected
            self.save("recipient-balance", {"before": str(balance_before), "after": str(balance_after),
                      "expected_increase_peaka": expected})
            self.save("result", {"status": "PASS", "chain_id": self.chain, "records": self.records,
                      "scope": "isolated synthetic network only; no public testnet, IBC counterparties or physical Ledger"})
        except BaseException:
            self.save("failure", {"traceback": traceback.format_exc(), "records": self.records})
            raise
        finally:
            for i in list(self.processes):
                self.stop(i)
            for log in self.logs:
                log.close()


if __name__ == "__main__":
    def interrupted(signum, _frame):
        raise SystemExit(f"interrupted by signal {signum}")

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--upgrade-from", help="previous dorad binary: v1.2.0 for --slh-upgrade, v1.1.1 for the legacy rehearsal")
    parser.add_argument("--slh-upgrade", action="store_true", help="rehearse v1.2.0 to SLH with a pending recovery")
    parser.add_argument("--work-dir", required=True, help="new directory; existing runs are never overwritten")
    parser.add_argument("--rpc-port", type=int, default=DEFAULT_RPC_PORT)
    parser.add_argument("--rounds", type=int, default=8)
    args = parser.parse_args()
    if args.slh_upgrade and not args.upgrade_from:
        parser.error("--slh-upgrade requires --upgrade-from pointing to v1.2.0")
    if not 1025 <= args.rpc_port <= 65000 or not 4 <= args.rounds <= 100:
        parser.error("rpc-port must be 1025..65000; rounds must be 4..100")
    Rehearsal(args).execute()
