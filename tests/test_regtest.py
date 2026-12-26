"""The whole app with a real monerod on a private Regtest chain, a real miner and real wallets.

    MONEROD=/path/to/monerod  WALLET_RPC=/path/to/monero-wallet-rpc  RANDOMX_LIB=/path/to/librandomx.so
    MINER='/path/to/miner <options> -o {pool} -u rig1'
    python3 -m unittest tests.test_regtest

Takes about a minute. The miner needs the memory for a RandomX dataset (2 GB).
"""
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "server"))
import monero  # noqa: E402

# like the password Umbrel's Monero Node makes: 32 random bytes in URL-safe base64
USER, PASSWORD = "monero", "pXQ-7m_Vb0zq3kT1c9yJrW5eLh2NfUaG8sDoHiKx4M8="
NEEDED = ("MONEROD", "WALLET_RPC", "RANDOMX_LIB", "MINER")


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


@unittest.skipUnless(all(os.environ.get(n) for n in NEEDED), "needs " + ", ".join(NEEDED))
class RegtestTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.rpc_port, p2p, self.web, self.stratum, wallet = free_ports(5)
        self.monerod = [os.environ["MONEROD"], "--regtest", "--keep-fakechain", "--offline", "--fixed-difficulty", "800",
                        "--data-dir", self.dir.name + "/node", "--rpc-bind-port=%d" % self.rpc_port,
                        "--rpc-bind-ip=127.0.0.1", "--p2p-bind-port=%d" % p2p, "--no-zmq", "--non-interactive",
                        "--rpc-login=%s:%s" % (USER, PASSWORD)]
        self.node = self.run_program("node", self.monerod)
        self.rpc = monero.NodeRpc("127.0.0.1", self.rpc_port, USER, PASSWORD)
        self.until(lambda: self.rpc.top_hash(), "monerod")
        self.run_program("datum", [sys.executable, os.path.join(HERE, "..", "server", "server.py")], dict(
            os.environ, BIND="127.0.0.1", DATA_DIR=self.dir.name, WEB_PORT=str(self.web),
            STRATUM_PORT=str(self.stratum), NODE_HOST="127.0.0.1", NODE_RPC_PORT=str(self.rpc_port),
            NODE_RPC_USER=USER, NODE_RPC_PASS=PASSWORD, PYTHONDONTWRITEBYTECODE="1"))
        self.run_program("wallet", [
            os.environ["WALLET_RPC"], "--daemon-address=127.0.0.1:%d" % self.rpc_port, "--trusted-daemon",
            "--daemon-login=%s:%s" % (USER, PASSWORD), "--rpc-bind-port=%d" % wallet, "--disable-rpc-login",
            "--wallet-dir=" + self.dir.name, "--allow-mismatched-daemon-version",
            "--log-file=" + self.dir.name + "/wallet-rpc.log"])
        self.wallet = monero.NodeRpc("127.0.0.1", wallet)
        self.until(lambda: self.wallet.call("get_version"), "the wallet")

    def run_program(self, name, command, environ=None):
        out = open(os.path.join(self.dir.name, name + ".log"), "a")
        proc = subprocess.Popen(command, env=environ, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)

        def stop():
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            out.close()
        self.addCleanup(stop)
        return proc

    def until(self, check, what, timeout=60):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                value = check()
            except (OSError, monero.RpcError):
                value = None
            if value:
                return value
            time.sleep(0.2)
        logs = ""
        for name in ("datum", "miner"):
            path = os.path.join(self.dir.name, name + ".log")
            if os.path.exists(path):
                with open(path, errors="replace") as f:
                    logs += "\n--- %s\n%s" % (name, f.read()[-2500:])
        raise AssertionError("timed out waiting for " + what + logs)

    def http(self, path, body=None):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.web, path), body and json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def status(self):
        return self.http("/api/status")[1]

    def balance(self, name):
        self.wallet.call("open_wallet", {"filename": name})
        self.wallet.call("refresh", timeout=60)
        return self.wallet.call("get_balance")["balance"]

    def test_mining(self):
        addresses = {}
        for name in ("first", "second"):
            self.wallet.call("create_wallet", {"filename": name, "language": "English"}, 60)
            addresses[name] = self.wallet.call("get_address")["address"]
        self.assertEqual(self.until(self.status, "the app")["state"], "setup")
        sub = self.wallet.call("create_address")["address"]
        code, answer = self.http("/api/payout", {"address": sub})
        self.assertEqual(code, 400)
        self.assertIn("subaddress", answer["error"])
        self.assertEqual(self.http("/api/payout", {"address": addresses["first"]})[0], 200)
        self.until(lambda: self.status()["state"] == "ready", "work")

        self.run_program("miner", shlex.split(os.environ["MINER"].format(pool="127.0.0.1:%d" % self.stratum)))
        self.until(lambda: self.status()["blocksFound"] >= 2, "two blocks", 120)

        # changing the address and restarting monerod, both while mining
        self.assertEqual(self.http("/api/payout", {"address": addresses["second"]})[0], 200)
        changed = len(self.status()["blocks"])
        self.until(lambda: self.status()["blocksFound"] > changed, "a block for the new address", 120)
        self.node.terminate()
        self.node.wait(60)
        self.until(lambda: self.status()["state"] == "waiting", "the app to notice")
        self.run_program("node", self.monerod)
        found = self.status()["blocksFound"]
        self.until(lambda: self.status()["blocksFound"] > found + 1, "blocks after the restart", 120)

        self.until(lambda: (self.status()["blocks"][-1]["confirmations"] or 0) > 1, "confirmations")
        s = self.status()
        self.assertEqual({b["result"] for b in s["blocks"]}, {"accepted"})
        self.assertEqual((s["workers"][0]["name"], s["workers"][0]["invalid"]), ("rig1", 0))
        self.assertGreater(s["hashrate"]["10m"], 0)
        first, second = self.balance("first"), self.balance("second")
        self.assertGreater(first, 0)
        self.assertGreater(second, 0)
        # every coin on this chain was paid to one of the two wallets
        height = self.rpc.call("get_block_count")["count"]
        paid = self.rpc.call("get_coinbase_tx_sum", {"height": 1, "count": height - 1})["emission_amount"]
        self.assertGreaterEqual(self.balance("first") + self.balance("second"), paid)
        print("\n%d blocks found, all accepted; wallets got %.4f and %.4f XMR; shares %s" % (
            s["blocksFound"], first / 1e12, second / 1e12,
            {k: s["workers"][0][k] for k in ("accepted", "stale", "invalid")}))


if __name__ == "__main__":
    unittest.main()
