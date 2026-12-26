"""Tests with a fake monerod.

    RANDOMX_LIB=/path/to/librandomx.so python3 -m unittest discover -s tests

Without RANDOMX_LIB the proof-of-work test is skipped. REQUIRE_FAST_KECCAK=1, set in the image
build, makes a missing OpenSSL Keccak an error. See test_regtest.py for tests with a real monerod.
"""
import asyncio
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "server"))
import monero  # noqa: E402
import server  # noqa: E402
import stratum  # noqa: E402

DONATIONS = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
SUBADDRESS = "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H"
with open(os.path.join(HERE, "mainnet_block.json")) as f:
    BLOCK = json.load(f)


def tree_hash(hashes):
    """A plain port of Monero's tree-hash.c, to compare merkle_branch with."""
    n = len(hashes)
    if n == 1:
        return hashes[0]
    size = 1
    while size * 2 < n:
        size *= 2
    keep = 2 * size - n
    level = hashes[:keep] + [monero.keccak256(hashes[i] + hashes[i + 1]) for i in range(keep, n, 2)]
    while len(level) > 1:
        level = [monero.keccak256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def reply(blob=None, difficulty=1, prev=None, height=None):
    """get_block_template's answer, made from the Mainnet block."""
    data = bytearray.fromhex(blob or BLOCK["blob"])
    r = monero._Reader(bytes(data))
    r.varint(), r.varint(), r.varint()
    if prev:
        data[r.at:r.at + 32] = prev
    r.take(36)
    start = r.at
    r.varint(), r.varint(), r.varint(), r.byte(), r.varint()
    for _ in range(r.varint()):
        r.varint(), r.byte(), r.take(33)
    r.varint()
    offset = r.at
    while data[offset] != 2:            # past the transaction key, to the extra nonce
        offset += 33
    offset += 2
    prefix_end = data.index(b"\x00\x7f", offset)       # RingCT type 0, 127 transactions
    root = tree_hash([monero.keccak256(monero.keccak256(bytes(data[start:prefix_end])) + monero.Template.NO_RCT)]
                     + [bytes(data[i:i + 32]) for i in range(prefix_end + 2, len(data), 32)])
    return {"height": height or BLOCK["height"], "wide_difficulty": hex(difficulty), "seed_hash": BLOCK["seed_hash"],
            "blocktemplate_blob": data.hex(), "reserved_offset": offset,
            "blockhashing_blob": (bytes(data[:start]) + root + b"\x80\x01").hex()}


class MoneroTest(unittest.TestCase):
    def test_keccak(self):
        empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        self.assertEqual(monero.python_keccak256(b"").hex(), empty)
        self.assertEqual(monero.keccak256(b"").hex(), empty)
        if os.environ.get("REQUIRE_FAST_KECCAK"):
            self.assertIs(monero.keccak256, monero.openssl_keccak256)
            for n in (1, 134, 135, 136, 137, 271, 272, 500):
                self.assertEqual(monero.python_keccak256(b"x" * n), monero.openssl_keccak256(b"x" * n))

    def test_merkle_branch(self):
        for n in range(1, 40):
            hashes = [monero.keccak256(bytes([i])) for i in range(n)]
            root = hashes[0]
            for other in monero.merkle_branch(hashes[1:]):
                root = monero.keccak256(root + other)
            self.assertEqual(root, tree_hash(hashes), n)

    def test_addresses(self):
        self.assertEqual(monero.check_address(DONATIONS), "mainnet")
        for bad, why in ((SUBADDRESS, "subaddress"), (DONATIONS[:-1] + "B", "typing error"), (DONATIONS[:-3], "."),
                         ("4" * 95, "."), ("", "not a Monero"), ("hello0", "not a Monero"), ("é" * 95, "not a Monero")):
            with self.assertRaisesRegex(ValueError, why):
                monero.check_address(bad)

    def test_mainnet_block(self):
        t = monero.Template(reply(difficulty=int(BLOCK["difficulty"], 16)))
        self.assertEqual((t.reward, len(t.tx_hashes)), (BLOCK["reward"], BLOCK["num_txes"]))
        extra = t.data[t.offset:t.offset + t.EXTRA]
        blob = t.hashing_blob(extra)
        self.assertEqual(monero.block_id(blob), BLOCK["hash"])
        nonce = blob[t.nonce_offset:t.nonce_offset + 4]
        self.assertEqual(t.block(extra, nonce).hex(), BLOCK["blob"])
        self.assertNotEqual(t.hashing_blob(bytes(8)), blob)

    @unittest.skipUnless(os.environ.get("RANDOMX_LIB"), "needs RANDOMX_LIB")
    def test_mainnet_proof_of_work(self):
        t = monero.Template(reply(difficulty=int(BLOCK["difficulty"], 16)))
        blob = t.hashing_blob(t.data[t.offset:t.offset + t.EXTRA])
        for jit in (True, False):
            pow_hash = stratum.RandomX(os.environ["RANDOMX_LIB"], jit).hash(bytes.fromhex(t.seed_hash), blob)
            self.assertTrue(t.solved_by(pow_hash))
        self.assertFalse(t.solved_by(b"\xff" * 32))

    def test_unknown_block_version_is_refused(self):
        blob = "11" + BLOCK["blob"][2:]
        with self.assertRaisesRegex(ValueError, "version 17"):
            monero.Template(dict(reply(), blocktemplate_blob=blob))

    def test_disagreement_with_monerod_is_refused(self):
        for change in ({"blockhashing_blob": "00" * 76}, {"reserved_offset": 3},
                       {"blocktemplate_blob": BLOCK["blob"][:-2]}, {"blocktemplate_blob": BLOCK["blob"] + "00"}):
            with self.assertRaises(ValueError):
                monero.Template(dict(reply(), **change))


class FakeRpc:
    def __init__(self):
        self.prev, self.height, self.difficulty = b"\x01" * 32, 100, 1 << 250
        self.error = self.submit_error = None
        self.lose_answers = 0
        self.known, self.submitted, self.paid = {}, [], []

    def next_block(self):
        self.prev, self.height = monero.keccak256(self.prev), self.height + 1

    def top_hash(self):
        if self.error:
            raise self.error
        return self.prev.hex()

    def call(self, method, params=None, timeout=15):
        if self.error:
            raise self.error
        if method == "get_block_template":
            self.paid.append(params["wallet_address"])
            return reply(prev=self.prev, height=self.height, difficulty=self.difficulty)
        if method == "get_info":
            return {"height": self.height, "target_height": 0, "synchronized": True, "nettype": "mainnet"}
        if method == "submit_block":
            if self.submit_error:
                raise self.submit_error
            if self.submitted:
                raise monero.RpcError("Block not accepted", -7)
            self.submitted.append(params[0])
            self.known[self.expected] = {"orphan_status": False, "depth": 0}
            self.next_block()
            if self.lose_answers:
                self.lose_answers -= 1
                raise monero.Unreachable("lost")
            return {"status": "OK"}
        if method == "get_block_header_by_hash":
            if params["hash"] not in self.known:
                raise monero.RpcError("not found", -5)
            return {"block_header": self.known[params["hash"]]}
        raise AssertionError(method)


class Client:
    def __init__(self, port):
        self.port, self.jobs, self.id = port, [], 0

    async def login(self, login="x", password="x", **more):
        self.r, self.w = await asyncio.open_connection("127.0.0.1", self.port)
        answer = await self.ask("login", dict({"login": login, "pass": password, "algo": ["rx/0"]}, **more))
        if answer["result"]:
            self.jobs.append(answer["result"]["job"])
        return answer

    async def ask(self, method, params):
        self.id += 1
        self.w.write(json.dumps({"id": self.id, "method": method, "params": params}).encode() + b"\n")
        while True:
            msg = json.loads(await asyncio.wait_for(self.r.readline(), 5))
            if msg.get("id") == self.id:
                return msg
            self.jobs.append(msg["params"])

    async def next_job(self):
        while True:
            msg = json.loads(await asyncio.wait_for(self.r.readline(), 5))
            if msg.get("method") == "job":
                self.jobs.append(msg["params"])
                return msg["params"]

    async def share(self, nonce, result, job=None):
        return await self.ask("submit", {"job_id": (job or self.jobs[-1])["job_id"],
                                         "nonce": struct.pack("<I", nonce).hex(), "result": result.hex()})


GOOD = b"\xff" * 24 + bytes(8)          # meets any share difficulty, but no block's


class ServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.rpc = FakeRpc()
        self.clients = []
        self.s = await self.start()
        self.s.set_payout(DONATIONS)
        await self.until(lambda: self.s.template)

    async def start(self, **cfg):
        cfg = dict({"host": "127.0.0.1", "port": 0, "poll-interval": 0.02, "vardiff": None,
                    "blocks-file": self.dir.name + "/blocks.jsonl"}, **cfg)
        s = server.DatumServer(cfg, self.rpc, self.dir.name + "/settings.json")
        s.retry_pause = 0.02
        await s.start()
        return s

    async def asyncTearDown(self):
        for c in self.clients:
            c.w.close()
        await self.s.stop()

    async def until(self, check):
        for _ in range(500):
            if check():
                return
            await asyncio.sleep(0.01)
        raise AssertionError("timed out: %s" % self.s.message)

    async def client(self, *args, **more):
        c = Client(self.s.port)
        self.clients.append(c)
        c.answer = await c.login(*args, **more)
        return c

    async def test_every_job_is_different(self):
        a, b = await self.client("rig1"), await self.client("rig2")
        self.s.wake.set()
        self.rpc.next_block()
        await a.next_job()
        jobs = [bytes.fromhex(j["blob"]) for j in (a.jobs[0], a.jobs[1], b.jobs[0])]
        self.assertEqual(len({j[43:] for j in jobs}), 3)
        self.assertEqual(len(jobs[0]), 77)
        self.assertEqual((a.jobs[0]["algo"], a.jobs[1]["height"]), ("rx/0", 101))

    async def test_shares(self):
        c = await self.client("rig1")
        self.assertEqual((await c.share(1, GOOD))["result"], {"status": "OK"})
        self.assertEqual((await c.share(1, GOOD))["error"]["message"], "Duplicate share")
        self.assertEqual((await c.share(2, b"\xff" * 32))["error"]["message"], "Low difficulty share")
        self.assertEqual((await c.ask("submit", {"job_id": [], "nonce": 1}))["error"]["message"], "Unknown job")
        self.assertEqual((await c.ask("submit", {"job_id": c.jobs[0]["job_id"], "nonce": 1}))["error"]["message"],
                         "Malformed share")
        old = c.jobs[-1]
        self.rpc.next_block()
        await c.next_job()
        self.assertEqual((await c.share(3, GOOD, old))["error"]["message"], "Block expired")
        w = self.s.status()["workers"][0]
        self.assertEqual((w["name"], w["accepted"], w["stale"], w["invalid"]), ("rig1", 1, 2, 3))
        self.assertGreater(w["hashrate10m"], 0)
        self.assertEqual(self.rpc.submitted, [])

    async def test_wrong_hash(self):
        class Checker:
            def hash(self, key, blob):
                return b"\x01" * 32
        self.s.randomx = Checker()
        c = await self.client()
        self.assertIn("wrong RandomX hash", (await c.share(1, bytes(32)))["error"]["message"])
        self.assertEqual(self.rpc.submitted, [])

    async def solve(self, c):
        template = self.s.template
        job = self.s.miners[max(self.s.miners)].jobs[c.jobs[-1]["job_id"]]
        nonce = struct.pack("<I", 7)
        self.rpc.expected = monero.block_id(template.with_nonce(job.blob, nonce))
        self.assertEqual((await c.share(7, bytes(32)))["result"], {"status": "OK"})
        return template.block(job.extra, nonce).hex()

    async def test_block(self):
        c = await self.client("rig1")
        block = await self.solve(c)
        self.assertEqual((await c.next_job())["height"], 101)       # on to the next one
        self.assertEqual(self.rpc.submitted, [block])
        self.assertEqual(self.s.blocks[-1]["result"], "accepted")
        self.assertEqual(self.s.blocks[-1]["hash"], self.rpc.expected)
        await self.s.stop()
        with open(self.dir.name + "/blocks.jsonl", "a") as f:
            f.write('\n{"height": 9, "ha')                          # a power failure
        self.s = await self.start()
        await self.until(lambda: self.s.status()["blocks"][0]["confirmations"] == 1)
        self.assertEqual((self.s.address, self.s.status()["blocksFound"]), (DONATIONS, 1))

    async def test_block_survives_a_node_restart(self):
        c = await self.client()
        self.rpc.submit_error = monero.Unreachable("restarting")
        await self.solve(c)
        await asyncio.sleep(0.1)
        self.assertEqual(self.s.blocks, [])
        self.rpc.submit_error = None
        await self.until(lambda: self.s.blocks)
        self.assertEqual((self.s.blocks[0]["result"], len(self.rpc.submitted)), ("accepted", 1))

    async def test_block_with_a_lost_answer(self):
        c = await self.client()
        self.rpc.lose_answers = 1
        await self.solve(c)
        await self.until(lambda: self.s.blocks)
        self.assertEqual((self.s.blocks[0]["result"], len(self.rpc.submitted)), ("accepted", 1))

    async def test_refused_block(self):
        c = await self.client()
        self.rpc.submit_error = monero.RpcError("Block not accepted", -7)
        await self.solve(c)
        await self.until(lambda: self.s.blocks)
        self.assertEqual((self.s.blocks[0]["result"], self.s.status()["blocksFound"]), ("Block not accepted", 0))

    async def test_payout(self):
        self.assertEqual(set(self.rpc.paid), {DONATIONS})
        await self.until(lambda: self.s.sync)
        c = await self.client()
        with self.assertRaises(ValueError):
            self.s.set_payout(SUBADDRESS)
        self.assertEqual(self.s.address, DONATIONS)
        # the address of a Stagenet wallet, on a Mainnet node
        raw = b"\x18" + monero.base58_decode(DONATIONS)[1:-4]
        raw += monero.keccak256(raw)[:4]
        stagenet = "".join(encode(raw[i:i + 8]) for i in range(0, len(raw), 8))
        with self.assertRaisesRegex(ValueError, "stagenet"):
            self.s.set_payout(stagenet)
        self.s.sync = {}
        self.s.set_payout(stagenet)
        self.assertEqual(await asyncio.wait_for(c.r.read(), 5), b"")        # no work for the old address
        await self.until(lambda: self.s.template)
        self.assertEqual(self.rpc.paid[-1], stagenet)

    async def test_no_work(self):
        self.rpc.error = monero.RpcError("Core is busy", -9)
        self.s.set_address(DONATIONS)
        await self.until(lambda: "syncing" in self.s.message)
        c = await self.client()
        self.assertIn("still syncing", c.answer["error"]["message"])
        self.assertEqual(await asyncio.wait_for(c.r.read(), 5), b"")

    async def test_mining_stops_when_the_node_stays_away(self):
        c = await self.client()
        self.rpc.error = monero.Unreachable("gone")
        await self.until(lambda: self.s.message == "gone")
        self.assertIsNotNone(self.s.template)
        self.s.cfg["node-timeout"] = 0
        self.s.wake.set()
        await self.until(lambda: self.s.template is None)
        self.assertEqual(await asyncio.wait_for(c.r.read(), 5), b"")
        self.rpc.error = None
        self.s.wake.set()
        await self.until(lambda: self.s.template)

    async def test_names_and_difficulty(self):
        for login, password, more, name, diff in (
                ("rig1", "x", {}, "rig1", 20000), (DONATIONS, "x", {}, "127.0.0.1", 20000),
                (DONATIONS + ".rig2", "x", {}, "rig2", 20000), ("x", "x", {"rigid": "rig3"}, "rig3", 20000),
                ("rig4+70000", "x", {}, "rig4", 70000), ("rig5", "d=9000", {}, "rig5", 9000)):
            c = await self.client(login, password, **more)
            miner = self.s.miners[max(self.s.miners)]
            self.assertEqual((miner.name, miner.diff), (name, diff))
            self.assertEqual(struct.unpack("<Q", bytes.fromhex(c.jobs[0]["target"]))[0], (2**64 - 1) // diff)

    async def test_vardiff_is_kept_across_connections(self):
        self.s.cfg["vardiff"] = stratum.DEFAULTS["vardiff"]
        c = await self.client("fast")
        for n in range(20):
            await c.share(n, GOOD)
        await c.next_job()
        self.assertEqual(self.s.miners[max(self.s.miners)].diff, 80000)
        await self.client("fast")
        self.assertEqual(self.s.miners[max(self.s.miners)].diff, 80000)

    async def test_garbage(self):
        for junk in (b"GET / HTTP/1.1\r\n\r\n", b"[1]\n", b"\xff\xfe\n", b"[" * 9000 + b"\n", b"x" * 40000):
            r, w = await asyncio.open_connection("127.0.0.1", self.s.port)
            w.write(junk)
            try:
                self.assertEqual(await asyncio.wait_for(r.read(), 5), b"")
            except ConnectionError:
                pass
            w.close()
        await self.client()

    async def test_widget(self):
        self.assertEqual([i["text"] for i in self.s.widget()["items"]], ["0", "0", "0", "-"])
        await (await self.client()).share(1, GOOD)
        json.dumps([self.s.widget(), self.s.status()])


def encode(raw):
    number, out = int.from_bytes(raw, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        out = monero.B58[digit] + out
    return out.rjust({8: 11, 5: 7}[len(raw)], "1")


if __name__ == "__main__":
    unittest.main()
