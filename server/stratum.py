"""A solo-mining stratum server for Monero, for xmrig-style miners and proxies.

It takes block templates from monerod, gives every miner its own version of them, checks the shares
they send back, and submits any share that solves the block. The login only names the miner.
"""

import asyncio
import collections
import concurrent.futures
import ctypes
import itertools
import json
import logging
import os
import struct
import threading
import time

from monero import RpcError, Template, Unreachable, block_id

log = logging.getLogger("monero-datum")

MAX64 = 0xFFFFFFFFFFFFFFFF
BLOCK_SECONDS = 120

DEFAULTS = {
    "host": "0.0.0.0", "port": 3361,
    "poll-interval": 0.5,           # seconds between looks at the node's newest block
    "template-refresh": 20,         # seconds until new work with the latest transactions
    "node-timeout": 300,            # stop mining after the node has been away for this long
    "start-difficulty": 20000,      # for a miner not seen before; vardiff adjusts it from there
    "min-difficulty": 500,
    "vardiff": {"target-time": 30, "retarget-time": 90, "variance": 0.3},
    "max-connections": 256,
    "max-invalid-shares": 25,       # disconnect a miner after this many in a row
    "idle-timeout": 600,            # disconnect a miner silent for this long
    "randomx-lib": None,            # librandomx.so, to check the shares
    "blocks-file": None,
}


def target64_hex(diff):
    return struct.pack("<Q", MAX64 // max(1, int(diff))).hex()


def is_hex(s, length):
    if not isinstance(s, str) or len(s) != length:
        return False
    try:
        return len(bytes.fromhex(s)) * 2 == length
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# RandomX, to check shares
# --------------------------------------------------------------------------- #
class RandomX:
    FLAG_JIT = 8

    def __init__(self, path, jit):
        lib = self.lib = ctypes.CDLL(path)
        pointer, size = ctypes.c_void_p, ctypes.c_size_t
        for name, result, args in (
                ("get_flags", ctypes.c_int, []),
                ("alloc_cache", pointer, [ctypes.c_int]),
                ("init_cache", None, [pointer, ctypes.c_char_p, size]),
                ("create_vm", pointer, [ctypes.c_int, pointer, pointer]),
                ("vm_set_cache", None, [pointer, pointer]),
                ("calculate_hash", None, [pointer, ctypes.c_char_p, size, ctypes.c_char_p])):
            function = getattr(lib, "randomx_" + name)
            function.restype, function.argtypes = result, args
        flags = lib.randomx_get_flags()
        if not jit:
            flags &= ~self.FLAG_JIT
        self.lock = threading.Lock()
        self.key = self.vm = None
        self.flags = flags
        self.cache = lib.randomx_alloc_cache(flags)
        if not self.cache:
            raise RuntimeError("not enough memory")
        # RandomX's own test vector
        if self.hash(b"test key 000", b"This is a test").hex() != \
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f":
            raise RuntimeError("wrong test hash")

    def hash(self, key, data):
        with self.lock:
            if key != self.key:
                self.lib.randomx_init_cache(self.cache, key, len(key))
                if self.vm:
                    self.lib.randomx_vm_set_cache(self.vm, self.cache)
                self.key = key
            if not self.vm:
                self.vm = self.lib.randomx_create_vm(self.flags, self.cache, None)
                if not self.vm:
                    raise RuntimeError("can't create a RandomX VM")
            out = ctypes.create_string_buffer(32)
            self.lib.randomx_calculate_hash(self.vm, data, len(data), out)
            return out.raw


def load_randomx(path):
    for jit in (True, False):           # some systems forbid the memory the JIT needs
        try:
            checker = RandomX(path, jit)
            log.info("checking shares with RandomX (%s)", "JIT" if jit else "interpreter")
            return checker
        except (OSError, RuntimeError, AttributeError) as e:
            log.warning("RandomX %s not usable: %s", "JIT" if jit else "interpreter", e)
    return None


# --------------------------------------------------------------------------- #
# miners
# --------------------------------------------------------------------------- #
class Window:
    """Shares of the last hour, to work out a hashrate."""

    def __init__(self):
        self.shares = collections.deque()
        self.started = time.time()

    def add(self, diff):
        self.shares.append((time.time(), diff))

    def rate(self, seconds):
        now = time.time()
        while self.shares and self.shares[0][0] < now - 3600:
            self.shares.popleft()
        span = min(seconds, max(60, now - self.started))
        return sum(d for t, d in self.shares if t >= now - seconds) / span


class Worker:
    """What is known about a miner's name, across its connections."""

    def __init__(self, name):
        self.name = name
        self.accepted = self.stale = self.invalid = 0
        self.last_share = 0
        self.window = Window()
        self.diff = None                # where vardiff left it


class Job:
    __slots__ = ("id", "template", "extra", "blob", "diff", "nonces")

    def __init__(self, jid, template, extra, diff):
        self.id, self.template, self.extra, self.diff = jid, template, extra, diff
        self.blob = template.hashing_blob(extra)
        self.nonces = set()


class Miner:
    def __init__(self, server, reader, writer, sid):
        self.server, self.reader, self.writer, self.sid = server, reader, writer, sid
        self.ip = (writer.get_extra_info("peername") or ("?",))[0]
        self.worker = None              # set by the login
        self.name = self.ip
        self.agent = ""
        self.jobs = collections.OrderedDict()
        self.job_seq = itertools.count(1)
        self.diff = server.cfg["start-difficulty"]
        self.fixed_diff = False
        self.bad_in_row = 0
        self.vd_shares, self.vd_since = 0, time.monotonic()
        self.closed = False

    # ---- io ---------------------------------------------------------------- #
    async def send(self, obj):
        if self.closed:
            return
        try:
            self.writer.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())
            await asyncio.wait_for(self.writer.drain(), 30)
        except (OSError, asyncio.TimeoutError):
            self.close()

    async def reply(self, rid, result=None, error=None):
        await self.send({"id": rid, "jsonrpc": "2.0", "result": result,
                         "error": {"code": -1, "message": error} if error else None})

    def close(self):
        if not self.closed:
            self.closed = True
            self.writer.close()

    # ---- jobs -------------------------------------------------------------- #
    def make_job(self, template):
        # the bytes in the coinbase are different for every connection and job, so no work is repeated
        seq = next(self.job_seq) & 0xFFFFFFFF
        diff = max(1, int(min(self.diff, template.difficulty)))
        job = Job("%x-%x" % (self.sid, seq), template, struct.pack("<II", self.sid, seq), diff)
        self.jobs[job.id] = job
        while len(self.jobs) > 16:
            self.jobs.popitem(last=False)
        return {"job_id": job.id, "blob": job.blob.hex(), "target": target64_hex(diff), "algo": template.ALGO,
                "height": template.height, "seed_hash": template.seed_hash}

    async def push_job(self):
        if self.worker and not self.closed and self.server.template:
            await self.send({"jsonrpc": "2.0", "method": "job", "params": self.make_job(self.server.template)})

    def vardiff(self):
        """Adjust the difficulty. True when it changed and a new job should go out."""
        vd = self.server.cfg["vardiff"]
        if self.fixed_diff or not vd or not self.server.template:
            return False
        elapsed = time.monotonic() - self.vd_since
        if elapsed < vd["retarget-time"] and self.vd_shares < 20:
            return False
        shares, self.vd_shares, self.vd_since = self.vd_shares, 0, time.monotonic()
        ratio = vd["target-time"] * shares / max(elapsed, 0.001) if shares else 0.5
        if shares and abs(1 - ratio) < vd["variance"]:
            return False
        new = max(self.server.cfg["min-difficulty"], int(self.diff * max(0.25, min(4.0, ratio))))
        new = max(1, min(new, self.server.template.difficulty))     # never harder than a block
        if new == self.diff:
            return False
        log.info("%s: difficulty %d -> %d", self.name, self.diff, new)
        self.diff = self.worker.diff = new
        return True

    # ---- requests ---------------------------------------------------------- #
    def read_login(self, params):
        """The miner's name, and its fixed difficulty if it asks for one."""
        login, fixed = str(params.get("login") or ""), None
        head, plus, tail = login.rpartition("+")            # "name+50000"
        if plus and tail.isdigit():
            login, fixed = head, int(tail)
        for part in str(params.get("pass") or "").replace(";", ",").split(","):
            key, _, value = part.strip().partition("=")     # "d=50000"
            if key.lower() == "d" and value.isdigit():
                fixed = int(value)
        name = str(params.get("rigid") or "") or login.rpartition(".")[2]
        if name.lower() in ("", "x") or len(name) > 64:     # a bare wallet address is no name
            name = self.ip
        return name, fixed

    async def on_login(self, rid, params):
        if self.worker:
            return await self.reply(rid, error="Already logged in")
        template = self.server.template
        if template is None:
            await self.reply(rid, error="No work yet: %s" % self.server.message)
            return self.close()         # miners and proxies try again, or go to their backup pool
        self.name, fixed = self.read_login(params)
        self.agent = str(params.get("agent") or "")[:120]
        self.worker = self.server.worker(self.name)
        if fixed:
            self.diff, self.fixed_diff = max(1, fixed), True
        elif self.server.cfg["vardiff"] and self.worker.diff:
            # starting over at every reconnect would let a fast miner flood the server with easy shares
            self.diff = self.worker.diff
        algos = params.get("algo")
        if isinstance(algos, list) and algos and template.ALGO not in algos:
            log.warning("%s does not offer %s, which Monero needs", self.name, template.ALGO)
        log.info("%s logged in from %s (%s), difficulty %d", self.name, self.ip, self.agent or "no agent", self.diff)
        await self.reply(rid, {"id": "%x" % self.sid, "job": self.make_job(template),
                               "extensions": ["algo", "keepalive"], "status": "OK"})

    async def on_submit(self, rid, params):
        server, worker = self.server, self.worker
        job = self.jobs.get(params.get("job_id")) if isinstance(params.get("job_id"), str) else None
        if job is None:
            return await self.stale(rid, "Unknown job")
        nonce, result = params.get("nonce"), params.get("result")
        if not is_hex(nonce, 8) or not is_hex(result, 64):
            return await self.invalid(rid, "Malformed share")
        nonce, result = bytes.fromhex(nonce), bytes.fromhex(result)
        if nonce in job.nonces:
            return await self.invalid(rid, "Duplicate share")
        job.nonces.add(nonce)

        template = job.template
        solves = template.solved_by(result)
        if not solves and int.from_bytes(result[24:], "little") > MAX64 // job.diff:
            return await self.invalid(rid, "Low difficulty share")
        blob = template.with_nonce(job.blob, nonce)
        if not await server.check_hash(template, blob, result):
            return await self.invalid(rid, "Invalid share: wrong RandomX hash")

        if server.template is None or server.template.prev != template.prev:
            if solves:
                log.warning("%s solved block %d, but the chain had already moved on", self.name, template.height)
            return await self.stale(rid, "Block expired")
        if solves:      # answer the miner first: submitting and getting the next template take time
            server.spawn(server.submit_block(self.name, template, template.block(job.extra, nonce), block_id(blob)))

        self.bad_in_row = 0
        self.vd_shares += 1
        worker.accepted += 1
        worker.last_share = time.time()
        worker.window.add(job.diff)
        server.window.add(job.diff)
        await self.reply(rid, {"status": "OK"})
        if self.vardiff():
            await self.push_job()

    async def stale(self, rid, why):
        self.worker.stale += 1
        await self.reply(rid, error=why)

    async def invalid(self, rid, why):
        self.worker.invalid += 1
        self.bad_in_row += 1
        log.warning("%s: %s", self.name, why)
        await self.reply(rid, error=why)
        if self.bad_in_row >= self.server.cfg["max-invalid-shares"]:
            log.error("%s: %d bad shares in a row, disconnecting", self.name, self.bad_in_row)
            self.close()

    async def run(self):
        while not self.closed:
            try:
                line = await asyncio.wait_for(self.reader.readline(), self.server.cfg["idle-timeout"])
                if not line:
                    return
                msg = json.loads(line)
                method, rid = msg.get("method"), msg.get("id")
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            except asyncio.TimeoutError:
                return log.info("%s: silent for too long, disconnecting", self.name)
            except (ValueError, AttributeError, RecursionError):
                return log.warning("%s: not a stratum miner, disconnecting", self.name)
            except OSError:
                return
            if method == "login":
                await self.on_login(rid, params)
            elif self.worker is None:
                await self.reply(rid, error="Unauthenticated")
            elif method == "submit":
                await self.on_submit(rid, params)
            elif method == "keepalived":
                await self.reply(rid, {"status": "KEEPALIVED"})
            elif method == "getjob" and self.server.template:
                await self.reply(rid, self.make_job(self.server.template))
            else:
                await self.reply(rid, error="Unsupported method")


# --------------------------------------------------------------------------- #
# server
# --------------------------------------------------------------------------- #
class SoloServer:
    MAX_WORKERS = 1024
    MAX_CHECK_BACKLOG = 8

    def __init__(self, cfg, rpc):
        self.cfg = dict(DEFAULTS, **cfg)
        self.rpc = rpc
        self.address = None             # who gets paid
        self.generation = 0             # goes up when the address changes
        self.template = None
        self.fetched = 0.0
        self.message = "Waiting for Monero Node."       # why there is no work
        self.sync = {}
        self.miners = {}
        self.sids = itertools.count(1)
        self.workers = collections.OrderedDict()
        self.window = Window()
        self.solved = {}                # previous block -> "pending", "accepted" or "failed"
        self.blocks = self.load_blocks()
        self.confirmations = {}         # block hash -> confirmations, -1 when orphaned
        self.wake = asyncio.Event()     # look for work now
        self.background = set()
        self.randomx = load_randomx(self.cfg["randomx-lib"]) if self.cfg["randomx-lib"] else None
        # one thread: shares are hashed one at a time, and RPC calls keep their own threads
        self.hasher = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="randomx")
        self.checks_waiting = 0
        self.checks_warned = float("-inf")
        self.retry_pause = 3
        self.tasks, self.listener = [], None

    def worker(self, name):
        worker = self.workers.pop(name, None) or Worker(name)
        self.workers[name] = worker     # the most recent login last
        while len(self.workers) > self.MAX_WORKERS:
            self.workers.popitem(last=False)
        return worker

    def spawn(self, coro):
        task = asyncio.ensure_future(coro)
        self.background.add(task)
        task.add_done_callback(self.background.discard)

    async def in_thread(self, function, *args):
        return await asyncio.get_running_loop().run_in_executor(None, function, *args)

    async def call(self, method, params=None, timeout=15):
        return await self.in_thread(self.rpc.call, method, params, timeout)

    async def check_hash(self, template, blob, result):
        """Whether a share's hash is right. monerod checks every block itself, so when shares come in
        faster than they can be hashed, some go unchecked instead of queueing."""
        if not self.randomx:
            return True
        if self.checks_waiting >= self.MAX_CHECK_BACKLOG:
            if time.monotonic() - self.checks_warned > 300:
                self.checks_warned = time.monotonic()
                log.warning("shares arrive faster than they can be checked, some are not")
            return True
        self.checks_waiting += 1
        try:
            return result == await asyncio.get_running_loop().run_in_executor(
                self.hasher, self.randomx.hash, bytes.fromhex(template.seed_hash), blob)
        except RuntimeError as e:
            log.error("can't check a share: %s", e)
            return True
        finally:
            self.checks_waiting -= 1

    # ---- work -------------------------------------------------------------- #
    def drop_work(self):
        """Disconnect the miners, as they would go on hashing the old job. They come back by
        themselves, and get work once there is some."""
        self.template = None
        for miner in list(self.miners.values()):
            miner.close()

    def set_address(self, address):
        self.address = address
        self.generation += 1
        self.drop_work()
        self.message = "Waiting for Monero Node."
        self.wake.set()

    async def update_template(self):
        generation = self.generation
        template = Template(await self.call("get_block_template", {
            "wallet_address": self.address, "reserve_size": Template.EXTRA}))
        if generation != self.generation:
            return                      # the address changed meanwhile
        new_block = self.template is None or self.template.prev != template.prev
        if new_block:
            if self.solved.get(template.prev) == "accepted":
                log.warning("block %d is open again: the one found before is no longer in the chain", template.height)
                del self.solved[template.prev]
            log.info("working on block %d, difficulty %d, %d transactions",
                     template.height, template.difficulty, len(template.tx_hashes))
        self.template, self.fetched, self.message = template, time.monotonic(), ""
        await asyncio.gather(*(m.push_job() for m in list(self.miners.values())))

    async def template_loop(self):
        away_since, pause = None, 1
        while True:
            self.wake.clear()
            try:
                current = self.template
                if self.address and (current is None
                                     or time.monotonic() - self.fetched > self.cfg["template-refresh"]
                                     or await self.in_thread(self.rpc.top_hash) != current.prev):
                    await self.update_template()
                away_since, pause = None, 1
                wait = self.cfg["poll-interval"]
            except Exception as e:      # whatever it is, this loop must go on
                message = str(e)
                if not isinstance(e, (RpcError, ValueError)):
                    log.exception("unexpected answer from Monero Node")
                    message = "Monero Node sent an unexpected answer."
                if message == "Core is busy":
                    message = "Monero Node is still syncing."
                if message != self.message:
                    log.warning("no new work: %s", message)
                self.message = message
                away_since = away_since or time.monotonic()
                # a node that is briefly away can stay on the old block; a template this app does not
                # understand can not
                if self.template and (not isinstance(e, RpcError)
                                      or time.monotonic() - away_since > self.cfg["node-timeout"]):
                    log.error("mining is stopped")
                    self.drop_work()
                wait, pause = pause, min(10, pause * 2)
            try:
                await asyncio.wait_for(self.wake.wait(), wait)
            except asyncio.TimeoutError:
                pass

    async def vardiff_loop(self):
        while True:                     # for miners that send no shares
            await asyncio.sleep(1)
            for miner in list(self.miners.values()):
                if miner.worker and miner.vardiff():
                    await miner.push_job()

    async def sync_loop(self):
        while True:
            try:
                info = await self.call("get_info")
                height, target = int(info["height"]), int(info.get("target_height") or 0)
                self.sync = {"height": height, "target": max(height, target), "network": info.get("nettype"),
                             "synced": bool(info.get("synchronized")) and target <= height + 1,
                             "peers": info.get("outgoing_connections_count", 0) + info.get("incoming_connections_count", 0),
                             "nodeVersion": info.get("version") or None}
            except (RpcError, KeyError, ValueError, TypeError) as e:
                self.sync = {"error": str(e)}
            await asyncio.sleep(10)

    # ---- blocks ------------------------------------------------------------ #
    def load_blocks(self):
        blocks = []
        try:
            with open(self.cfg["blocks-file"] or os.devnull) as f:
                for line in f:
                    try:
                        blocks.append(json.loads(line))
                    except ValueError:
                        pass            # cut short by a power failure
        except FileNotFoundError:
            pass
        except OSError as e:
            log.error("can't read the blocks found before: %s", e)
        return [b for b in blocks if isinstance(b, dict) and "hash" in b]

    def save_block(self, entry):
        self.blocks.append(entry)
        if self.cfg["blocks-file"]:
            try:
                with open(self.cfg["blocks-file"], "a") as f:
                    # starts with a line break in case the last line was cut short
                    f.write(("\n" if f.tell() else "") + json.dumps(entry))
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                log.error("can't save the block: %s", e)

    async def submit_block(self, name, template, block, block_hash):
        if self.solved.get(template.prev) in ("pending", "accepted"):
            return                      # one solution for this height is enough
        self.solved[template.prev] = "pending"
        while len(self.solved) > 64:
            self.solved.pop(next(iter(self.solved)))
        log.warning("*** %s solved block %d: %s ***", name, template.height, block_hash)
        error = await self.deliver(template, block, block_hash)
        self.solved[template.prev] = "failed" if error else "accepted"
        if error:
            log.error("block %d was not accepted: %s", template.height, error)
        else:
            log.warning("*** block %d accepted by Monero Node ***", template.height)
        self.save_block({"time": int(time.time()), "height": template.height, "hash": block_hash, "worker": name,
                         "reward": template.reward, "result": error or "accepted"})
        self.wake.set()

    async def deliver(self, template, block, block_hash, give_up=600):
        """Submit a block. Returns why it was not accepted, or None. While the node can't be reached,
        for example because it restarts, the block is kept and sent again."""
        deadline = time.monotonic() + give_up
        while True:
            try:
                await self.call("submit_block", [block.hex()], 60)
                return None
            except Unreachable as e:
                error = str(e)
            except RpcError as e:
                # a repeated submit is refused if the first one got through and only its answer was lost
                return None if await self.in_chain(block_hash) else str(e)
            log.error("%s Keeping block %d and trying again.", error, template.height)
            await asyncio.sleep(self.retry_pause)
            if await self.in_chain(block_hash):
                return None
            if time.monotonic() > deadline:
                return error

    async def in_chain(self, block_hash):
        """The block's confirmations; 0 when it is not in the main chain; None when that is unknown."""
        try:
            header = (await self.call("get_block_header_by_hash", {"hash": block_hash}))["block_header"]
            return 0 if header["orphan_status"] else int(header["depth"]) + 1
        except Unreachable:
            return None
        except (RpcError, KeyError):
            return 0

    async def confirm_loop(self):
        while True:
            for block in self.blocks[-50:]:
                if block.get("result") == "accepted" and self.confirmations.get(block["hash"], 0) < 100:
                    count = await self.in_chain(block["hash"])
                    if count is None:
                        break
                    self.confirmations[block["hash"]] = count or -1
            await asyncio.sleep(20)

    # ---- connections ------------------------------------------------------- #
    async def on_connect(self, reader, writer):
        if len(self.miners) >= self.cfg["max-connections"]:
            return writer.close()
        sid = next(self.sids) & 0xFFFFFFFF
        miner = self.miners[sid] = Miner(self, reader, writer, sid)
        try:
            await miner.run()
        except Exception:
            log.exception("%s: connection error", miner.name)
        finally:
            miner.close()
            del self.miners[sid]
            if miner.worker:
                log.info("%s disconnected", miner.name)

    async def start(self):
        self.listener = await asyncio.start_server(self.on_connect, self.cfg["host"], self.cfg["port"], limit=16384)
        self.port = self.listener.sockets[0].getsockname()[1]
        log.info("stratum server on port %d", self.port)
        self.tasks = [asyncio.ensure_future(loop) for loop in (
            self.template_loop(), self.vardiff_loop(), self.sync_loop(), self.confirm_loop())]

    async def stop(self):
        for task in self.tasks:
            task.cancel()
        if self.listener:
            self.listener.close()
        for miner in list(self.miners.values()):
            miner.close()
