#!/usr/bin/env python3
"""
Monero Datum for umbrelOS: a solo-mining stratum server on the Monero Node app's block templates.

stratum.py is the stratum server and monero.py what it knows about Monero. This file adds the
payout address, kept in /data, and the dashboard behind Umbrel's login.
"""

import asyncio
import collections
import json
import logging
import mimetypes
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from monero import NodeRpc, check_address
from stratum import BLOCK_SECONDS, SoloServer

log = logging.getLogger("monero-datum")
PUBLIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")


def env(name, default=""):
    return os.environ.get(name) or default


class DatumServer(SoloServer):
    def __init__(self, cfg, rpc, settings_file):
        super().__init__(cfg, rpc)
        self.settings_file = settings_file
        self.address = self._load_address()

    def _load_address(self):
        try:
            with open(self.settings_file) as f:
                address = json.load(f)["payoutAddress"]
            check_address(address)
            return address
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as e:
            log.error("can't use the saved payout address: %s", e)
        return None

    def set_payout(self, address):
        """Raises ValueError when blocks can't be paid to the address."""
        network, node = check_address(address), self.sync.get("network")
        if node in ("mainnet", "testnet", "stagenet") and network != node:
            raise ValueError("That is a %s address, but Monero Node runs on %s." % (network, node))
        if address == self.address:
            return
        tmp = self.settings_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"payoutAddress": address}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.settings_file)
        log.info("block rewards go to %s", address)
        self.set_address(address)

    # ---- dashboard --------------------------------------------------------- #
    def seconds_per_block(self):
        rate = self.window.rate(600)
        return self.template.difficulty / rate if self.template and rate else None

    def blocks_found(self):
        return sum(b.get("result") == "accepted" for b in self.blocks)

    def status(self):
        live = collections.defaultdict(list)
        for miner in self.miners.values():
            if miner.worker:
                live[miner.worker].append(miner)
        workers = []
        for w in self.workers.values():
            on = live.get(w)
            workers.append({
                "name": w.name, "connections": len(on or ()), "address": on[0].ip if on else None,
                "agent": on[0].agent if on else None, "difficulty": int(on[0].diff) if on else None,
                "accepted": w.accepted, "stale": w.stale, "invalid": w.invalid, "lastShare": int(w.last_share),
                "hashrate10m": w.window.rate(600), "hashrate1h": w.window.rate(3600)})
        template, sync = self.template, self.sync
        if not self.address:
            state, message = "setup", "Enter a payout address to start mining."
        elif template and not self.message:
            state, message = "ready", "Giving out work for block %s." % format(template.height, ",")
        elif sync.get("synced") is False:
            state, message = "syncing", "Monero Node is still syncing. Mining starts when it has caught up."
        else:
            state, message = "waiting", self.message
        return {
            "state": state, "message": message, "sync": sync,
            "height": template.height if template else None,
            "transactions": len(template.tx_hashes) if template else None,
            "networkHashrate": template.difficulty / BLOCK_SECONDS if template else None,
            "hashrate": {"10m": self.window.rate(600), "1h": self.window.rate(3600)},
            "secondsPerBlock": self.seconds_per_block(),
            "miners": sum(map(len, live.values())),
            "workers": sorted(workers, key=lambda w: (not w["connections"], w["name"])),
            "blocksFound": self.blocks_found(),
            "blocks": [dict(b, confirmations=self.confirmations.get(b["hash"])) for b in self.blocks[-50:]][::-1],
            "payout": {"address": self.address, "reward": template.reward if template else None},
        }

    def widget(self):
        rate, unit = si(self.window.rate(600))
        seconds = self.seconds_per_block()
        when, when_unit = duration(seconds) if seconds else ("-", "no miners")
        return {"type": "four-stats", "refresh": "5s", "link": "", "items": [
            {"title": "Hashrate", "text": rate, "subtext": unit},
            {"title": "Miners", "text": str(sum(m.worker is not None for m in self.miners.values())), "subtext": "online"},
            {"title": "Blocks found", "text": str(self.blocks_found()), "subtext": "blocks"},
            {"title": "Time to block", "text": when, "subtext": when_unit}]}


def si(value):
    for prefix in ("", "K", "M", "G"):
        if value < 1000 or prefix == "G":
            break
        value /= 1000
    return ("%d" % value if prefix == "" or value >= 100 else "%.1f" % value), prefix + "H/s"


def duration(seconds):
    for size, name in ((365 * 86400, "years"), (86400, "days"), (3600, "hours"), (60, "minutes")):
        if seconds >= size:
            return ("%.0f" if seconds >= 100 * size else "%.1f") % (seconds / size), name
    return "%d" % seconds, "seconds"


class LogLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = collections.deque(maxlen=200)
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S"))

    def emit(self, record):
        self.lines.append(self.format(record))


class WebHandler(BaseHTTPRequestHandler):
    """The dashboard. Umbrel's app proxy asks for the Umbrel login before it gets here."""
    protocol_version = "HTTP/1.1"
    timeout = 30
    server_version, sys_version = "monero-datum", ""

    def log_message(self, *args):
        pass

    def send(self, code, body, content_type="application/json", cache="no-store"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def in_loop(self, function, *args):
        """Call a function in the stratum server's event loop, which owns all its state."""
        async def run():
            return function(*args)
        return asyncio.run_coroutine_threadsafe(run(), self.server.loop).result(30)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        datum = self.server.datum
        if path == "/api/status":
            return self.send(200, dict(self.in_loop(datum.status), stratum="%s:%d" % (self.server.device, datum.port)))
        if path == "/api/widget/stats":
            return self.send(200, self.in_loop(datum.widget))
        if path == "/api/log":
            return self.send(200, {"lines": list(self.server.lines)})
        full = os.path.realpath(os.path.join(PUBLIC, "index.html" if path == "/" else path.lstrip("/")))
        if not full.startswith(PUBLIC + os.sep) or not os.path.isfile(full):
            return self.send(404, {"error": "not found"})
        with open(full, "rb") as f:
            data = f.read()
        fonts = full.endswith(".woff2")
        self.send(200, data, "font/woff2" if fonts else mimetypes.guess_type(full)[0] or "application/octet-stream",
                  "max-age=86400" if fonts else "no-cache")

    do_HEAD = do_GET

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > 4096:
            self.close_connection = True
            return self.send(400, {"error": "bad request size"})
        raw = self.rfile.read(int(length))
        if self.path != "/api/payout":
            return self.send(404, {"error": "not found"})
        # another website can't send this content type without the browser asking first (CORS)
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self.send(415, {"error": "send JSON"})
        try:
            address = json.loads(raw)["address"].strip()
        except (ValueError, KeyError, TypeError, AttributeError):
            address = ""
        if not address:
            return self.send(400, {"error": "Enter a Monero address."})
        try:
            self.in_loop(self.server.datum.set_payout, address)
        except ValueError as e:
            return self.send(400, {"error": str(e)})
        except OSError as e:
            return self.send(500, {"error": "Can't save the address: %s" % e})
        self.send(200, {"address": address})


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            log.exception("request from %s", client_address[0])


async def run():
    lines = LogLines()
    logging.getLogger().addHandler(lines)
    data, bind = env("DATA_DIR", "/data"), env("BIND", "0.0.0.0")
    rpc = NodeRpc(env("NODE_HOST"), int(env("NODE_RPC_PORT", "18081")), env("NODE_RPC_USER"), env("NODE_RPC_PASS"))
    datum = DatumServer({"host": bind, "port": int(env("STRATUM_PORT", "3341")), "randomx-lib": env("RANDOMX_LIB"),
                         "blocks-file": os.path.join(data, "blocks.jsonl")}, rpc, os.path.join(data, "settings.json"))
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    await datum.start()
    web = WebServer((bind, int(env("WEB_PORT", "3000"))), WebHandler)
    web.datum, web.loop, web.lines = datum, asyncio.get_running_loop(), lines.lines
    web.device = env("DEVICE_DOMAIN_NAME", "umbrel.local")
    threading.Thread(target=web.serve_forever, daemon=True).start()
    log.info("dashboard on port %d", web.server_address[1])
    await stop.wait()
    log.info("stopping")
    await datum.stop()
    # Python would wait for RPC calls still running in threads. Everything worth saving is on disk.
    logging.shutdown()
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(levelname)-7s %(message)s")
    asyncio.run(run())
