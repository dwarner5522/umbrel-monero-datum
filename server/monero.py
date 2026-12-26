"""What the stratum server needs to know about Monero. Standard library only.

  * Keccak-256 with the original padding (hashlib's sha3_256 pads differently)
  * addresses
  * monerod's RPC, which asks for HTTP digest authentication
  * block templates: a different coinbase, and so different work, for every miner
"""

import hashlib
import http.client
import itertools
import json
import os
import re
import struct
import threading

M64 = (1 << 64) - 1
RC = (0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)


def _rho_pi():
    """(source lane, destination lane, rotation) for the rho and pi steps."""
    steps, x, y = [(0, 0, 0)], 1, 0
    for t in range(24):
        steps.append((x + 5 * y, y + 5 * ((2 * x + 3 * y) % 5), (t + 1) * (t + 2) // 2 % 64))
        x, y = y, (2 * x + 3 * y) % 5
    return [(src, rot) for src, dst, rot in sorted(steps, key=lambda s: s[1])]


RHO_PI = _rho_pi()


def _permute(a):
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[x - 1] ^ ((c[(x + 1) % 5] << 1 | c[(x + 1) % 5] >> 63) & M64) for x in range(5)]
        b = []
        for src, rot in RHO_PI:
            v = a[src] ^ d[src % 5]
            b.append((v << rot | v >> (64 - rot)) & M64)
        a = []
        for y in (0, 5, 10, 15, 20):
            b0, b1, b2, b3, b4 = b[y:y + 5]
            a += (b0 ^ (~b1 & b2), b1 ^ (~b2 & b3), b2 ^ (~b3 & b4), b3 ^ (~b4 & b0), b4 ^ (~b0 & b1))
        a[0] ^= rc
    return a


def python_keccak256(data):
    pad = 136 - len(data) % 136
    data += b"\x81" if pad == 1 else b"\x01" + bytes(pad - 2) + b"\x80"
    state = [0] * 25
    for at in range(0, len(data), 136):
        for i, lane in enumerate(struct.unpack_from("<17Q", data, at)):
            state[i] ^= lane
        state = _permute(state)
    return struct.pack("<4Q", *state[:4])


def openssl_keccak256(data):
    return hashlib.new("keccak-256", data).digest()


def _pick_keccak():
    """OpenSSL has it since version 3.2, and is hundreds of times faster. Every miner's work takes
    several hashes, so with many miners the Python version delays new jobs."""
    try:
        if openssl_keccak256(b"monero") == python_keccak256(b"monero"):
            return openssl_keccak256
    except ValueError:
        pass
    return python_keccak256


keccak256 = _pick_keccak()


def write_varint(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


# --------------------------------------------------------------------------- #
# addresses
# --------------------------------------------------------------------------- #
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_SIZES = {0: 0, 2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}     # characters -> bytes
ADDRESS_TAGS = {18: ("mainnet", "standard"), 19: ("mainnet", "integrated"), 42: ("mainnet", "subaddress"),
                53: ("testnet", "standard"), 54: ("testnet", "integrated"), 63: ("testnet", "subaddress"),
                24: ("stagenet", "standard"), 25: ("stagenet", "integrated"), 36: ("stagenet", "subaddress")}


def base58_decode(text):
    out = b""
    for at in range(0, len(text), 11):
        block, number = text[at:at + 11], 0
        for c in block:
            number = number * 58 + B58.index(c)             # ValueError: not a base58 character
        out += number.to_bytes(B58_SIZES[len(block)], "big")
    return out


def check_address(address):
    """The network of an address that blocks can be mined to. Raises ValueError saying what is wrong."""
    try:
        raw = base58_decode(address)
        network, kind = ADDRESS_TAGS[raw[0]]
    except (ValueError, KeyError, IndexError, OverflowError):
        raise ValueError("That is not a Monero address.") from None
    if len(raw) != (77 if kind == "integrated" else 69) or keccak256(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("That address has a typing error, or part of it is missing.")
    if kind == "subaddress":
        raise ValueError("Monero can't mine to a subaddress (8…). Use your wallet's primary address, which starts with 4.")
    if kind == "integrated":
        raise ValueError("Mining to an integrated address loses its payment ID. Use a primary address from your own wallet.")
    return network


# --------------------------------------------------------------------------- #
# monerod's RPC
# --------------------------------------------------------------------------- #
class RpcError(Exception):
    """monerod answered with an error."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.message, self.code = message, code


class Unreachable(RpcError):
    """No answer: it is unknown whether monerod did what was asked."""


class _Session:
    """One kept-alive connection. monerod ties its digest nonce to the connection."""

    def __init__(self, host, port, user, password):
        self.conn = http.client.HTTPConnection(host, port)
        self.user, self.password = user, password
        self.challenge = None
        self.count = 0

    def _authorization(self, path):
        realm, nonce = self.challenge
        self.count += 1
        nc, cnonce = "%08x" % self.count, os.urandom(8).hex()

        def md5(s):
            return hashlib.md5(s.encode()).hexdigest()
        response = md5(":".join((md5("%s:%s:%s" % (self.user, realm, self.password)), nonce, nc, cnonce, "auth",
                                 md5("POST:" + path))))
        return ('Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=MD5, qop=auth, nc=%s, '
                'cnonce="%s", response="%s"' % (self.user, realm, nonce, path, nc, cnonce, response))

    def post(self, path, body, timeout):
        self.conn.timeout = timeout
        if self.conn.sock:
            self.conn.sock.settimeout(timeout)
        for _ in range(3):
            headers = {"Content-Type": "application/json"}
            if self.challenge:
                headers["Authorization"] = self._authorization(path)
            self.conn.request("POST", path, body, headers)
            reply = self.conn.getresponse()
            data = reply.read()
            if reply.status != 401:
                return reply.status, data
            self.challenge = None
            for offer in reply.headers.get_all("WWW-Authenticate") or []:
                fields = {k.lower(): a or b for k, a, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', offer)}
                if offer.lower().startswith("digest") and fields.get("algorithm", "MD5").upper() == "MD5":
                    self.challenge, self.count = (fields.get("realm", ""), fields.get("nonce", "")), 0
                    break
            if not self.challenge or not self.user:
                break
        raise RpcError("Monero Node refused the RPC login.")

    def close(self):
        self.conn.close()


class NodeRpc:
    """Blocking client, called from worker threads."""

    def __init__(self, host, port, user=None, password=None):
        self.args = (host, port, user, password)
        self.ids = itertools.count(1)
        self.idle = []
        self.lock = threading.Lock()

    def post(self, path, body, timeout=15):
        with self.lock:
            session = self.idle.pop() if self.idle else None
        body = json.dumps(body).encode()
        while True:
            reused, session = session is not None, session or _Session(*self.args)
            try:
                status, data = session.post(path, body, timeout)
                break
            except TimeoutError:
                session.close()
                raise Unreachable("Monero Node did not answer in time.") from None
            except (OSError, http.client.HTTPException) as e:
                session.close()
                session = None
                # monerod closes connections that were idle for a while: try again on a new one
                if not reused:
                    raise Unreachable("Can't reach Monero Node: %s" % (e or type(e).__name__)) from None
            except RpcError:
                session.close()
                raise
        with self.lock:
            if len(self.idle) < 4:
                self.idle.append(session)
            else:
                session.close()
        if status != 200:
            raise RpcError("Monero Node answered with HTTP %d." % status)
        try:
            return json.loads(data)
        except ValueError:
            raise RpcError("Monero Node sent an answer that is not JSON.") from None

    def call(self, method, params=None, timeout=15):
        reply = self.post("/json_rpc", {"jsonrpc": "2.0", "id": next(self.ids), "method": method,
                                        "params": params if params is not None else {}}, timeout)
        if reply.get("error"):
            raise RpcError(reply["error"].get("message") or "unknown error", reply["error"].get("code"))
        result = reply.get("result") or {}
        if result.get("status", "OK") != "OK":
            raise RpcError("Monero Node is busy." if result["status"] == "BUSY" else result["status"])
        return result

    def top_hash(self):
        return self.post("/get_height", {})["hash"]


# --------------------------------------------------------------------------- #
# block templates
# --------------------------------------------------------------------------- #
class _Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise ValueError("the block template is cut short")
        self.at += n
        return self.data[self.at - n:self.at]

    def byte(self):
        return self.take(1)[0]

    def varint(self):
        value = shift = 0
        while True:
            b = self.byte()
            value |= (b & 0x7F) << shift
            shift += 7
            if b < 0x80:
                return value


def merkle_branch(others):
    """The hashes that, combined one by one with a block's first transaction hash, give Monero's
    tree root. others: the hashes of the block's other transactions."""
    level, branch = [None] + list(others), []

    def pair(a, b):
        if a is None:
            branch.append(b)
            return None
        return keccak256(a + b)
    if len(level) > 2:
        # the first round pairs just enough of the last hashes to leave a power of two
        size = 1
        while size * 2 < len(level):
            size *= 2
        keep = 2 * size - len(level)
        level = level[:keep] + [pair(level[i], level[i + 1]) for i in range(keep, len(level), 2)]
    while len(level) > 1:
        level = [pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return branch


class Template:
    """A block from get_block_template, with room in its coinbase for EXTRA bytes of our own."""
    EXTRA = 8
    # RandomX came with version 12. A later network upgrade can change the proof of work or the block
    # format; mining on without knowing the new rules would only waste power.
    VERSIONS = range(12, 17)
    ALGO = "rx/0"

    def __init__(self, reply):
        self.height = int(reply["height"])
        self.difficulty = int(reply["wide_difficulty"], 16)
        self.seed_hash = reply["seed_hash"]
        if len(bytes.fromhex(self.seed_hash)) != 32 or self.difficulty < 1:
            raise ValueError("Monero Node sent a block template without a seed or difficulty.")
        self.data = data = bytes.fromhex(reply["blocktemplate_blob"])
        self.offset = int(reply["reserved_offset"])

        r = _Reader(data)
        version = r.varint()
        if version not in self.VERSIONS:
            raise ValueError("Monero has upgraded to block version %d, which this app doesn't know. "
                             "Update Monero Datum to go on mining." % version)
        r.varint()                      # minor version
        self.timestamp = r.varint()
        self.prev = r.take(32).hex()
        self.nonce_offset = r.at
        r.take(4)
        self.tx_start = r.at
        tx_version = r.varint()
        r.varint()                      # unlock height
        if tx_version != 2 or r.varint() != 1 or r.byte() != 0xFF:
            raise ValueError("Monero Node sent a block template with an unknown kind of coinbase.")
        r.varint()                      # height
        self.reward = 0
        for _ in range(r.varint()):
            self.reward += r.varint()
            kind = r.byte()
            if kind not in (2, 3):
                raise ValueError("Monero Node sent a block template with an unknown kind of output.")
            r.take(32 if kind == 2 else 33)
        extra_size = r.varint()
        extra_start = r.at
        r.take(extra_size)
        self.prefix_end = r.at
        if r.byte() != 0:
            raise ValueError("Monero Node sent a block template with an unknown kind of coinbase.")
        self.tx_hashes = [r.take(32) for _ in range(r.varint())]
        if r.at != len(data):
            raise ValueError("Monero Node sent a block template with unknown data at its end.")
        if not extra_start <= self.offset <= self.prefix_end - self.EXTRA:
            raise ValueError("Monero Node left no room for this app in its block template.")
        self.branch = merkle_branch(self.tx_hashes)
        # the whole chain of hashes above, checked against monerod's own result
        if self.hashing_blob(data[self.offset:self.offset + self.EXTRA]).hex() != reply["blockhashing_blob"]:
            raise ValueError("This app and Monero Node disagree about the block template. Mining is stopped.")

    NO_RCT = keccak256(b"\x00") + bytes(32)

    def hashing_blob(self, extra):
        """What miners hash, with the nonce still zero."""
        prefix = self.data[self.tx_start:self.offset] + extra + self.data[self.offset + self.EXTRA:self.prefix_end]
        root = keccak256(keccak256(prefix) + self.NO_RCT)
        for other in self.branch:
            root = keccak256(root + other)
        return self.data[:self.tx_start] + root + write_varint(len(self.tx_hashes) + 1)

    def with_nonce(self, blob, nonce):
        return blob[:self.nonce_offset] + nonce + blob[self.nonce_offset + 4:]

    def block(self, extra, nonce):
        data = self.with_nonce(self.data, nonce)
        return data[:self.offset] + extra + data[self.offset + self.EXTRA:]

    def solved_by(self, pow_hash):
        return int.from_bytes(pow_hash, "little") * self.difficulty < 1 << 256


def block_id(hashing_blob):
    return keccak256(write_varint(len(hashing_blob)) + hashing_blob).hex()
