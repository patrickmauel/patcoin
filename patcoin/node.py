"""Minimal full node: HTTP/JSON API, peer sync by polling, block/tx relay, optional miner.

Every block and transaction received from a peer is fully validated before it
is stored or relayed. Peers are never trusted.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .address import AddressError, decode_address, encode_address
from .block import Block
from . import explorer
from .chain import Chain, Mempool, OrphanError, ValidationError
from .encoding import DecodeError
from .miner import block_template, solve
from .params import ConsensusParams
from .tx import Tx

log = logging.getLogger("patcoin")
MAX_BODY = 8_000_000
SYNC_BATCH = 50
MAX_SYNC_BYTES = 24_000_000        # cap one /blocks response, however many blocks that is
MAX_FORK_DEPTH = 288               # ignore side branches forking off more than ~2 days back
MAX_CONNECTIONS = 64
REQUEST_TIMEOUT = 20               # seconds; drops slow or idle connections
MAX_UTXO_ADDRESSES = 200


class RateLimiter:
    """Token bucket per client IP: `rate` requests/second with bursts up to `burst`."""

    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.buckets: dict[str, tuple[float, float]] = {}
        self.lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> bool:
        now = time.monotonic()
        with self.lock:
            if len(self.buckets) > 50_000:
                self.buckets.clear()
            tokens, last = self.buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens < cost:
                self.buckets[key] = (tokens, now)
                return False
            self.buckets[key] = (tokens - cost, now)
            return True


class BoundedServer(ThreadingHTTPServer):
    """Threaded HTTP server that refuses connections beyond a fixed limit."""
    daemon_threads = True

    def __init__(self, addr, handler, max_connections: int = MAX_CONNECTIONS):
        super().__init__(addr, handler)
        self.slots = threading.BoundedSemaphore(max_connections)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Node:
    def __init__(self, params: ConsensusParams, datadir: str | None, peers: list[str] = (),
                 mine_to: bytes | None = None):
        self.p = params
        self.lock = threading.RLock()
        self.chain = Chain(params, datadir)
        self.mempool = Mempool(self.chain)
        self.chain.listeners.append(self.mempool.revalidate)
        self.peers = [p.rstrip("/") for p in peers]
        self.mine_to = mine_to
        self.stop = threading.Event()
        self.tip_changed = threading.Event()
        self.chain.listeners.append(self.tip_changed.set)
        self.last_orphan_sync = 0.0

    # ---- inbound data ----
    def _fork_too_deep(self, block: Block) -> bool:
        """Policy (not consensus): refuse blocks on side branches that split from
        our chain long ago. Old, cheap-difficulty forks are a classic way to fill
        a node's memory and disk."""
        e = self.chain.entries.get(block.header.prev_hash)
        while e is not None and not self.chain.in_main(e):
            e = e.parent
        return e is not None and e.height < self.chain.height - MAX_FORK_DEPTH

    def submit_block(self, block: Block, relay: bool = True) -> str:
        with self.lock:
            if self._fork_too_deep(block):
                raise ValidationError("block forks off too far back")
            try:
                result = self.chain.add_block(block)
            except OrphanError:
                # we are missing its ancestors: catch up from our peers (at most every 30 s)
                if time.monotonic() - self.last_orphan_sync > 30:
                    self.last_orphan_sync = time.monotonic()
                    for peer in self.peers:
                        threading.Thread(target=self.sync_from, args=(peer,), daemon=True).start()
                return "orphan"
        if result == "added":
            log.info("block %d %s", self.chain.height, block.hash.hex()[:16])
            if relay:
                self._broadcast("/block", block.serialize())
        return result

    def submit_tx(self, tx: Tx, relay: bool = True) -> str:
        with self.lock:
            known = tx.txid in self.mempool.txs
            txid = self.mempool.accept(tx)
        if relay and not known:
            self._broadcast("/tx", tx.serialize())
        return txid.hex()

    # ---- peers ----
    def _post(self, url: str, raw: bytes) -> None:
        req = urllib.request.Request(url, data=json.dumps({"hex": raw.hex()}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as e:
            log.debug("relay to %s failed: %s", url, e)

    def _broadcast(self, path: str, raw: bytes) -> None:
        # Relay loops end on their own: a node only relays blocks/txs that were new to it.
        for peer in self.peers:
            threading.Thread(target=self._post, args=(peer + path, raw), daemon=True).start()

    def sync_from(self, peer: str) -> None:
        while not self.stop.is_set():
            with self.lock:
                loc = ",".join(h.hex() for h in self.chain.locator())
            try:
                with urllib.request.urlopen(f"{peer}/blocks?locator={loc}&limit={SYNC_BATCH}", timeout=30) as r:
                    blocks = json.loads(r.read(MAX_BODY * SYNC_BATCH))["blocks"]
            except Exception as e:
                log.debug("sync from %s failed: %s", peer, e)
                return
            added = 0
            for raw in blocks:
                try:
                    if self.submit_block(Block.deserialize(bytes.fromhex(raw)), relay=False) == "added":
                        added += 1
                except (ValidationError, DecodeError, ValueError) as e:
                    log.warning("peer %s sent a bad block: %s", peer, e)
                    return
            if added == 0:
                return

    def _sync_loop(self) -> None:
        while not self.stop.wait(15):
            for peer in self.peers:
                self.sync_from(peer)

    # ---- mining ----
    def _mine_loop(self) -> None:
        while not self.stop.is_set():
            with self.lock:
                block = block_template(self.chain, self.mempool, self.mine_to)
                self.tip_changed.clear()
            if solve(block, max_tries=200_000, stop=self.tip_changed) and not self.tip_changed.is_set():
                try:
                    self.submit_block(block)
                except ValidationError as e:
                    log.error("mined block rejected: %s", e)

    # ---- run ----
    def serve(self, host: str, port: int, trust_proxy: bool = False) -> None:
        server = BoundedServer((host, port), make_handler(self, trust_proxy))
        for peer in self.peers:
            self.sync_from(peer)
        threading.Thread(target=self._sync_loop, daemon=True).start()
        if self.mine_to:
            threading.Thread(target=self._mine_loop, daemon=True).start()
        log.info("%s node on http://%s:%d  height=%d", self.p.name, host, port, self.chain.height)
        try:
            server.serve_forever()
        finally:
            self.stop.set()
            server.server_close()

    def info(self) -> dict:
        with self.lock:
            tip = self.chain.tip
            return {"network": self.p.name, "height": tip.height, "tip": tip.hash.hex(),
                    "target": hex(tip.header.target), "chain_work": hex(tip.work),
                    "mempool": len(self.mempool.txs), "peers": self.peers}


def make_handler(node: Node, trust_proxy: bool = False):
    """trust_proxy: the node sits behind a local reverse proxy (e.g. Caddy) that
    sets X-Forwarded-For; use it to rate-limit the real client instead of the proxy."""
    reads = RateLimiter(rate=10, burst=40)       # GET requests per client
    writes = RateLimiter(rate=2, burst=20)       # POSTed blocks/transactions per client

    class Handler(BaseHTTPRequestHandler):
        timeout = REQUEST_TIMEOUT
        server_version = "patcoin-node"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.debug("%s " + fmt, self.client_address[0], *args)

        def _client(self) -> str:
            ip = self.client_address[0]
            if trust_proxy and ip in ("127.0.0.1", "::1"):
                fwd = self.headers.get("X-Forwarded-For", "")
                if fwd:
                    return fwd.split(",")[-1].strip()[:64]
            return ip

        def _limited(self, bucket: RateLimiter) -> bool:
            if bucket.allow(self._client()):
                return False
            self._send(429, {"error": "too many requests; slow down"})
            return True

        def _send(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self._limited(reads):
                return
            u = urlparse(self.path)
            q = parse_qs(u.query)
            try:
                if u.path == "/info":
                    return self._send(200, node.info())
                if u.path == "/blocks":
                    loc = [bytes.fromhex(h) for h in q.get("locator", [""])[0].split(",") if h][:64]
                    limit = max(1, min(SYNC_BATCH, int(q.get("limit", [SYNC_BATCH])[0])))
                    with node.lock:
                        blocks = node.chain.blocks_after(loc, limit)
                    out, total = [], 0
                    for b in blocks:
                        raw = b.serialize()
                        if out and total + len(raw) > MAX_SYNC_BYTES:
                            break
                        out.append(raw.hex())
                        total += len(raw)
                    return self._send(200, {"blocks": out})
                if u.path == "/utxos":
                    listed = [a for a in q.get("address", [""])[0].split(",") if a]
                    if len(listed) > MAX_UTXO_ADDRESSES:
                        return self._send(400, {"error": f"at most {MAX_UTXO_ADDRESSES} addresses per request"})
                    addrs = {decode_address(node.p.addr_prefix, a) for a in listed}
                    with node.lock:
                        coins = node.chain.coins_for(addrs)
                        height = node.chain.height
                    return self._send(200, {"height": height, "utxos": [
                        {"txid": op.txid.hex(), "index": op.index, "amount": c.amount,
                         "address": encode_address(node.p.addr_prefix, c.address),
                         "height": c.height, "coinbase": c.coinbase} for op, c in coins]})
                if u.path.startswith("/explorer/"):
                    arg = q.get("id", [""])[0][:200]
                    with node.lock:
                        kind = u.path[len("/explorer/"):]
                        if kind == "blocks":
                            before = q.get("before", [None])[0]
                            res = explorer.blocks(node.chain, int(before) if before else None,
                                                  int(q.get("limit", ["20"])[0]))
                        elif kind == "block":
                            res = explorer.block(node.chain, arg)
                        elif kind == "tx":
                            res = explorer.transaction(node.chain, node.mempool, arg)
                        elif kind == "address":
                            res = explorer.address(node.chain, arg)
                        elif kind == "search":
                            res = explorer.search(node.chain, node.mempool, arg)
                        else:
                            return self._send(404, {"error": "not found"})
                    return self._send(200, res)
                if u.path == "/mempool":
                    with node.lock:
                        return self._send(200, {"txids": [t.hex() for t in node.mempool.txs]})
                return self._send(404, {"error": "not found"})
            except explorer.NotFound as e:
                return self._send(404, {"error": str(e)})
            except (ValueError, AddressError) as e:
                return self._send(400, {"error": str(e)})

        def do_POST(self):
            if self._limited(writes):
                return
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            if n <= 0 or n > MAX_BODY * 2 + 100:
                return self._send(413, {"error": "body too large"})
            try:
                raw = bytes.fromhex(json.loads(self.rfile.read(n))["hex"])
                if self.path == "/block":
                    return self._send(200, {"result": node.submit_block(Block.deserialize(raw))})
                if self.path == "/tx":
                    return self._send(200, {"txid": node.submit_tx(Tx.deserialize(raw))})
                return self._send(404, {"error": "not found"})
            except (ValidationError, DecodeError, ValueError, KeyError) as e:
                return self._send(400, {"error": str(e)})

    return Handler
