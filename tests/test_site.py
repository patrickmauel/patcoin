"""Public website and public-node hardening."""

import http.client
import json
import os
import tempfile
import threading
import unittest

from patcoin import node as node_mod
from patcoin import site
from patcoin.address import decode_address
from patcoin.block import genesis_block
from patcoin.chain import ValidationError
from patcoin.miner import block_template, solve
from patcoin.params import MAIN, REGTEST as P
from patcoin.wallet import Wallet
from patcoin.webwallet import STATIC_DIR

HAVE_PHOTOS = os.path.exists(os.path.join(STATIC_DIR, "img", "einstein.jpg"))


def serve(handler):
    srv = node_mod.BoundedServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def request(port, method, path, host, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request(method, path, body, {"Host": host, **(headers or {})})
    r = c.getresponse()
    data = r.read()
    c.close()
    try:
        data = json.loads(data)
    except ValueError:
        pass
    return r.status, r.headers, data


class TestPublicSite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.node = node_mod.Node(P, None)
        cls.addr = Wallet.create(P, os.path.join(cls.tmp, "w.json"), None).new_address()
        for _ in range(5):
            cls.node.chain.add_block(cls.mine(cls.node.chain.tip.hash), now=1 << 40)
        cls.node_srv = serve(node_mod.make_handler(cls.node))
        node_url = f"http://127.0.0.1:{cls.node_srv.server_port}"
        handler = site.make_handler(P, node_url, {"patcoin.test"}, "https://example.com/pat/patcoin.git",
                                    "https://patcoin.test/p2p", trust_proxy=True)
        cls.site_srv = serve(handler)

    @classmethod
    def mine(cls, parent_hash, chain=None):
        chain = chain or cls.node.chain
        b = block_template(chain, None, decode_address(P.addr_prefix, cls.addr),
                           now=P.genesis_time + chain.height + 1)
        b.header.prev_hash = parent_hash
        b.header.target = chain.next_target(chain.entries[parent_hash])
        prev = chain.entries[parent_hash]
        b.header.time = max(b.header.time, chain.median_time_past(prev) + 1)
        from patcoin.block import coinbase_tx, merkle_root
        b.txs[0] = coinbase_tx(prev.height + 1, P.subsidy(prev.height + 1), decode_address(P.addr_prefix, cls.addr))
        b.header.merkle_root = merkle_root([t.wtxid for t in b.txs])
        solve(b)
        return b

    @classmethod
    def tearDownClass(cls):
        for s in (cls.node_srv, cls.site_srv):
            s.shutdown()
            s.server_close()

    def get(self, path, host="patcoin.test", headers=None):
        return request(self.site_srv.server_port, "GET", path, host, headers)

    def test_landing_and_headers(self):
        status, headers, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        status, headers, _ = self.get("/img/einstein.jpg")
        if HAVE_PHOTOS:
            self.assertEqual((status, headers["Content-Type"]), (200, "image/jpeg"))
            self.assertIn("max-age", headers["Cache-Control"])
        else:                                    # photos are not in git; missing is a clean 404
            self.assertEqual(status, 404)

    def test_wrong_host_refused(self):
        self.assertEqual(self.get("/", host="evil.example")[0], 421)
        self.assertEqual(self.get("/", host="203.0.113.9")[0], 421)

    def test_read_only(self):
        for method in ("POST", "PUT", "DELETE"):
            status, _, _ = request(self.site_srv.server_port, method, "/api/login", "patcoin.test",
                                   {"Content-Type": "application/json"}, b"{}")
            self.assertEqual(status, 405, method)
        self.assertEqual(self.get("/api/overview")[0], 404)       # no wallet here at all

    def test_status_and_explorer(self):
        _, _, s = self.get("/api/status")
        self.assertEqual((s["mode"], s["peer"], s["signup"]), ("site", "https://patcoin.test/p2p", False))
        status, _, d = self.get("/api/explorer/blocks?limit=3", headers={"X-Forwarded-For": "198.51.100.1"})
        self.assertEqual(status, 200, d)
        self.assertEqual(d["blocks"][0]["height"], self.node.chain.height)
        self.assertFalse(d["blocks"][0]["miner_mine"])
        self.assertEqual(d["blocks"][0]["reward"], "50.00000000")
        self.assertEqual(self.get("/api/explorer/search?id=nonsense")[0], 400)

    def test_rate_limit_per_client(self):
        codes = [self.get("/api/status", headers={"X-Forwarded-For": "192.0.2.7"})[0] for _ in range(60)]
        self.assertIn(429, codes)
        self.assertEqual(self.get("/api/status", headers={"X-Forwarded-For": "192.0.2.8"})[0], 200)


class TestNodeHardening(unittest.TestCase):
    def setUp(self):
        self.node = node_mod.Node(P, None)
        self.addr = Wallet.create(P, os.path.join(tempfile.mkdtemp(), "w.json"), None).new_address()

    def extend(self, parent_hash):
        b = TestPublicSite.mine.__func__(self, parent_hash, self.node.chain)
        return b

    def test_deep_fork_refused(self):
        old = node_mod.MAX_FORK_DEPTH
        node_mod.MAX_FORK_DEPTH = 3
        try:
            fork_parent = self.node.chain.tip.hash             # genesis
            for _ in range(6):
                self.node.submit_block(self.extend(self.node.chain.tip.hash), relay=False)
            side = self.extend(fork_parent)
            with self.assertRaises(ValidationError):
                self.node.submit_block(side, relay=False)
            # a fork 2 blocks back is still fine
            recent = self.extend(self.node.chain.main[-3].hash)
            self.assertEqual(self.node.submit_block(recent, relay=False), "added")
        finally:
            node_mod.MAX_FORK_DEPTH = old

    def test_node_limits(self):
        srv = serve(node_mod.make_handler(self.node))
        try:
            port = srv.server_port
            many = ",".join([self.addr] * (node_mod.MAX_UTXO_ADDRESSES + 1))
            self.assertEqual(request(port, "GET", f"/utxos?address={many}", "x")[0], 400)
            codes = [request(port, "GET", "/info", "x")[0] for _ in range(60)]
            self.assertIn(429, codes)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_rate_limiter_refills(self):
        rl = node_mod.RateLimiter(rate=1000, burst=2)
        self.assertTrue(rl.allow("a") and rl.allow("a"))
        self.assertFalse(rl.allow("a"))
        self.assertTrue(rl.allow("b"))

    def test_mempool_cap(self):
        self.node.mempool.MAX_POOL_BYTES = 0
        from patcoin.tx import Tx, TxIn, TxOut, OutPoint
        tx = Tx([TxIn(OutPoint(b"\x01" * 48, 0), b"", b"")], [TxOut(1, b"\x00" * 49)])
        with self.assertRaises(ValidationError) as cm:
            self.node.mempool.accept(tx)
        self.assertIn("mempool full", str(cm.exception))


class TestMainnetLaunch(unittest.TestCase):
    def test_genesis_is_pinned_and_valid(self):
        g = genesis_block(MAIN)
        self.assertTrue(g.header.meets_target())
        self.assertEqual(g.header.nonce, MAIN.genesis_nonce)

    def test_starting_difficulty_is_not_an_instamine(self):
        # at least ~5e8 hashes for the very first blocks: minutes of CPU, not milliseconds
        self.assertGreaterEqual((1 << 384) // (MAIN.pow_limit + 1), 1 << 29)


if __name__ == "__main__":
    unittest.main()
