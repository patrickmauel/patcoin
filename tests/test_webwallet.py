"""The web wallet's security rules, tested over real HTTP against a real node."""

import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

from patcoin import node as node_mod
from patcoin import webwallet
from patcoin.address import decode_address
from patcoin.miner import block_template, solve
from patcoin.params import REGTEST as P
from patcoin.wallet import Wallet

PASSWORD = "correct horse battery staple"
REMOTE = "https://wallet.example.ts.net:8480"


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TestWebWallet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.node = node_mod.Node(P, None)
        cls.node_srv = serve(node_mod.make_handler(cls.node))
        cls.node_url = f"http://127.0.0.1:{cls.node_srv.server_port}"
        cls.wallet_path = os.path.join(cls.tmp, "wallet.json")
        w = Wallet.create(P, cls.wallet_path, PASSWORD)
        addr = decode_address(P.addr_prefix, w.new_address())
        for _ in range(P.coinbase_maturity + 2):
            b = block_template(cls.node.chain, None, addr, now=P.genesis_time + cls.node.chain.height + 1)
            solve(b)
            cls.node.chain.add_block(b, now=1 << 40)
        cls.other = Wallet.create(P, os.path.join(cls.tmp, "other.json"), None).new_address()

    def setUp(self):
        # a fresh wallet service per test (port must be known before building the handler)
        self.svc = webwallet.WalletService(P, self.wallet_path, self.node_url)
        probe = ThreadingHTTPServer(("127.0.0.1", 0), None)
        self.port = probe.server_port
        probe.server_close()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), webwallet.make_handler(self.svc, self.port, REMOTE))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.origin = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    @classmethod
    def tearDownClass(cls):
        cls.node_srv.shutdown()
        cls.node_srv.server_close()

    def req(self, method, path, body=None, headers=None, cookie=None, csrf=None):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if body is not None:
            h.update({"Content-Type": "application/json", "Origin": self.origin})
        if cookie:
            h["Cookie"] = f"pw_session={cookie}"
        if csrf:
            h["X-CSRF-Token"] = csrf
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        try:
            data = json.loads(data)
        except ValueError:
            pass
        return r.status, r.headers, data

    def login(self):
        status, headers, body = self.req("POST", "/api/login", {"username": "pat", "password": PASSWORD})
        self.assertEqual(status, 200, body)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return cookie.split(";")[0].split("=", 1)[1], body["csrf"]

    # ---- tests ----
    def test_security_headers_on_page(self):
        status, headers, _ = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_dns_rebinding_host_refused(self):
        status, _, _ = self.req("GET", "/api/status", headers={"Host": f"evil.example:{self.port}"})
        self.assertEqual(status, 421)

    def test_locked_until_login(self):
        self.assertEqual(self.req("GET", "/api/overview")[0], 401)
        self.assertEqual(self.req("GET", "/api/overview", cookie="guess")[0], 401)

    def test_wrong_password_and_backoff(self):
        status, _, body = self.req("POST", "/api/login", {"username": "pat", "password": "nope"})
        self.assertEqual(status, 400)
        self.assertIn("wrong username or password", body["error"])
        status, _, body = self.req("POST", "/api/login", {"username": "pat", "password": PASSWORD})
        self.assertEqual(status, 400)                      # still inside the backoff window
        self.assertIn("try again", body["error"])

    def test_overview_after_login(self):
        cookie, _ = self.login()
        status, _, d = self.req("GET", "/api/overview", cookie=cookie)
        self.assertEqual(status, 200, d)
        self.assertEqual(d["height"], self.node.chain.height)
        self.assertNotIn("seed", json.dumps(d))

    def test_cross_origin_post_refused(self):
        cookie, csrf = self.login()
        status, _, _ = self.req("POST", "/api/new-address", {}, cookie=cookie, csrf=csrf,
                                headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

    def test_post_without_csrf_refused(self):
        cookie, csrf = self.login()
        self.assertEqual(self.req("POST", "/api/new-address", {}, cookie=cookie)[0], 401)
        self.assertEqual(self.req("POST", "/api/new-address", {}, cookie=cookie, csrf="x" * 64)[0], 401)
        self.assertEqual(self.req("POST", "/api/new-address", {}, cookie=cookie, csrf=csrf)[0], 200)

    def test_send_needs_password_and_matching_preview(self):
        cookie, csrf = self.login()
        req = {"to": self.other, "amount": "1.25", "fee_rate": 1, "send_all": False}
        status, _, prev = self.req("POST", "/api/preview", req, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200, prev)
        self.assertEqual(prev["amount"], "1.25000000")

        status, _, body = self.req("POST", "/api/send", {**req, "password": "wrong",
                                   "expect_amount": prev["amount"], "expect_fee": prev["fee"]},
                                   cookie=cookie, csrf=csrf)
        self.assertEqual(status, 400)
        self.assertIn("nothing was sent", body["error"])
        self.assertEqual(len(self.node.mempool.txs), 0)

        self.svc.failures.clear()                           # skip the backoff wait in tests
        status, _, body = self.req("POST", "/api/send", {**req, "password": PASSWORD,
                                   "expect_amount": "999.00000000", "expect_fee": prev["fee"]},
                                   cookie=cookie, csrf=csrf)
        self.assertEqual(status, 400)
        self.assertIn("review again", body["error"])
        self.assertEqual(len(self.node.mempool.txs), 0)

        status, _, body = self.req("POST", "/api/send", {**req, "password": PASSWORD,
                                   "expect_amount": prev["amount"], "expect_fee": prev["fee"]},
                                   cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200, body)
        self.assertIn(bytes.fromhex(body["txid"]), self.node.mempool.txs)

    def test_bad_address_and_amount_rejected(self):
        cookie, csrf = self.login()
        bad_addr = self.other[:-2] + ("aa" if not self.other.endswith("aa") else "bb")
        for to, amount in ((bad_addr, "1"), (self.other, "-1"), (self.other, "1e400"), (self.other, "0.000000001")):
            status, _, body = self.req("POST", "/api/preview", {"to": to, "amount": amount},
                                       cookie=cookie, csrf=csrf)
            self.assertEqual(status, 400, (to, amount, body))

    def test_logout_and_idle_lock(self):
        cookie, csrf = self.login()
        self.assertEqual(self.req("POST", "/api/logout", {}, cookie=cookie, csrf=csrf)[0], 200)
        self.assertEqual(self.svc.sessions, {})
        self.assertEqual(self.req("GET", "/api/overview", cookie=cookie)[0], 401)
        cookie, csrf = self.login()
        self.svc.sessions[cookie].last_used -= webwallet.IDLE_LOCK_SECONDS + 1
        self.assertEqual(self.req("GET", "/api/overview", cookie=cookie)[0], 401)
        self.assertEqual(self.svc.sessions, {})

    def test_remote_origin_allowed_with_secure_cookie(self):
        rh = {"Host": "wallet.example.ts.net:8480", "Origin": "https://wallet.example.ts.net:8480"}
        status, headers, body = self.req("POST", "/api/login", {"username": "pat", "password": PASSWORD}, headers=rh)
        self.assertEqual(status, 200, body)
        self.assertIn("Secure", headers["Set-Cookie"])
        # the plain-http version of that origin, or a different tailnet name, is refused
        self.assertEqual(self.req("POST", "/api/login", {"username": "pat", "password": PASSWORD},
                                  headers={**rh, "Origin": "http://wallet.example.ts.net:8480"})[0], 403)
        self.assertEqual(self.req("GET", "/api/status", headers={"Host": "other.example.ts.net:8480"})[0], 421)

    def test_remote_must_be_https(self):
        for bad in ("http://x.ts.net", "https://x.ts.net/path", "https://u@x.ts.net", "x.ts.net"):
            with self.assertRaises(ValueError):
                webwallet.parse_remote(bad)

    def test_explorer_locked_until_login(self):
        self.assertEqual(self.req("GET", "/api/explorer/blocks")[0], 401)

    def test_explorer_views(self):
        cookie, csrf = self.login()
        g = lambda path: self.req("GET", path, cookie=cookie)
        status, _, d = g("/api/explorer/blocks?limit=5")
        self.assertEqual(status, 200, d)
        self.assertEqual(len(d["blocks"]), 5)
        top = d["blocks"][0]
        self.assertEqual(top["height"], self.node.chain.height)
        self.assertTrue(top["miner_mine"])
        self.assertEqual(top["reward"], "50.00000000")

        status, _, b = g(f"/api/explorer/block?id={top['hash']}")
        self.assertEqual(status, 200, b)
        self.assertEqual(b["height"], top["height"])
        cb = b["transactions"][0]
        self.assertTrue(cb["coinbase"])
        self.assertTrue(cb["outputs"][0]["address_mine"])

        # a payment: send, mine it, then look at it in the explorer
        req = {"to": self.other, "amount": "2", "fee_rate": 1, "send_all": False}
        _, _, prev = self.req("POST", "/api/preview", req, cookie=cookie, csrf=csrf)
        _, _, sent = self.req("POST", "/api/send", {**req, "password": PASSWORD, "expect_amount": prev["amount"],
                              "expect_fee": prev["fee"]}, cookie=cookie, csrf=csrf)
        status, _, t = g(f"/api/explorer/tx?id={sent['txid']}")
        self.assertEqual((status, t["status"]), (200, "pending"))
        with self.node.lock:
            blk = block_template(self.node.chain, self.node.mempool, decode_address(P.addr_prefix, self.other),
                                 now=P.genesis_time + self.node.chain.height + 1)
            solve(blk)
            self.node.chain.add_block(blk, now=1 << 40)
        status, _, t = g(f"/api/explorer/tx?id={sent['txid']}")
        self.assertEqual((status, t["status"], t["confirmations"]), (200, "confirmed", 1))
        self.assertEqual(t["fee"], prev["fee"])
        self.assertTrue(all(i["amount"] == "50.00000000" and i["address_mine"] for i in t["inputs"]))
        pay = next(o for o in t["outputs"] if o["address"] == self.other)
        self.assertEqual((pay["amount"], pay["spent"], pay["address_mine"]), ("2.00000000", False, False))
        _, _, spent_from = g(f"/api/explorer/tx?id={t['inputs'][0]['txid']}")
        self.assertTrue(spent_from["outputs"][0]["spent"])

        status, _, a = g(f"/api/explorer/address?id={self.other}")
        self.assertEqual(status, 200, a)
        self.assertIn(sent["txid"], [u["txid"] for u in a["unspent"]])

        # search finds heights, hashes, txids and addresses
        for q, kind in ((str(b["height"]), "block"), (b["hash"], "block"), (sent["txid"], "tx"), (self.other, "address")):
            status, _, r = g(f"/api/explorer/search?id={q}")
            self.assertEqual((status, r["type"]), (200, kind), q)
        self.assertEqual(g("/api/explorer/search?id=" + "ab" * 48)[0], 404)
        self.assertEqual(g("/api/explorer/search?id=hello")[0], 400)
        self.assertEqual(g("/api/explorer/block?id=99999999")[0], 404)
        self.assertEqual(g("/api/explorer/nope")[0], 404)
        self.assertEqual(len(self.node.chain.tx_index), sum(len(e.block.txs) for e in self.node.chain.main))

    def test_empty_coins_never_spent(self):
        from patcoin.tx import Coin, OutPoint
        w = Wallet.load(P, self.wallet_path, PASSWORD)
        a = decode_address(P.addr_prefix, w.addresses()[0])
        coins = [(OutPoint(bytes([i]) * 48, 0), Coin(0 if i % 2 else 10**8, a, 1, False)) for i in range(10)]
        self.assertEqual(len(w.spendable(coins, 100)), 5)
        plan = w.plan_send(coins, self.other, None, 1, 100)          # send everything
        self.assertEqual(len(plan.selected), 5)

    # ---- sign-up / accounts ----
    def signup(self, user, pw="a long enough pw"):
        return self.req("POST", "/api/signup", {"username": user, "password": pw})

    def test_signup_creates_separate_wallet(self):
        status, headers, body = self.signup("alice")
        self.assertEqual(status, 200, body)
        self.assertRegex(body["recovery_key"], r"^[0-9a-f]{64}$")
        self.assertTrue(body["address"].startswith(P.addr_prefix + "1"))
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        a_cookie = headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
        _, _, a = self.req("GET", "/api/overview", cookie=a_cookie)
        self.assertEqual((a["user"], a["balance"]), ("alice", "0.00000000"))
        self.assertNotIn(body["recovery_key"], json.dumps(a))
        st = os.stat(os.path.join(self.tmp, "accounts", "alice.json"))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        with open(os.path.join(self.tmp, "accounts", "alice.json")) as f:
            self.assertNotIn(body["recovery_key"], f.read())       # stored encrypted only

        # the owner logs in at the same time; each sees only their own wallet
        p_cookie, _ = self.login()
        _, _, p = self.req("GET", "/api/overview", cookie=p_cookie)
        self.assertEqual(p["user"], "pat")
        self.assertNotEqual(p["balance"], "0.00000000")
        _, _, a = self.req("GET", "/api/overview", cookie=a_cookie)
        self.assertEqual(a["user"], "alice")

        # alice logs in again later, with any capitalisation of her name
        status, _, _ = self.req("POST", "/api/login", {"username": "Alice", "password": "a long enough pw"})
        self.assertEqual(status, 200)
        status, _, body = self.req("POST", "/api/login", {"username": "alice", "password": PASSWORD})
        self.assertEqual(status, 400)

    def test_signup_rules(self):
        for user, pw in (("pat", "a long enough pw"), ("admin", "a long enough pw"), ("ab", "a long enough pw"),
                         ("../etc", "a long enough pw"), ("bob/x", "a long enough pw"), ("bob", "short"),
                         ("bobbybobby", "bobbybobby")):
            status, _, body = self.signup(user, pw)
            self.assertEqual(status, 400, (user, body))
        self.assertEqual(self.signup("bob")[0], 200)
        status, _, body = self.signup("BOB")
        self.assertEqual((status, body["error"]), (400, "that username is taken"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "etc.json")))

    def test_unknown_user_looks_like_wrong_password(self):
        status, _, body = self.req("POST", "/api/login", {"username": "nobody", "password": "whatever123"})
        self.assertEqual((status, body["error"]), (400, "wrong username or password"))

    def test_signup_rate_limited(self):
        for i in range(webwallet.SIGNUPS_PER_WINDOW):
            self.assertEqual(self.signup(f"rate{i}")[0], 200)
        status, _, body = self.signup("rate-extra")
        self.assertEqual(status, 400)
        self.assertIn("too many", body["error"])

    def test_signup_can_be_closed(self):
        self.svc.allow_signup = False
        status, _, body = self.signup("carol")
        self.assertEqual((status, body["error"]), (400, "sign-ups are closed"))
        self.assertFalse(self.req("GET", "/api/status")[2]["signup"])

    def test_signup_cross_origin_refused(self):
        status, _, _ = self.req("POST", "/api/signup", {"username": "mallory", "password": "a long enough pw"},
                                headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

    def test_landing_images_served(self):
        status, headers, _ = self.req("GET", "/img/einstein.jpg")
        if os.path.exists(os.path.join(webwallet.STATIC_DIR, "img", "einstein.jpg")):
            self.assertEqual((status, headers["Content-Type"]), (200, "image/jpeg"))
        else:                                    # photos are not in git; missing is a clean 404
            self.assertEqual(status, 404)
        self.assertEqual(self.req("GET", "/img/../webwallet.py")[0], 404)

    def test_background_refresh_does_not_extend_session(self):
        cookie, _ = self.login()
        before = self.svc.sessions[cookie].last_used
        self.req("GET", "/api/overview", cookie=cookie)
        self.assertEqual(self.svc.sessions[cookie].last_used, before)


if __name__ == "__main__":
    unittest.main()
