"""Local web wallet: a browser interface to your wallet, served only to this machine.

Security model
--------------
* Binds to 127.0.0.1 only. Requests whose Host header is not this exact
  loopback address are refused (blocks DNS-rebinding attacks from websites).
* State-changing requests must carry the right Origin header AND a per-session
  CSRF token in a custom header, so no other website can drive the wallet.
* Session cookie is random 256-bit, HttpOnly, SameSite=Strict, held only in memory.
* The decrypted seed lives only in this process's memory while unlocked. It
  auto-locks after 10 minutes idle; "Lock" forgets it immediately.
* Sending requires typing the password again, even while unlocked, and the
  exact amount, fee and recipient are shown before anything is signed.
* Failed logins slow down exponentially (on top of scrypt's own cost).
* Strict Content-Security-Policy: only this server's own script and styles,
  no inline code, no third-party resources, no framing.
* The seed is never shown again after sign-up (where it is shown once, as the
  recovery key). Private keys are never exposed.
* Accounts: the owner's wallet plus one encrypted wallet file per sign-up.
  Each is unlocked only by its own password; sessions are per person. Sign-ups
  are rate limited and capped; login backoff is per account, and unknown
  usernames take as long to reject as wrong passwords.
* Optional remote access (--remote https://host:port) is meant for a private,
  encrypted tunnel such as `tailscale serve`, which forwards to the same
  loopback socket. Only that one https origin is added to the allow-lists,
  and cookies issued through it are marked Secure.
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .address import AddressError, decode_address, encode_address
from .params import ConsensusParams
from .tx import Coin, OutPoint
from .wallet import Wallet, WalletError, _decrypt, _encrypt, format_amount, parse_amount

STATIC_DIR = os.path.join(os.path.dirname(__file__), "webui")
STATIC_FILES = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css",
                "/img/einstein.jpg": "img/einstein.jpg", "/img/drop.jpg": "img/drop.jpg",
                "/img/anchor.jpg": "img/anchor.jpg"}
IDLE_LOCK_SECONDS = 600
MAX_BODY = 16_384
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")


class NodeError(Exception):
    def __init__(self, msg: str, status: int = 502, detail: str = ""):
        super().__init__(msg)
        self.status, self.detail = status, detail or msg


def explorer_query(node_get, kind: str, query: dict, mine: set[str]) -> dict:
    """Read-only chain data from the node, with amounts formatted and the given
    addresses flagged ("..._mine"). Only whitelisted parameters are passed on."""
    from urllib.parse import urlencode
    if kind not in EXPLORER_KINDS:
        raise NodeError("not found", 404)
    params = {}
    for key in ("id", "before", "limit"):
        v = query.get(key, [""])[0]
        if v:
            if len(v) > 200:
                raise WalletError("query too long")
            params[key] = v
    try:
        data = node_get(f"/explorer/{kind}?" + urlencode(params))
    except NodeError as e:
        if e.status in (400, 404):
            raise NodeError(e.detail, e.status)
        raise

    def walk(x):
        if isinstance(x, list):
            return [walk(v) for v in x]
        if not isinstance(x, dict):
            return x
        out = {}
        for k, v in x.items():
            if k in AMOUNT_KEYS and isinstance(v, int) and not isinstance(v, bool):
                out[k] = format_amount(v) if v >= 0 else "-" + format_amount(-v)
            else:
                out[k] = walk(v)
            if k in ("address", "miner") and isinstance(v, str):
                out[k + "_mine"] = v in mine
        return out
    return walk(data)


def node_get(node_url: str, path: str) -> dict:
    """GET from the node; raises NodeError with the node's status and message."""
    try:
        with urllib.request.urlopen(node_url.rstrip("/") + path, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error", str(e))
        except Exception:
            msg = str(e)
        raise NodeError(f"node rejected the request: {msg}", e.code, msg)
    except (urllib.error.URLError, OSError):
        raise NodeError("the node is not reachable right now")


def _dummy_blob():
    return _encrypt(secrets.token_bytes(32), secrets.token_hex(16))


EXPLORER_KINDS = {"blocks", "block", "tx", "address", "search"}
AMOUNT_KEYS = {"amount", "reward", "fees", "fee", "total_out", "balance"}


USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,19}$")
RESERVED = {"admin", "root", "system", "patcoin", "api", "node", "wallet", "support"}
MIN_PASSWORD = 10
MAX_ACCOUNTS = 1000
SIGNUPS_PER_WINDOW, SIGNUP_WINDOW = 5, 600          # at most 5 new accounts per 10 minutes
MAX_SESSIONS = 200


@dataclass
class Session:
    user: str
    wallet: Wallet
    csrf: str
    last_used: float


class WalletService:
    """Everything the interface can do, independent of HTTP (and easy to test).

    Accounts: the owner's wallet (the node's own wallet file) plus one encrypted
    wallet file per person who signs up, in `accounts_dir`. Each person's seed is
    encrypted with their own password; it is decrypted only in memory while
    they are logged in.
    """

    def __init__(self, params: ConsensusParams, wallet_path: str, node_url: str,
                 accounts_dir: str | None = None, owner: str = "pat", allow_signup: bool = True):
        self.p = params
        self.owner_path = wallet_path
        self.owner = owner.lower()
        self.accounts_dir = accounts_dir or os.path.join(os.path.dirname(wallet_path) or ".", "accounts")
        self.allow_signup = allow_signup
        self.node_url = node_url.rstrip("/")
        self.lock = threading.RLock()
        self.sessions: dict[str, Session] = {}
        self.failures: dict[str, tuple[int, float]] = {}   # user -> (count, next allowed attempt)
        self.signup_times: list[float] = []
        # decrypting this costs the same as a real wallet, so unknown usernames
        # answer as slowly as known ones
        self._dummy = _dummy_blob()

    # ---- accounts ----
    def _path_for(self, user: str) -> str | None:
        if user == self.owner:
            return self.owner_path
        if not USERNAME_RE.match(user):
            return None
        path = os.path.join(self.accounts_dir, user + ".json")
        return path if os.path.exists(path) else None

    def _account_count(self) -> int:
        try:
            return sum(1 for n in os.listdir(self.accounts_dir) if n.endswith(".json"))
        except FileNotFoundError:
            return 0

    def _check_password(self, user: str, password: str) -> Wallet:
        """Decrypt a wallet file. Wrong guesses (at login or send) slow down exponentially, per account."""
        count, next_ok = self.failures.get(user, (0, 0.0))
        wait = next_ok - time.monotonic()
        if wait > 0:
            raise WalletError(f"too many wrong passwords; try again in {int(wait) + 1} s")
        path = self._path_for(user)
        try:
            if path is None:
                _decrypt(self._dummy, password)              # same cost; always fails
                raise WalletError
            w = Wallet.load(self.p, path, password)
        except (WalletError, OSError, ValueError):
            if len(self.failures) > 10_000:
                self.failures.clear()
            self.failures[user] = (count + 1, time.monotonic() + min(60, 2 ** (count + 1)))
            raise WalletError("wrong username or password")
        self.failures.pop(user, None)
        return w

    def _new_session(self, user: str, w: Wallet) -> tuple[str, str]:
        if len(self.sessions) >= MAX_SESSIONS:                 # drop the least recently used
            oldest = min(self.sessions, key=lambda t: self.sessions[t].last_used)
            del self.sessions[oldest]
        token, csrf = secrets.token_hex(32), secrets.token_hex(32)
        self.sessions[token] = Session(user, w, csrf, time.monotonic())
        return token, csrf

    def login(self, username: str, password: str) -> tuple[str, str]:
        user = username.strip().lower()
        with self.lock:
            w = self._check_password(user, password)
            if not w.encrypted:
                raise WalletError("this wallet has no password; the web interface requires one")
            return self._new_session(user, w)

    def signup(self, username: str, password: str) -> tuple[str, str, str, str]:
        """Create a new encrypted wallet. Returns (session, csrf, address, recovery key).
        The recovery key (seed) is returned this once and never again."""
        user = username.strip().lower()
        if not self.allow_signup:
            raise WalletError("sign-ups are closed")
        if not USERNAME_RE.match(user):
            raise WalletError("username: 3-20 characters, lowercase letters, digits, - or _")
        if user in RESERVED or user == self.owner:
            raise WalletError("that username is taken")
        if len(password) < MIN_PASSWORD:
            raise WalletError(f"password must be at least {MIN_PASSWORD} characters")
        if len(password) > 1024:
            raise WalletError("password too long")
        if password.lower() == user:
            raise WalletError("password must not be your username")
        with self.lock:
            now = time.monotonic()
            self.signup_times = [t for t in self.signup_times if now - t < SIGNUP_WINDOW]
            if len(self.signup_times) >= SIGNUPS_PER_WINDOW:
                raise WalletError("too many new accounts right now; try again in a few minutes")
            if self._path_for(user) is not None:
                raise WalletError("that username is taken")
            if self._account_count() >= MAX_ACCOUNTS:
                raise WalletError("sign-ups are full")
            os.makedirs(self.accounts_dir, mode=0o700, exist_ok=True)
            w = Wallet.create(self.p, os.path.join(self.accounts_dir, user + ".json"), password)
            address = w.new_address()
            self.signup_times.append(now)
            token, csrf = self._new_session(user, w)
            return token, csrf, address, w.backup_seed_hex()

    def logout(self, token: str | None) -> None:
        with self.lock:
            self.sessions.pop(token or "", None)

    def logout_all(self) -> None:
        with self.lock:
            self.sessions.clear()

    def check_session(self, cookie_token: str | None, csrf: str | None = None, need_csrf: bool = False,
                      touch: bool = True) -> Session | None:
        """touch=False for background refreshes, so they don't keep the wallet unlocked."""
        with self.lock:
            if not cookie_token:
                return None
            sess = None
            for token, s in self.sessions.items():              # constant-time compare against each
                if secrets.compare_digest(cookie_token, token):
                    sess, found = s, token
            if sess is None:
                return None
            if time.monotonic() - sess.last_used > IDLE_LOCK_SECONDS:
                del self.sessions[found]
                return None
            if need_csrf and (csrf is None or not secrets.compare_digest(csrf, sess.csrf)):
                return None
            if touch:
                sess.last_used = time.monotonic()
            return sess

    # ---- node access ----
    def _node(self, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.node_url + path, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", str(e))
            except Exception:
                msg = str(e)
            raise NodeError(f"node rejected the request: {msg}", e.code, msg)
        except (urllib.error.URLError, OSError):
            raise NodeError(f"cannot reach your node at {self.node_url}. Is it running?")

    def _coins(self, w: Wallet) -> tuple[int, list[tuple[OutPoint, Coin]]]:
        addrs = w.addresses()
        res = self._node("/utxos?address=" + ",".join(addrs)) if addrs else {"height": self._node("/info")["height"], "utxos": []}
        coins = [(OutPoint(bytes.fromhex(u["txid"]), u["index"]),
                  Coin(u["amount"], decode_address(self.p.addr_prefix, u["address"]), u["height"], u["coinbase"]))
                 for u in res["utxos"]]
        return res["height"], coins

    # ---- views ----
    def overview(self, sess: Session) -> dict:
        w = sess.wallet
        with self.lock:
            height, coins = self._coins(w)
            spendable = {op for op, _ in w.spendable(coins, height)}
            per_addr: dict[bytes, int] = {}
            for _, c in coins:
                per_addr[c.address] = per_addr.get(c.address, 0) + c.amount
            total = sum(c.amount for _, c in coins)
            avail = sum(c.amount for op, c in coins if op in spendable)
            addresses = w.addresses()
            return {
                "user": sess.user,
                "network": self.p.name,
                "height": height,
                "balance": format_amount(total),
                "spendable": format_amount(avail),
                "maturing": format_amount(total - avail),
                "receive_address": addresses[-1] if addresses else None,
                "addresses": [{"address": encode_address(self.p.addr_prefix, a),
                               "received": format_amount(per_addr.get(a, 0))}
                              for a in reversed(list(w.address_bytes()))],
                "coins": [{"amount": format_amount(c.amount), "height": c.height,
                           "confirmations": height - c.height + 1, "mining_reward": c.coinbase,
                           "spendable": op in spendable, "txid": op.txid.hex()}
                          for op, c in sorted(coins, key=lambda oc: -oc[1].height) if c.amount > 0][:200],
            }

    def explore(self, sess: Session, kind: str, query: dict) -> dict:
        with self.lock:
            mine = set(sess.wallet.addresses())
        return explorer_query(self._node, kind, query, mine)

    def new_address(self, sess: Session) -> str:
        with self.lock:
            return sess.wallet.new_address()

    def _plan(self, w: Wallet, to: str, amount: str, fee_rate: int, send_all: bool):
        decode_address(self.p.addr_prefix, to)          # clear error for a bad address first
        height, coins = self._coins(w)
        units = None if send_all else parse_amount(amount)
        return w.plan_send(coins, to, units, int(fee_rate), height)

    def preview(self, sess: Session, to: str, amount: str, fee_rate: int, send_all: bool) -> dict:
        with self.lock:
            plan = self._plan(sess.wallet, to, amount, fee_rate, send_all)
            own = plan.dest in sess.wallet.address_bytes()
            return {"to": encode_address(self.p.addr_prefix, plan.dest), "amount": format_amount(plan.amount),
                    "fee": format_amount(plan.fee), "total": format_amount(plan.amount + plan.fee),
                    "change": format_amount(plan.change), "inputs": len(plan.selected), "to_self": own}

    def send(self, sess: Session, to: str, amount: str, fee_rate: int, send_all: bool, password: str,
             expect_amount: str, expect_fee: str) -> dict:
        with self.lock:
            try:
                check = self._check_password(sess.user, password)
            except WalletError as e:
                raise WalletError(f"{e}; nothing was sent")
            if check.backup_seed_hex() != sess.wallet.backup_seed_hex():
                raise WalletError("wallet file changed; log in again")
            plan = self._plan(sess.wallet, to, amount, fee_rate, send_all)
            # never sign something different from what the user confirmed
            if format_amount(plan.amount) != expect_amount or format_amount(plan.fee) != expect_fee:
                raise WalletError("your balance changed since the preview; please review again")
            tx = sess.wallet.sign_send(plan)
            res = self._node("/tx", {"hex": tx.serialize().hex()})
            return {"txid": res["txid"], "amount": format_amount(plan.amount), "fee": format_amount(plan.fee)}


def parse_remote(remote: str) -> tuple[str, str]:
    """'https://host[:port]' -> (Host header value, Origin value). Only https is accepted."""
    from urllib.parse import urlsplit
    u = urlsplit(remote.strip().rstrip("/"))
    if u.scheme != "https" or not u.hostname or u.path or u.query or u.username:
        raise ValueError("remote origin must look like https://name.example.ts.net[:port]")
    host = u.hostname.lower() + (f":{u.port}" if u.port and u.port != 443 else "")
    return host, f"https://{host}"


def make_handler(svc: WalletService, port: int, remote: str | None = None):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}
    remote_host = None
    if remote:
        remote_host, remote_origin = parse_remote(remote)
        allowed_hosts.add(remote_host)
        allowed_origins.add(remote_origin)

    class Handler(BaseHTTPRequestHandler):
        server_version = "patcoin-wallet"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass                                        # never log request details (amounts, addresses)

        # ---- helpers ----
        def _headers(self, code: int, ctype: str, length: int, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()

        def _json(self, code: int, obj, extra: dict | None = None) -> None:
            body = json.dumps(obj).encode()
            self._headers(code, "application/json", len(body), extra)
            self.wfile.write(body)

        def _cookie(self) -> str | None:
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "pw_session":
                    return v
            return None

        def _host_ok(self) -> bool:
            if self.headers.get("Host") not in allowed_hosts:
                self._json(421, {"error": "wrong host"})
                return False
            return True

        # ---- routes ----
        def do_GET(self):
            if not self._host_ok():
                return
            path = self.path.split("?", 1)[0]
            if path in STATIC_FILES:
                name = STATIC_FILES[path]
                try:
                    with open(os.path.join(STATIC_DIR, name), "rb") as f:
                        body = f.read()
                except FileNotFoundError:            # e.g. landing photos not installed
                    return self._json(404, {"error": "not found"})
                ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
                if ctype.startswith("text/") or ctype.endswith("javascript"):
                    ctype += "; charset=utf-8"
                self._headers(200, ctype, len(body))
                self.wfile.write(body)
                return
            if path == "/api/status":
                return self._json(200, {"network": svc.p.name, "prefix": svc.p.addr_prefix,
                                        "signup": svc.allow_signup,
                                        "unlocked": svc.check_session(self._cookie(), touch=False) is not None})
            if path == "/api/overview":
                sess = svc.check_session(self._cookie(), touch=False)
                if not sess:
                    return self._json(401, {"error": "locked"})
                try:
                    return self._json(200, svc.overview(sess))
                except NodeError as e:
                    return self._json(502, {"error": str(e)})
            if path.startswith("/api/explorer/"):
                sess = svc.check_session(self._cookie(), touch=False)
                if not sess:
                    return self._json(401, {"error": "locked"})
                from urllib.parse import parse_qs
                query = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
                try:
                    return self._json(200, svc.explore(sess, path[len("/api/explorer/"):], query))
                except NodeError as e:
                    return self._json(e.status if e.status in (400, 404) else 502, {"error": str(e)})
                except WalletError as e:
                    return self._json(400, {"error": str(e)})
            self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._host_ok():
                return
            if self.headers.get("Origin") not in allowed_origins:
                return self._json(403, {"error": "cross-origin request refused"})
            if (self.headers.get("Content-Type") or "").split(";")[0] != "application/json":
                return self._json(415, {"error": "expected JSON"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if not 0 < n <= MAX_BODY:
                return self._json(413, {"error": "bad request size"})
            try:
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "bad JSON"})

            path = self.path
            try:
                if path in ("/api/login", "/api/signup"):
                    user, pw = str(body.get("username", "")), str(body.get("password", ""))
                    if path == "/api/login":
                        token, csrf = svc.login(user, pw)
                        out = {"csrf": csrf}
                    else:
                        token, csrf, address, key = svc.signup(user, pw)
                        out = {"csrf": csrf, "address": address, "recovery_key": key}
                    cookie = f"pw_session={token}; HttpOnly; SameSite=Strict; Path=/"
                    if self.headers.get("Host") == remote_host:
                        cookie += "; Secure"
                    return self._json(200, out, {"Set-Cookie": cookie})
                sess = svc.check_session(self._cookie(), self.headers.get("X-CSRF-Token"), need_csrf=True)
                if not sess:
                    return self._json(401, {"error": "locked"})
                if path == "/api/logout":
                    svc.logout(self._cookie())
                    return self._json(200, {"ok": True},
                                      {"Set-Cookie": "pw_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
                if path == "/api/ping":                   # user activity: keeps the session alive
                    return self._json(200, {"ok": True})
                if path == "/api/new-address":
                    return self._json(200, {"address": svc.new_address(sess)})
                args = (str(body.get("to", "")), str(body.get("amount", "")),
                        int(body.get("fee_rate", 1)), bool(body.get("send_all", False)))
                if path == "/api/preview":
                    return self._json(200, svc.preview(sess, *args))
                if path == "/api/send":
                    return self._json(200, svc.send(sess, *args, str(body.get("password", "")),
                                                    str(body.get("expect_amount", "")), str(body.get("expect_fee", ""))))
                return self._json(404, {"error": "not found"})
            except (WalletError, AddressError) as e:
                return self._json(400, {"error": str(e)})
            except NodeError as e:
                return self._json(502, {"error": str(e)})
            except (TypeError, ValueError):
                return self._json(400, {"error": "invalid input"})

    return Handler


def serve(params: ConsensusParams, wallet_path: str, node_url: str, port: int, open_browser: bool = True,
          remote: str | None = None, owner: str = "pat", allow_signup: bool = True) -> None:
    if not os.path.exists(wallet_path):
        raise SystemExit(f"no wallet at {wallet_path}; create one first")
    if not Wallet.load(params, wallet_path, unlock=False).encrypted:
        raise SystemExit("this wallet has no password; the web interface only works with encrypted wallets")
    if not USERNAME_RE.match(owner.lower()):
        raise SystemExit("owner name: 3-20 characters, lowercase letters, digits, - or _")
    svc = WalletService(params, wallet_path, node_url, owner=owner, allow_signup=allow_signup)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(svc, port, remote))
    url = f"http://127.0.0.1:{port}/"
    print(f"patcoin wallet ({params.name}) at {url}  (only reachable from this computer; Ctrl+C to stop)")
    if remote:
        print(f"also accepting {parse_remote(remote)[1]}/ (via your private tunnel)")
    print(f"log in as '{svc.owner}' for this node's wallet; sign-ups are {'open' if allow_signup else 'closed'}"
          f" (new wallets go in {svc.accounts_dir})")
    if open_browser:
        import webbrowser
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        svc.logout_all()
        server.server_close()
