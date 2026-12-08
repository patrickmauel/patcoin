"""Public website: the landing page, a read-only block explorer and get-started steps.

It holds no keys and has no accounts. Visitors run their own wallet locally.

Security model
--------------
* Read-only: only GET (and HEAD) are served. There is nothing to sign, log in to or submit.
* Requests whose Host header is not one of the configured domains are refused,
  which blocks DNS rebinding and stray traffic hitting the server by IP address.
* Per-client rate limits and a connection cap keep one visitor from starving the rest.
  Meant to run behind a local reverse proxy (Caddy) that terminates HTTPS and
  sets X-Forwarded-For.
* The same strict Content-Security-Policy as the wallet: only this server's own
  script, styles and images. No third-party code, no inline code, no framing.
"""

from __future__ import annotations

import json
import mimetypes
import os
from urllib.parse import parse_qs

from http.server import BaseHTTPRequestHandler

from .node import BoundedServer, RateLimiter, REQUEST_TIMEOUT
from .params import ConsensusParams
from .webwallet import CSP, STATIC_DIR, STATIC_FILES, NodeError, explorer_query, node_get
from .wallet import WalletError


def make_handler(params: ConsensusParams, node_url: str, hosts: set[str], repo: str | None,
                 peer_url: str | None, trust_proxy: bool = False):
    limiter = RateLimiter(rate=8, burst=40)
    status = {"mode": "site", "network": params.name, "prefix": params.addr_prefix,
              "repo": repo, "peer": peer_url, "signup": False, "unlocked": False}

    class Handler(BaseHTTPRequestHandler):
        timeout = REQUEST_TIMEOUT
        server_version = "patcoin-site"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _client(self) -> str:
            ip = self.client_address[0]
            if trust_proxy and ip in ("127.0.0.1", "::1"):
                fwd = self.headers.get("X-Forwarded-For", "")
                if fwd:
                    return fwd.split(",")[-1].strip()[:64]
            return ip

        def _headers(self, code: int, ctype: str, length: int, cache: str = "no-store") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
            self.send_header("Cache-Control", cache)
            self.end_headers()

        def _json(self, code: int, obj, cache: str = "no-store") -> None:
            body = json.dumps(obj).encode()
            self._headers(code, "application/json", len(body), cache)
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if (self.headers.get("Host") or "").lower() not in hosts:
                return self._json(421, {"error": "wrong host"})
            if not limiter.allow(self._client()):
                return self._json(429, {"error": "too many requests; slow down"})
            path, _, qs = self.path.partition("?")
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
                cache = "public, max-age=86400" if path.startswith("/img/") else "no-cache"
                self._headers(200, ctype, len(body), cache)
                if self.command != "HEAD":
                    self.wfile.write(body)
                return
            if path == "/api/status":
                return self._json(200, status)
            if path.startswith("/api/explorer/"):
                try:
                    data = explorer_query(lambda p: node_get(node_url, p), path[len("/api/explorer/"):],
                                          parse_qs(qs), set())
                    return self._json(200, data, "public, max-age=5")
                except NodeError as e:
                    return self._json(e.status if e.status in (400, 404) else 502, {"error": str(e)})
                except WalletError as e:
                    return self._json(400, {"error": str(e)})
            self._json(404, {"error": "not found"})

        def _refuse(self):
            self._json(405, {"error": "this site is read-only"})

        do_POST = do_PUT = do_DELETE = do_PATCH = _refuse

    return Handler


def serve(params: ConsensusParams, node_url: str, port: int, domains: list[str], repo: str | None,
          trust_proxy: bool, bind: str = "127.0.0.1") -> None:
    hosts = {d.strip().lower() for d in domains if d.strip()} | {f"127.0.0.1:{port}", f"localhost:{port}"}
    public = next((d for d in domains if d.strip()), None)
    peer = f"https://{public.strip().lower()}/p2p" if public else None
    server = BoundedServer((bind, port), make_handler(params, node_url, hosts, repo, peer, trust_proxy),
                           max_connections=128)
    print(f"patcoin site ({params.name}) on http://{bind}:{port}/  serving {', '.join(sorted(hosts))}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
