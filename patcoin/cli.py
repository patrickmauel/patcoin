from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import urllib.request

from .address import AddressError, decode_address
from .params import NETWORKS
from .tx import Coin, OutPoint
from .wallet import Wallet, WalletError, format_amount, parse_amount

DEFAULT_PORT = {"main": 8433, "regtest": 18433}
WALLET_UI_PORT = {"main": 8480, "regtest": 18480}


def fmt(units: int) -> str:
    return format_amount(units)


def http(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise SystemExit(f"node error: {json.loads(e.read()).get('error')}")
    except urllib.error.URLError as e:
        raise SystemExit(f"cannot reach node at {url}: {e.reason}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="patcoin", description="Hash-based, post-quantum cryptocurrency")
    ap.add_argument("--network", choices=NETWORKS, default="main")
    ap.add_argument("--datadir", default=os.path.expanduser("~/.patcoin"))
    ap.add_argument("--node", help="node URL (default http://127.0.0.1:<network port>)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("node", help="run a full node")
    n.add_argument("--bind", default="127.0.0.1")
    n.add_argument("--trust-proxy", action="store_true",
                   help="behind a local reverse proxy: rate-limit by its X-Forwarded-For header")
    n.add_argument("--port", type=int)
    n.add_argument("--peer", action="append", default=[], help="peer node URL (repeatable)")
    n.add_argument("--mine-to", metavar="ADDRESS", help="mine blocks paying to this address")
    n.add_argument("-v", "--verbose", action="store_true")

    sub.add_parser("info", help="show node status")
    st = sub.add_parser("site", help="run the public website (landing page + read-only explorer)")
    st.add_argument("--port", type=int, default=8080)
    st.add_argument("--bind", default="127.0.0.1")
    st.add_argument("--domain", action="append", default=[],
                    help="public host name to serve, e.g. patcoin.example (repeatable)")
    st.add_argument("--repo", help="where people download the code, shown on the get-started steps")
    st.add_argument("--trust-proxy", action="store_true",
                    help="behind a local reverse proxy: rate-limit by its X-Forwarded-For header")

    w = sub.add_parser("wallet", help="wallet commands")
    ws = w.add_subparsers(dest="wcmd", required=True)
    c = ws.add_parser("create")
    c.add_argument("--no-password", action="store_true", help="store the seed unencrypted (not recommended)")
    r = ws.add_parser("restore")
    r.add_argument("seed_hex")
    r.add_argument("--no-password", action="store_true")
    ws.add_parser("address", help="generate a fresh receiving address")
    ws.add_parser("addresses")
    ws.add_parser("balance")
    ws.add_parser("backup", help="print the master seed (keep it offline and secret)")
    ui = ws.add_parser("ui", help="open the wallet in your browser (local only)")
    ui.add_argument("--port", type=int)
    ui.add_argument("--no-browser", action="store_true", help="don't open a browser window")
    ui.add_argument("--remote", metavar="HTTPS_URL",
                    help="also accept this https origin, e.g. a `tailscale serve` address")
    ui.add_argument("--owner", default="pat", help="username that logs in to this node's own wallet (default pat)")
    ui.add_argument("--no-signup", action="store_true", help="don't let new people create wallets")
    s = ws.add_parser("send")
    s.add_argument("to")
    s.add_argument("amount")
    s.add_argument("--fee-rate", type=int, default=1, help="base units per byte")

    a = ap.parse_args(argv)
    params = NETWORKS[a.network]
    datadir = os.path.join(a.datadir, a.network)
    node_url = (a.node or f"http://127.0.0.1:{DEFAULT_PORT[a.network]}").rstrip("/")
    wallet_path = os.path.join(datadir, "wallet.json")

    if a.cmd == "node":
        from .node import Node
        logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                            format="%(asctime)s %(message)s")
        try:
            mine_to = decode_address(params.addr_prefix, a.mine_to) if a.mine_to else None
        except AddressError as e:
            raise SystemExit(str(e))
        print(f"loading chain from {datadir} ...", file=sys.stderr)
        node = Node(params, datadir, a.peer, mine_to)
        node.serve(a.bind, a.port or DEFAULT_PORT[a.network], a.trust_proxy)
        return

    if a.cmd == "site":
        from .site import serve as serve_site
        serve_site(params, node_url, a.port, a.domain, a.repo, a.trust_proxy, a.bind)
        return

    if a.cmd == "info":
        print(json.dumps(http(node_url + "/info"), indent=2))
        return

    def ask_new_password(no_password: bool) -> str | None:
        if no_password:
            return None
        pw = getpass.getpass("New wallet password: ")
        if pw != getpass.getpass("Repeat password: "):
            raise SystemExit("passwords do not match")
        if len(pw) < 12:
            raise SystemExit("use at least 12 characters")
        return pw

    def open_wallet(unlock: bool) -> Wallet:
        if not os.path.exists(wallet_path):
            raise SystemExit(f"no wallet at {wallet_path}; run: patcoin --network {a.network} wallet create"
                             + ("  (did you mean --network regtest?)" if a.network == "main" else ""))
        w = Wallet.load(params, wallet_path, unlock=False)
        if not unlock:
            return w
        pw = getpass.getpass("Wallet password: ") if w.encrypted else None
        return Wallet.load(params, wallet_path, pw)

    try:
        if a.wcmd in ("create", "restore"):
            os.makedirs(datadir, exist_ok=True)
            seed = None
            if a.wcmd == "restore":
                seed = bytes.fromhex(a.seed_hex)
                if len(seed) != 32:
                    raise SystemExit("seed must be 64 hex characters")
            w = Wallet.create(params, wallet_path, ask_new_password(a.no_password), seed)
            print(f"wallet written to {wallet_path}")
            print("first address:", w.new_address())
            if a.wcmd == "create":
                print(f"Back up your seed now with: patcoin --network {a.network} wallet backup"
                      "  (write it down; never store it online)")
        elif a.wcmd == "ui":
            from .webwallet import serve
            try:
                serve(params, wallet_path, node_url, a.port or WALLET_UI_PORT[a.network], not a.no_browser, a.remote,
                      a.owner, not a.no_signup)
            except ValueError as e:
                raise SystemExit(str(e))
        elif a.wcmd == "address":
            print(open_wallet(True).new_address())
        elif a.wcmd == "addresses":
            print("\n".join(open_wallet(False).addresses()))
        elif a.wcmd == "backup":
            print(open_wallet(True).backup_seed_hex())
        elif a.wcmd == "balance":
            w = open_wallet(False)
            res = http(node_url + "/utxos?address=" + ",".join(w.addresses()))
            total = sum(u["amount"] for u in res["utxos"])
            immature = sum(u["amount"] for u in res["utxos"] if u["coinbase"]
                           and res["height"] + 1 - u["height"] < params.coinbase_maturity)
            print(f"balance: {fmt(total)}  (immature mining rewards: {fmt(immature)})  height {res['height']}")
        elif a.wcmd == "send":
            amount = parse_amount(a.amount)
            decode_address(params.addr_prefix, a.to)
            w = open_wallet(True)
            res = http(node_url + "/utxos?address=" + ",".join(w.addresses()))
            coins = [(OutPoint(bytes.fromhex(u["txid"]), u["index"]),
                      Coin(u["amount"], decode_address(params.addr_prefix, u["address"]), u["height"], u["coinbase"]))
                     for u in res["utxos"]]
            print("signing (SLH-DSA is slow to sign; a few seconds per input) ...", file=sys.stderr)
            tx = w.build_send(coins, a.to, amount, a.fee_rate, res["height"],
                              progress=lambda i, n: print(f"  signed input {i}/{n}", file=sys.stderr))
            out = http(node_url + "/tx", {"hex": tx.serialize().hex()})
            print("sent, txid", out["txid"])
    except (WalletError, AddressError) as e:
        raise SystemExit(str(e))


if __name__ == "__main__":
    main()
