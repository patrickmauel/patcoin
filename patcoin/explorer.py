"""Read-only views of the chain for the block explorer. Amounts are in base units.

Every function takes the node's chain (and mempool) and must be called with the
node lock held. Nothing here changes state.
"""

from __future__ import annotations

import re

from .address import AddressError, decode_address, encode_address
from .block import Block
from .chain import Chain, Entry, Mempool
from .encoding import HASH_LEN
from .tx import Coin, OutPoint, Tx

MAX_LIST = 50
MAX_TXS_SHOWN = 500
HEX_ID = re.compile(rf"^[0-9a-f]{{{HASH_LEN * 2}}}$")


class NotFound(Exception):
    pass


def _addr(chain: Chain, raw: bytes) -> str:
    return encode_address(chain.p.addr_prefix, raw)


def _hex_id(text: str) -> bytes:
    text = text.strip().lower()
    if not HEX_ID.match(text):
        raise ValueError(f"expected a {HASH_LEN * 2}-character hex id")
    return bytes.fromhex(text)


def _main_entry(chain: Chain, ident: str) -> Entry:
    ident = ident.strip()
    if ident.isdigit():
        h = int(ident)
        if h > chain.height:
            raise NotFound(f"no block at height {h} yet (tip is {chain.height})")
        return chain.main[h]
    e = chain.entries.get(_hex_id(ident))
    if e is None or not chain.in_main(e):
        raise NotFound("block not found in the main chain")
    return e


def _summary(chain: Chain, e: Entry) -> dict:
    b = e.block
    cb = b.txs[0]
    return {"height": e.height, "hash": e.hash.hex(), "time": b.header.time, "txs": len(b.txs),
            "size": len(b.serialize()), "reward": sum(o.amount for o in cb.outputs),
            "miner": _addr(chain, cb.outputs[0].address) if cb.outputs else None}


def blocks(chain: Chain, before: int | None = None, limit: int = 20) -> dict:
    top = chain.height if before is None else min(chain.height, before - 1)
    limit = max(1, min(MAX_LIST, limit))
    rows = [_summary(chain, chain.main[h]) for h in range(top, max(-1, top - limit), -1)]
    return {"tip": chain.height, "blocks": rows}


def _spent_lookup(chain: Chain, e: Entry) -> dict[OutPoint, Coin]:
    """Coins spent by this block: from its undo data, plus outputs created and spent inside it."""
    spent = dict(chain.undo.get(e.hash, []))
    for tx in e.block.txs:
        txid = tx.txid
        for i, o in enumerate(tx.outputs):
            spent.setdefault(OutPoint(txid, i), Coin(o.amount, o.address, e.height, tx.is_coinbase))
    return spent


def _tx_view(chain: Chain, tx: Tx, lookup: dict[OutPoint, Coin], confirmed: bool) -> dict:
    txid = tx.txid
    inputs, total_in = [], 0
    if not tx.is_coinbase:
        for txin in tx.inputs:
            c = lookup.get(txin.prev) or chain.utxo.get(txin.prev)
            if c:
                total_in += c.amount
            inputs.append({"txid": txin.prev.txid.hex(), "index": txin.prev.index,
                           "address": _addr(chain, c.address) if c else None,
                           "amount": c.amount if c else None})
    total_out = sum(o.amount for o in tx.outputs)
    outputs = []
    for i, o in enumerate(tx.outputs):
        unspent = OutPoint(txid, i) in chain.utxo
        outputs.append({"index": i, "address": _addr(chain, o.address), "amount": o.amount,
                        "spent": None if not confirmed else not unspent})
    return {"txid": txid.hex(), "coinbase": tx.is_coinbase, "size": len(tx.serialize()),
            "inputs": inputs, "outputs": outputs, "total_out": total_out,
            "fee": None if tx.is_coinbase else total_in - total_out}


def block(chain: Chain, ident: str) -> dict:
    e = _main_entry(chain, ident)
    b = e.block
    lookup = _spent_lookup(chain, e)
    txs = [_tx_view(chain, tx, lookup, True) for tx in b.txs[:MAX_TXS_SHOWN]]
    fees = sum(t["fee"] or 0 for t in txs)
    nxt = chain.main[e.height + 1].hash.hex() if e.height < chain.height else None
    return {**_summary(chain, e), "prev_hash": b.header.prev_hash.hex(), "next_hash": nxt,
            "merkle_root": b.header.merkle_root.hex(), "nonce": b.header.nonce,
            "target": hex(b.header.target), "confirmations": chain.height - e.height + 1,
            "fees": fees, "transactions": txs, "more_txs": max(0, len(b.txs) - MAX_TXS_SHOWN)}


def transaction(chain: Chain, mempool: Mempool | None, ident: str) -> dict:
    txid = _hex_id(ident)
    bh = chain.tx_index.get(txid)
    if bh is not None:
        e = chain.entries[bh]
        tx = next(t for t in e.block.txs if t.txid == txid)
        view = _tx_view(chain, tx, _spent_lookup(chain, e), True)
        return {**view, "status": "confirmed", "height": e.height, "block_hash": bh.hex(),
                "time": e.block.header.time, "confirmations": chain.height - e.height + 1}
    if mempool is not None and txid in mempool.txs:
        entry = mempool.txs[txid]
        tx = entry if isinstance(entry, Tx) else entry[0]
        return {**_tx_view(chain, tx, {}, False), "status": "pending", "confirmations": 0}
    raise NotFound("transaction not found")


def address(chain: Chain, text: str) -> dict:
    raw = decode_address(chain.p.addr_prefix, text.strip())
    every = chain.coins_for({raw})
    coins = sorted((oc for oc in every if oc[1].amount > 0), key=lambda oc: -oc[1].height)
    return {"address": _addr(chain, raw), "balance": sum(c.amount for _, c in coins), "count": len(coins),
            "empty": len(every) - len(coins),
            "unspent": [{"txid": op.txid.hex(), "index": op.index, "amount": c.amount, "height": c.height,
                         "coinbase": c.coinbase} for op, c in coins[:200]]}


def search(chain: Chain, mempool: Mempool | None, query: str) -> dict:
    q = query.strip()
    if q.isdigit():
        _main_entry(chain, q)
        return {"type": "block", "id": q}
    if q.lower().startswith(chain.p.addr_prefix + "1"):
        try:
            decode_address(chain.p.addr_prefix, q)
        except AddressError as e:
            raise ValueError(f"not a valid address: {e}")
        return {"type": "address", "id": q.lower()}
    try:
        ident = _hex_id(q)
    except ValueError:
        raise ValueError("enter a block height, block hash, transaction id or address")
    e = chain.entries.get(ident)
    if e is not None and chain.in_main(e):
        return {"type": "block", "id": ident.hex()}
    if ident in chain.tx_index or (mempool is not None and ident in mempool.txs):
        return {"type": "tx", "id": ident.hex()}
    raise NotFound("no block or transaction with that id")
