"""Consensus rules: block/tx validation, UTXO set, most-work fork choice, reorgs."""

from __future__ import annotations

import os
import struct
import time as _time
from dataclasses import dataclass

from .address import ADDR_LEN, address_from_pubkey
from .block import Block, BlockHeader, genesis_block, merkle_root
from .encoding import ZERO_HASH, DecodeError, tagged_hash
from .params import MAX_MONEY, POW_SPACE, ConsensusParams
from .tx import MAX_COINBASE_DATA, TX_VERSION, Coin, OutPoint, Tx, TxOut

MEDIAN_TIME_BLOCKS = 11


class ValidationError(Exception):
    pass


class OrphanError(ValidationError):
    """Parent block unknown. Not necessarily invalid: the caller should sync."""


def block_work(target: int) -> int:
    return POW_SPACE // (target + 1)


@dataclass(eq=False)
class Entry:
    block: Block
    hash: bytes
    height: int
    work: int                      # cumulative chain work up to and including this block
    parent: "Entry | None"
    status: str = "pending"        # pending | valid | invalid

    @property
    def header(self) -> BlockHeader:
        return self.block.header


# ---------------------------------------------------------------- stateless checks

def check_tx_static(tx: Tx) -> None:
    if tx.version != TX_VERSION:
        raise ValidationError("unknown tx version")
    if not tx.inputs or not tx.outputs:
        raise ValidationError("tx needs inputs and outputs")
    total = 0
    for o in tx.outputs:
        if len(o.address) != ADDR_LEN:
            raise ValidationError("bad output address")
        if o.amount < (0 if tx.is_coinbase else 1) or o.amount > MAX_MONEY:
            raise ValidationError("output amount out of range")
        total += o.amount
    if total > MAX_MONEY:
        raise ValidationError("outputs exceed max money")
    if tx.is_coinbase:
        if tx.inputs[0].pubkey or len(tx.inputs[0].sig) > MAX_COINBASE_DATA:
            raise ValidationError("bad coinbase witness")
        return
    seen = set()
    for i in tx.inputs:
        if i.prev.txid == ZERO_HASH:
            raise ValidationError("null input in non-coinbase tx")
        if i.prev in seen:
            raise ValidationError("tx spends the same output twice")
        seen.add(i.prev)


def check_block_static(block: Block, params: ConsensusParams) -> None:
    if len(block.serialize()) > params.max_block_bytes:
        raise ValidationError("block too large")
    if not block.txs or not block.txs[0].is_coinbase:
        raise ValidationError("first tx must be coinbase")
    if any(t.is_coinbase for t in block.txs[1:]):
        raise ValidationError("multiple coinbases")
    for t in block.txs:
        check_tx_static(t)
    if len({t.txid for t in block.txs}) != len(block.txs):
        raise ValidationError("duplicate txid in block")
    if merkle_root([t.wtxid for t in block.txs]) != block.header.merkle_root:
        raise ValidationError("merkle root mismatch")


# ---------------------------------------------------------------- chain state

class Chain:
    def __init__(self, params: ConsensusParams, datadir: str | None = None):
        self.p = params
        self.entries: dict[bytes, Entry] = {}
        self.main: list[Entry] = []
        self.utxo: dict[OutPoint, Coin] = {}
        self.undo: dict[bytes, list[tuple[OutPoint, Coin]]] = {}
        self.sig_cache: set[bytes] = set()
        self.listeners = []          # called with no args after the tip changes
        self._last_error = ""
        self.disconnected_txs: list[Tx] = []   # from blocks undone by a reorg; mempool re-adds them
        self.tx_index: dict[bytes, bytes] = {}  # txid -> hash of the main-chain block holding it

        g = genesis_block(params)
        ge = Entry(g, g.hash, 0, block_work(g.header.target), None, "valid")
        self.entries[ge.hash] = ge
        self.main.append(ge)         # genesis outputs are never spendable
        for tx in g.txs:
            self.tx_index[tx.txid] = ge.hash

        self._store = None
        if datadir:
            os.makedirs(datadir, exist_ok=True)
            path = os.path.join(datadir, "blocks.dat")
            self._load(path)
            self._store = open(path, "ab")

    # ---- persistence: append-only file of length-prefixed blocks ----
    def _load(self, path: str) -> None:
        if not os.path.exists(path):
            return
        with open(path, "rb") as f:
            data = f.read()
        pos = 0
        while pos + 4 <= len(data):
            (n,) = struct.unpack(">I", data[pos:pos + 4])
            raw = data[pos + 4:pos + 4 + n]
            if len(raw) < n:
                break                # torn write at the end; ignore
            pos += 4 + n
            try:
                self.add_block(Block.deserialize(raw), now=1 << 62)
            except (ValidationError, DecodeError):
                pass

    def _persist(self, block: Block) -> None:
        if self._store:
            raw = block.serialize()
            self._store.write(struct.pack(">I", len(raw)) + raw)
            self._store.flush()
            os.fsync(self._store.fileno())

    def close(self) -> None:
        if self._store:
            self._store.close()
            self._store = None

    # ---- queries ----
    @property
    def tip(self) -> Entry:
        return self.main[-1]

    @property
    def height(self) -> int:
        return self.tip.height

    def in_main(self, e: Entry) -> bool:
        return e.height < len(self.main) and self.main[e.height] is e

    def median_time_past(self, e: Entry) -> int:
        times = []
        while e is not None and len(times) < MEDIAN_TIME_BLOCKS:
            times.append(e.header.time)
            e = e.parent
        return sorted(times)[len(times) // 2]

    def next_target(self, prev: Entry) -> int:
        """Average target of the last N blocks, scaled by how fast they came.
        Recomputed every block; the per-window swing is clamped to 4x."""
        window = min(self.p.retarget_window, prev.height)
        if window == 0:
            return self.p.pow_limit
        e, total = prev, 0
        for _ in range(window):
            total += e.header.target
            e = e.parent
        expected = window * self.p.target_spacing
        span = max(expected // 4, min(expected * 4, prev.header.time - e.header.time))
        return max(1, min(self.p.pow_limit, total // window * span // expected))

    def locator(self) -> list[bytes]:
        out, step, h = [], 1, self.height
        while h > 0:
            out.append(self.main[h].hash)
            if len(out) >= 10:
                step *= 2
            h -= step
        out.append(self.main[0].hash)
        return out

    def blocks_after(self, locator: list[bytes], limit: int) -> list[Block]:
        start = 0
        for h in locator:
            e = self.entries.get(h)
            if e and self.in_main(e):
                start = e.height + 1
                break
        return [e.block for e in self.main[start:start + limit]]

    # ---- adding blocks ----
    def add_block(self, block: Block, now: int | None = None) -> str:
        now = int(_time.time()) if now is None else now
        h = block.hash
        if h in self.entries:
            if self.entries[h].status == "invalid":
                raise ValidationError("block previously found invalid")
            return "duplicate"
        hdr = block.header
        prev = self.entries.get(hdr.prev_hash)
        if prev is None:
            raise OrphanError("unknown parent block")
        if prev.status == "invalid":
            raise ValidationError("parent block is invalid")
        if hdr.version != 1:
            raise ValidationError("unknown block version")
        if hdr.target != self.next_target(prev):
            raise ValidationError("wrong difficulty target")
        if not hdr.meets_target():
            raise ValidationError("insufficient proof of work")
        if hdr.time <= self.median_time_past(prev):
            raise ValidationError("block time not after median of last 11")
        if hdr.time > now + self.p.max_future_drift:
            raise ValidationError("block time too far in the future")
        check_block_static(block, self.p)

        entry = Entry(block, h, prev.height + 1, prev.work + block_work(hdr.target), prev)
        self.entries[h] = entry
        self._persist(block)
        if entry.work > self.tip.work:
            old_tip = self.tip
            self._reorg_to(entry)
            if self.tip is not old_tip:
                for fn in self.listeners:
                    fn()
            if entry.status == "invalid":
                raise ValidationError(self._last_error)
        return "added"

    def _reorg_to(self, target: Entry) -> None:
        path, e = [], target
        while not self.in_main(e):
            path.append(e)
            e = e.parent
        fork = e
        path.reverse()
        disconnected = []
        while self.tip is not fork:
            disconnected.append(self.tip)
            self._disconnect_tip()
        for i, ent in enumerate(path):
            try:
                self._connect(ent)
            except ValidationError as err:
                self._last_error = str(err)
                for bad in path[i:]:
                    bad.status = "invalid"
                # back out and restore whichever branch now has the most work
                while self.tip is not fork:
                    self._disconnect_tip()
                for old in reversed(disconnected):
                    self._connect(old)
                if i > 0 and path[i - 1].work > self.tip.work:
                    self._reorg_to(path[i - 1])
                return

    def _check_spend(self, tx: Tx, index: int, coin: Coin) -> None:
        scheme = self.p.scheme(coin.address[0])
        if scheme is None:
            raise ValidationError("output is unspendable")
        txin = tx.inputs[index]
        if len(txin.pubkey) != scheme.p.pk_bytes or len(txin.sig) != scheme.p.sig_bytes:
            raise ValidationError("bad public key or signature length")
        if address_from_pubkey(coin.address[0], txin.pubkey) != coin.address:
            raise ValidationError("public key does not match address")
        msg = tx.sighash(index, coin.out, self.p.chain_id)
        key = tagged_hash("sig-cache", msg + txin.pubkey + txin.sig)
        if key in self.sig_cache:
            return
        if not scheme.verify(msg, txin.sig, txin.pubkey, self.p.sig_context):
            raise ValidationError("invalid signature")
        self.sig_cache.add(key)

    def check_tx_inputs(self, tx: Tx, height: int, view) -> int:
        """Validate a non-coinbase tx against `view(outpoint) -> Coin | None`. Returns the fee."""
        total_in = 0
        for i, txin in enumerate(tx.inputs):
            coin = view(txin.prev)
            if coin is None:
                raise ValidationError("input missing or already spent")
            if coin.coinbase and height - coin.height < self.p.coinbase_maturity:
                raise ValidationError("coinbase output not yet mature")
            self._check_spend(tx, i, coin)
            total_in += coin.amount
        total_out = sum(o.amount for o in tx.outputs)
        if total_out > total_in:
            raise ValidationError("outputs exceed inputs")
        return total_in - total_out

    def _connect(self, e: Entry) -> None:
        """Fully validate e against the current tip and apply it. Atomic: on error nothing changes."""
        block, height = e.block, e.height
        spent: dict[OutPoint, Coin] = {}
        created: dict[OutPoint, Coin] = {}

        def view(op: OutPoint):
            if op in spent:
                return None
            return created.get(op) or self.utxo.get(op)

        fees = 0
        for tx in block.txs[1:]:
            fees += self.check_tx_inputs(tx, height, view)
            for txin in tx.inputs:
                if txin.prev in created:
                    created.pop(txin.prev)          # created and spent inside this block
                else:
                    spent[txin.prev] = self.utxo[txin.prev]
            self._add_outputs(tx, height, False, created)

        cb = block.txs[0]
        if cb.inputs[0].prev.index != height:
            raise ValidationError("coinbase must commit to block height")
        if sum(o.amount for o in cb.outputs) > self.p.subsidy(height) + fees:
            raise ValidationError("coinbase pays too much")
        self._add_outputs(cb, height, True, created)

        for op in spent:
            del self.utxo[op]
        self.utxo.update(created)
        self.undo[e.hash] = list(spent.items())
        for tx in block.txs:
            self.tx_index[tx.txid] = e.hash
        self.main.append(e)
        e.status = "valid"

    def _add_outputs(self, tx: Tx, height: int, coinbase: bool, created: dict) -> None:
        txid = tx.txid
        for i, o in enumerate(tx.outputs):
            op = OutPoint(txid, i)
            if op in self.utxo or op in created:
                raise ValidationError("tx would overwrite an unspent output")
            created[op] = Coin(o.amount, o.address, height, coinbase)

    def _disconnect_tip(self) -> None:
        e = self.main.pop()
        self.disconnected_txs.extend(e.block.txs[1:])
        for tx in e.block.txs:
            txid = tx.txid
            self.tx_index.pop(txid, None)
            for i in range(len(tx.outputs)):
                self.utxo.pop(OutPoint(txid, i), None)
        for op, coin in self.undo.pop(e.hash):
            self.utxo[op] = coin

    # ---- wallet helpers ----
    def coins_for(self, addresses: set[bytes]) -> list[tuple[OutPoint, Coin]]:
        return [(op, c) for op, c in self.utxo.items() if c.address in addresses]


# ---------------------------------------------------------------- mempool

class Mempool:
    """Unconfirmed transactions. To stay simple it only accepts transactions that
    spend confirmed outputs, and the first-seen spend of an output wins."""

    MAX_TX_BYTES = 1_000_000
    MAX_POOL_BYTES = 64_000_000       # about 16 full blocks of waiting transactions

    def __init__(self, chain: Chain, min_fee_rate: int = 1):
        self.chain = chain
        self.min_fee_rate = min_fee_rate        # base units per byte
        self.txs: dict[bytes, tuple[Tx, int, int]] = {}   # txid -> (tx, fee, size)
        self.spent: dict[OutPoint, bytes] = {}
        self.bytes = 0

    def accept(self, tx: Tx) -> bytes:
        txid = tx.txid
        if txid in self.txs:
            return txid
        check_tx_static(tx)
        if tx.is_coinbase:
            raise ValidationError("coinbase outside a block")
        size = len(tx.serialize())
        if size > self.MAX_TX_BYTES:
            raise ValidationError("tx too large")
        if self.bytes + size > self.MAX_POOL_BYTES:
            raise ValidationError("mempool full; try again after the next block")
        for txin in tx.inputs:
            if txin.prev in self.spent:
                raise ValidationError("conflicts with a transaction already in the mempool")
        fee = self.chain.check_tx_inputs(tx, self.chain.height + 1, self.chain.utxo.get)
        if fee < size * self.min_fee_rate:
            raise ValidationError(f"fee too low: need at least {size * self.min_fee_rate}")
        self.txs[txid] = (tx, fee, size)
        self.bytes += size
        for txin in tx.inputs:
            self.spent[txin.prev] = txid
        return txid

    def revalidate(self) -> None:
        old = [t for t, _, _ in self.txs.values()] + self.chain.disconnected_txs
        self.chain.disconnected_txs = []
        self.txs.clear()
        self.spent.clear()
        self.bytes = 0
        for tx in old:
            try:
                self.accept(tx)
            except ValidationError:
                pass

    def select(self, max_bytes: int) -> tuple[list[Tx], int]:
        chosen, fees, used = [], 0, 0
        for tx, fee, size in sorted(self.txs.values(), key=lambda t: t[1] / t[2], reverse=True):
            if used + size <= max_bytes:
                chosen.append(tx)
                fees += fee
                used += size
        return chosen, fees
