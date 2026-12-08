"""Transactions (UTXO model, like Bitcoin).

The txid covers everything except signatures, so a signature (SLH-DSA signing
is randomized) can never change a txid. The block's merkle tree commits to the
full transaction including signatures (wtxid).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .address import ADDR_LEN
from .encoding import (HASH_LEN, ZERO_HASH, Reader, tagged_hash, u32, u64,
                       varbytes, varint)

TX_VERSION = 1
MAX_WITNESS_FIELD = 64_000
MAX_COINBASE_DATA = 100


@dataclass(frozen=True)
class OutPoint:
    txid: bytes
    index: int


@dataclass
class TxIn:
    prev: OutPoint
    pubkey: bytes = b""
    sig: bytes = b""          # for a coinbase: free-form data (<= 100 bytes)


@dataclass(frozen=True)
class TxOut:
    amount: int
    address: bytes            # version byte + 48-byte pubkey hash


@dataclass
class Tx:
    inputs: list[TxIn]
    outputs: list[TxOut]
    version: int = TX_VERSION

    # ---- encoding ----
    def serialize_unsigned(self) -> bytes:
        out = [u32(self.version), varint(len(self.inputs))]
        for i in self.inputs:
            out += [i.prev.txid, u32(i.prev.index)]
        out.append(varint(len(self.outputs)))
        for o in self.outputs:
            out += [u64(o.amount), o.address]
        return b"".join(out)

    def serialize(self) -> bytes:
        return self.serialize_unsigned() + b"".join(varbytes(i.pubkey) + varbytes(i.sig) for i in self.inputs)

    @classmethod
    def read(cls, r: Reader) -> "Tx":
        version = r.u32()
        inputs = [TxIn(OutPoint(r.read(HASH_LEN), r.u32())) for _ in range(r.varint())]
        outputs = [TxOut(r.u64(), r.read(ADDR_LEN)) for _ in range(r.varint())]
        for i in inputs:
            i.pubkey = r.varbytes(MAX_WITNESS_FIELD)
            i.sig = r.varbytes(MAX_WITNESS_FIELD)
        return cls(inputs, outputs, version)

    @classmethod
    def deserialize(cls, data: bytes) -> "Tx":
        r = Reader(data)
        tx = cls.read(r)
        r.end()
        return tx

    # ---- identity ----
    @property
    def txid(self) -> bytes:
        return tagged_hash("txid", self.serialize_unsigned())

    @property
    def wtxid(self) -> bytes:
        return tagged_hash("wtxid", self.serialize())

    @property
    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].prev.txid == ZERO_HASH

    def sighash(self, index: int, spent: TxOut, chain_id: bytes) -> bytes:
        """What input `index` signs: the network, the whole transaction (minus
        signatures), which input this is, and the amount/address being spent."""
        return tagged_hash(
            "sighash",
            chain_id + self.txid + u32(index) + u64(spent.amount) + spent.address,
        )


@dataclass(frozen=True)
class Coin:
    """An unspent output plus the context needed to validate spending it."""
    amount: int
    address: bytes
    height: int
    coinbase: bool

    @property
    def out(self) -> TxOut:
        return TxOut(self.amount, self.address)
