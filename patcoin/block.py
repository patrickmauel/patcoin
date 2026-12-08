from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from .address import BURN_ADDRESS
from .encoding import (HASH_LEN, ZERO_HASH, Reader, tagged_hash, u32, u64,
                       varint)
from .params import ConsensusParams
from .tx import OutPoint, Tx, TxIn, TxOut

BLOCK_VERSION = 1
HEADER_LEN = 4 + HASH_LEN + HASH_LEN + 8 + HASH_LEN + 8


@dataclass
class BlockHeader:
    prev_hash: bytes
    merkle_root: bytes
    time: int
    target: int
    nonce: int = 0
    version: int = BLOCK_VERSION

    def pow_prefix(self) -> bytes:
        return (u32(self.version) + self.prev_hash + self.merkle_root
                + u64(self.time) + self.target.to_bytes(HASH_LEN, "big"))

    def serialize(self) -> bytes:
        return self.pow_prefix() + u64(self.nonce)

    @classmethod
    def read(cls, r: Reader) -> "BlockHeader":
        version = r.u32()
        prev, merkle, time = r.read(HASH_LEN), r.read(HASH_LEN), r.u64()
        target = int.from_bytes(r.read(HASH_LEN), "big")
        return cls(prev, merkle, time, target, r.u64(), version)

    def hash(self) -> bytes:
        return tagged_hash("block", self.serialize())

    def meets_target(self) -> bool:
        return int.from_bytes(self.hash(), "big") <= self.target


@dataclass
class Block:
    header: BlockHeader
    txs: list[Tx] = field(default_factory=list)

    def serialize(self) -> bytes:
        return self.header.serialize() + varint(len(self.txs)) + b"".join(t.serialize() for t in self.txs)

    @classmethod
    def deserialize(cls, data: bytes) -> "Block":
        r = Reader(data)
        header = BlockHeader.read(r)
        txs = [Tx.read(r) for _ in range(r.varint())]
        r.end()
        return cls(header, txs)

    @property
    def hash(self) -> bytes:
        return self.header.hash()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Leaves and inner nodes are tagged differently and the leaf count is
    committed, so two different transaction lists can never share a root
    (avoids Bitcoin's CVE-2012-2459 duplicate-leaf problem)."""
    if not leaves:
        return ZERO_HASH
    layer = [tagged_hash("merkle-leaf", h) for h in leaves]
    while len(layer) > 1:
        layer = [tagged_hash("merkle-node", layer[i] + layer[i + 1]) if i + 1 < len(layer) else layer[i]
                 for i in range(0, len(layer), 2)]
    return tagged_hash("merkle-root", u64(len(leaves)) + layer[0])


def coinbase_tx(height: int, amount: int, address: bytes, data: bytes = b"") -> Tx:
    # The height lives in the (txid-covered) prev index, so every coinbase txid is unique.
    return Tx([TxIn(OutPoint(ZERO_HASH, height), b"", data)], [TxOut(amount, address)])


@lru_cache(maxsize=None)
def genesis_block(params: ConsensusParams) -> Block:
    cb = coinbase_tx(0, 0, BURN_ADDRESS, params.genesis_message)
    header = BlockHeader(ZERO_HASH, merkle_root([cb.wtxid]), params.genesis_time, params.pow_limit)
    if params.genesis_nonce is not None:
        header.nonce = params.genesis_nonce
        if not header.meets_target():
            raise ValueError(f"{params.name}: genesis_nonce does not meet the genesis target")
    else:
        while not header.meets_target():
            header.nonce += 1
    return Block(header, [cb])
