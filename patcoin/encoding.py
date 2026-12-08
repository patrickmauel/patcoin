"""Canonical binary encoding. Every value has exactly one valid encoding, so
nothing that gets hashed can be re-encoded differently (no malleability)."""

from __future__ import annotations

import hashlib

HASH_LEN = 48  # 384-bit hashes: 2^192 classical collision resistance, 2^192 Grover preimage
ZERO_HASH = bytes(HASH_LEN)


def tagged_hash(tag: str, data: bytes, n: int = HASH_LEN) -> bytes:
    """Domain-separated SHAKE256. Each use (txid, block, address...) gets its own tag,
    so a hash computed for one purpose can never be replayed as another."""
    t = tag.encode()
    return hashlib.shake_256(b"patcoin\x00" + bytes([len(t)]) + t + data).digest(n)


class DecodeError(ValueError):
    pass


def u8(n: int) -> bytes: return n.to_bytes(1, "big")
def u32(n: int) -> bytes: return n.to_bytes(4, "big")
def u64(n: int) -> bytes: return n.to_bytes(8, "big")


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "big")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "big")
    return b"\xff" + n.to_bytes(8, "big")


def varbytes(b: bytes) -> bytes:
    return varint(len(b)) + b


class Reader:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.pos = 0

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise DecodeError("truncated data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int: return self.read(1)[0]
    def u32(self) -> int: return int.from_bytes(self.read(4), "big")
    def u64(self) -> int: return int.from_bytes(self.read(8), "big")

    def varint(self) -> int:
        first = self.u8()
        if first < 0xFD:
            return first
        size, minimum = {0xFD: (2, 0xFD), 0xFE: (4, 0x10000), 0xFF: (8, 0x100000000)}[first]
        v = int.from_bytes(self.read(size), "big")
        if v < minimum:
            raise DecodeError("non-canonical varint")
        return v

    def varbytes(self, max_len: int) -> bytes:
        n = self.varint()
        if n > max_len:
            raise DecodeError("field too long")
        return self.read(n)

    def end(self) -> None:
        if self.pos != len(self.data):
            raise DecodeError("trailing data")
