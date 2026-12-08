"""Addresses commit to a hash of the public key, never the key itself.

Address bytes = version (1) || SHAKE256-384(version || public key) (48)
Address text  = prefix "1" base32(address bytes || 6-byte checksum)
"""

from __future__ import annotations

import base64
import secrets

from .encoding import HASH_LEN, tagged_hash

ADDR_LEN = 1 + HASH_LEN
CHECKSUM_LEN = 6
BURN_ADDRESS = bytes(ADDR_LEN)  # version 0: no signature scheme can ever spend it


class AddressError(ValueError):
    pass


def address_from_pubkey(version: int, pubkey: bytes) -> bytes:
    return bytes([version]) + tagged_hash("address", bytes([version]) + pubkey)


def _checksum(prefix: str, payload: bytes) -> bytes:
    return tagged_hash("address-checksum", prefix.encode() + payload, CHECKSUM_LEN)


def encode_address(prefix: str, addr: bytes) -> str:
    if len(addr) != ADDR_LEN:
        raise AddressError("bad address length")
    return prefix + "1" + base64.b32encode(addr + _checksum(prefix, addr)).decode().lower()


def decode_address(prefix: str, text: str) -> bytes:
    text = text.strip()
    if not text.startswith(prefix + "1"):
        raise AddressError(f"address must start with {prefix}1 (wrong network?)")
    try:
        raw = base64.b32decode(text[len(prefix) + 1:].upper())
    except Exception as e:
        raise AddressError("address is not valid base32") from e
    if len(raw) != ADDR_LEN + CHECKSUM_LEN:
        raise AddressError("bad address length")
    addr, chk = raw[:ADDR_LEN], raw[ADDR_LEN:]
    if not secrets.compare_digest(chk, _checksum(prefix, addr)):
        raise AddressError("address checksum mismatch (typo?)")
    return addr
