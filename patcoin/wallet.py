"""Deterministic wallet. One 256-bit master seed backs up every key.

Key i = SLH-DSA keygen from SHAKE256(master seed, i). A fresh address is used
for every receive and every change output, so public keys are revealed only
when their coins are spent.

At rest the seed is encrypted with a key stretched by scrypt; the cipher is a
SHAKE256 keystream with a SHAKE256 MAC (keyed sponge constructions; no AES or
public-key crypto involved, so nothing here is exposed to Shor's algorithm).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass

from .address import address_from_pubkey, decode_address, encode_address
from .encoding import tagged_hash
from .params import COIN, MAX_MONEY, ConsensusParams
from .tx import Coin, OutPoint, Tx, TxIn, TxOut

SCRYPT = dict(n=1 << 17, r=8, p=1, maxmem=256 * 1024 * 1024)


class WalletError(Exception):
    pass


def _crypt_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    k = hashlib.scrypt(password.encode(), salt=salt, dklen=64, **SCRYPT)
    return k[:32], k[32:]


def _encrypt(seed: bytes, password: str) -> dict:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(32)
    ek, mk = _crypt_keys(password, salt)
    stream = hashlib.shake_256(b"patcoin-wallet-stream" + ek + nonce).digest(len(seed))
    ct = bytes(a ^ b for a, b in zip(seed, stream))
    tag = hashlib.shake_256(b"patcoin-wallet-mac" + mk + nonce + ct).digest(32)
    return {"salt": salt.hex(), "nonce": nonce.hex(), "ciphertext": ct.hex(), "tag": tag.hex()}


def _decrypt(box: dict, password: str) -> bytes:
    salt, nonce, ct, tag = (bytes.fromhex(box[k]) for k in ("salt", "nonce", "ciphertext", "tag"))
    ek, mk = _crypt_keys(password, salt)
    if not secrets.compare_digest(tag, hashlib.shake_256(b"patcoin-wallet-mac" + mk + nonce + ct).digest(32)):
        raise WalletError("wrong password or corrupted wallet file")
    stream = hashlib.shake_256(b"patcoin-wallet-stream" + ek + nonce).digest(len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


class Wallet:
    def __init__(self, params: ConsensusParams, path: str, seed: bytes | None, data: dict):
        self.p = params
        self.path = path
        self._seed = seed
        self.data = data

    # ---- file handling ----
    @classmethod
    def create(cls, params: ConsensusParams, path: str, password: str | None,
               seed: bytes | None = None) -> "Wallet":
        if os.path.exists(path):
            raise WalletError(f"{path} already exists; refusing to overwrite")
        seed = seed or secrets.token_bytes(32)
        data = {"format": 1, "network": params.name, "next_index": 0, "addresses": []}
        if password:
            data["encrypted_seed"] = _encrypt(seed, password)
        else:
            data["seed"] = seed.hex()
        w = cls(params, path, seed, data)
        w.save()
        return w

    @classmethod
    def load(cls, params: ConsensusParams, path: str, password: str | None = None,
             unlock: bool = True) -> "Wallet":
        with open(path) as f:
            data = json.load(f)
        if data.get("network") != params.name:
            raise WalletError(f"wallet is for {data.get('network')}, not {params.name}")
        seed = None
        if unlock:
            if "seed" in data:
                seed = bytes.fromhex(data["seed"])
            elif password is None:
                raise WalletError("wallet is encrypted; password required")
            else:
                seed = _decrypt(data["encrypted_seed"], password)
        return cls(params, path, seed, data)

    @property
    def encrypted(self) -> bool:
        return "encrypted_seed" in self.data

    def save(self) -> None:
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def backup_seed_hex(self) -> str:
        self._need_seed()
        return self._seed.hex()

    # ---- keys ----
    def _need_seed(self) -> None:
        if self._seed is None:
            raise WalletError("wallet is locked")

    def _key(self, index: int) -> tuple[int, bytes, bytes]:
        self._need_seed()
        version = self.p.default_scheme_version
        scheme = self.p.scheme(version)
        n = scheme.p.n
        material = tagged_hash("wallet-key", self._seed + index.to_bytes(4, "big") + bytes([version]), 3 * n)
        sk, pk = scheme.keygen_internal(material[:n], material[n:2 * n], material[2 * n:])
        return version, sk, pk

    def new_address(self) -> str:
        i = self.data["next_index"]
        version, _, pk = self._key(i)
        addr = address_from_pubkey(version, pk)
        self.data["addresses"].append({"index": i, "address": addr.hex()})
        self.data["next_index"] = i + 1
        self.save()
        return encode_address(self.p.addr_prefix, addr)

    def address_bytes(self) -> dict[bytes, int]:
        return {bytes.fromhex(a["address"]): a["index"] for a in self.data["addresses"]}

    def addresses(self) -> list[str]:
        return [encode_address(self.p.addr_prefix, a) for a in self.address_bytes()]

    # ---- spending ----
    def spendable(self, coins: list[tuple[OutPoint, Coin]], tip_height: int) -> list[tuple[OutPoint, Coin]]:
        mine = self.address_bytes()
        # zero-value coins (empty mining rewards once the subsidy has run out) are
        # worthless: spending one only costs fees, so they are never selected
        return [(op, c) for op, c in coins if c.address in mine and c.amount > 0
                and not (c.coinbase and tip_height + 1 - c.height < self.p.coinbase_maturity)]

    def _tx_size(self, n_inputs: int, n_outputs: int) -> int:
        sp = self.p.scheme(self.p.default_scheme_version).p
        dummy = Tx([TxIn(OutPoint(bytes(48), 0), bytes(sp.pk_bytes), bytes(sp.sig_bytes))] * n_inputs,
                   [TxOut(1, bytes(49))] * n_outputs)
        return len(dummy.serialize())

    def plan_send(self, coins: list[tuple[OutPoint, Coin]], to: str, amount: int | None, fee_rate: int,
                  tip_height: int) -> "SendPlan":
        """Choose coins and compute the fee without signing anything.
        amount=None sends everything spendable (minus the fee) with no change."""
        dest = decode_address(self.p.addr_prefix, to)
        if fee_rate < 1:
            raise WalletError("fee rate must be at least 1")
        spendable = sorted(self.spendable(coins, tip_height), key=lambda oc: oc[1].amount, reverse=True)
        if not spendable:
            raise WalletError("no spendable coins (new mining rewards need time to mature)")
        if amount is None:
            total = sum(c.amount for _, c in spendable)
            fee = self._tx_size(len(spendable), 1) * fee_rate
            if total <= fee:
                raise WalletError("balance is too small to cover the fee")
            return SendPlan(spendable, dest, total - fee, fee, 0)
        if amount <= 0:
            raise WalletError("amount must be positive")
        selected, total = [], 0
        for op, c in spendable:
            selected.append((op, c))
            total += c.amount
            fee = self._tx_size(len(selected), 2) * fee_rate
            if total >= amount + fee:
                return SendPlan(selected, dest, amount, fee, total - amount - fee)
        raise WalletError("insufficient spendable funds (immature mining rewards are excluded)")

    def sign_send(self, plan: "SendPlan", progress=None) -> Tx:
        outputs = [TxOut(plan.amount, plan.dest)]
        if plan.change > 0:
            outputs.append(TxOut(plan.change, decode_address(self.p.addr_prefix, self.new_address())))
        tx = Tx([TxIn(op) for op, _ in plan.selected], outputs)
        mine = self.address_bytes()
        for i, (op, c) in enumerate(plan.selected):
            version, sk, pk = self._key(mine[c.address])
            msg = tx.sighash(i, c.out, self.p.chain_id)
            tx.inputs[i].pubkey = pk
            tx.inputs[i].sig = self.p.scheme(version).sign(msg, sk, self.p.sig_context)
            if progress:
                progress(i + 1, len(plan.selected))
        return tx

    def build_send(self, coins: list[tuple[OutPoint, Coin]], to: str, amount: int | None, fee_rate: int,
                   tip_height: int, progress=None) -> Tx:
        return self.sign_send(self.plan_send(coins, to, amount, fee_rate, tip_height), progress)


@dataclass
class SendPlan:
    selected: list[tuple[OutPoint, Coin]]
    dest: bytes
    amount: int
    fee: int
    change: int


def parse_amount(text: str) -> int:
    """'1.5' -> 150000000 base units. Exact decimal parsing, never floats."""
    from decimal import Decimal, InvalidOperation
    try:
        units = Decimal(str(text).strip()) * COIN
    except InvalidOperation:
        raise WalletError(f"not a valid amount: {text}")
    if not units.is_finite() or units != units.to_integral_value() or units <= 0:
        raise WalletError("amount must be positive with at most 8 decimal places")
    if units > MAX_MONEY:
        raise WalletError("amount exceeds the coin supply")
    return int(units)


def format_amount(units: int) -> str:
    return f"{units // COIN}.{units % COIN:08d}"
