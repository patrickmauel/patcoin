"""SLH-DSA (FIPS 205, the standardized form of SPHINCS+), SHAKE parameter sets only.

Pure-Python reference implementation, written directly from FIPS 205 and checked
against NIST ACVP known-answer vectors (see tests/test_slhdsa.py).

Why SLH-DSA: its security rests only on properties of the hash function (here
SHAKE256). There is no algebraic structure (no elliptic curves, no lattices) for
Shor's algorithm or a future mathematical breakthrough to attack. Grover's
algorithm gives at most a square-root speedup against hashes, which the
parameter sets already account for. It is the most conservative signature
scheme NIST has standardized.

This is NOT constant-time. Python cannot give timing guarantees. Signing should
happen on a machine an attacker cannot time (an offline wallet), which is the
normal deployment for a store-of-value coin anyway.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Params:
    name: str
    n: int        # security parameter, bytes
    h: int        # total hypertree height
    d: int        # hypertree layers
    hp: int       # height of each XMSS tree (h')
    a: int        # FORS tree height
    k: int        # number of FORS trees
    m: int        # message digest length, bytes
    lg_w: int = 4

    @property
    def w(self) -> int:
        return 1 << self.lg_w

    @property
    def len1(self) -> int:
        return (8 * self.n + self.lg_w - 1) // self.lg_w

    @property
    def len2(self) -> int:
        return ((self.len1 * (self.w - 1)).bit_length() - 1) // self.lg_w + 1

    @property
    def len(self) -> int:
        return self.len1 + self.len2

    @property
    def pk_bytes(self) -> int:
        return 2 * self.n

    @property
    def sk_bytes(self) -> int:
        return 4 * self.n

    @property
    def sig_bytes(self) -> int:
        return (1 + self.k * (1 + self.a) + self.h + self.d * self.len) * self.n


PARAMS = {
    p.name: p
    for p in (
        Params("SLH-DSA-SHAKE-128s", 16, 63, 7, 9, 12, 14, 30),
        Params("SLH-DSA-SHAKE-128f", 16, 66, 22, 3, 6, 33, 34),
        Params("SLH-DSA-SHAKE-192s", 24, 63, 7, 9, 14, 17, 39),
        Params("SLH-DSA-SHAKE-192f", 24, 66, 22, 3, 8, 33, 42),
        Params("SLH-DSA-SHAKE-256s", 32, 64, 8, 8, 14, 22, 47),
        Params("SLH-DSA-SHAKE-256f", 32, 68, 17, 4, 9, 35, 49),
    )
}

# Address types (FIPS 205 section 4.2)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def _shake(data: bytes, outlen: int) -> bytes:
    return hashlib.shake_256(data).digest(outlen)


class ADRS:
    """32-byte hash address: layer(4) | tree(12) | type(4) | w1(4) | w2(4) | w3(4)."""

    __slots__ = ("b",)

    def __init__(self, b: bytes | bytearray | None = None):
        self.b = bytearray(b) if b is not None else bytearray(32)

    def copy(self) -> "ADRS":
        return ADRS(self.b)

    def _set(self, off: int, size: int, v: int) -> None:
        self.b[off:off + size] = v.to_bytes(size, "big")

    def _get(self, off: int, size: int) -> int:
        return int.from_bytes(self.b[off:off + size], "big")

    def set_layer(self, v: int) -> None: self._set(0, 4, v)
    def set_tree(self, v: int) -> None: self._set(4, 12, v)

    def set_type_and_clear(self, t: int) -> None:
        self._set(16, 4, t)
        self.b[20:32] = bytes(12)

    def set_keypair(self, v: int) -> None: self._set(20, 4, v)
    def get_keypair(self) -> int: return self._get(20, 4)
    def set_chain(self, v: int) -> None: self._set(24, 4, v)
    def set_tree_height(self, v: int) -> None: self._set(24, 4, v)
    def set_hash(self, v: int) -> None: self._set(28, 4, v)
    def set_tree_index(self, v: int) -> None: self._set(28, 4, v)
    def get_tree_index(self) -> int: return self._get(28, 4)


def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    out, i, bits, total, mask = [], 0, 0, 0, (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


class SLHDSA:
    def __init__(self, params: Params | str):
        self.p = PARAMS[params] if isinstance(params, str) else params

    # ---- tweakable hash functions (FIPS 205 section 11.1, SHAKE) ----
    def F(self, pk_seed: bytes, adrs: ADRS, m: bytes) -> bytes:
        return _shake(pk_seed + adrs.b + m, self.p.n)

    H = F
    T = F

    def PRF(self, pk_seed: bytes, sk_seed: bytes, adrs: ADRS) -> bytes:
        return _shake(pk_seed + adrs.b + sk_seed, self.p.n)

    def PRF_msg(self, sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
        return _shake(sk_prf + opt_rand + m, self.p.n)

    def H_msg(self, r: bytes, pk_seed: bytes, pk_root: bytes, m: bytes) -> bytes:
        return _shake(r + pk_seed + pk_root + m, self.p.m)

    # ---- WOTS+ ----
    def _chain(self, x: bytes, i: int, s: int, pk_seed: bytes, adrs: ADRS) -> bytes:
        for j in range(i, i + s):
            adrs.set_hash(j)
            x = self.F(pk_seed, adrs, x)
        return x

    def _wots_msg(self, m: bytes) -> list[int]:
        p = self.p
        msg = base_2b(m, p.lg_w, p.len1)
        csum = sum(p.w - 1 - v for v in msg)
        csum <<= (8 - (p.len2 * p.lg_w) % 8) % 8
        clen = (p.len2 * p.lg_w + 7) // 8
        return msg + base_2b(csum.to_bytes(clen, "big"), p.lg_w, p.len2)

    def _wots_sk_adrs(self, adrs: ADRS) -> ADRS:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(WOTS_PRF)
        sk_adrs.set_keypair(adrs.get_keypair())
        return sk_adrs

    def _wots_pk_compress(self, parts: list[bytes], pk_seed: bytes, adrs: ADRS) -> bytes:
        pk_adrs = adrs.copy()
        pk_adrs.set_type_and_clear(WOTS_PK)
        pk_adrs.set_keypair(adrs.get_keypair())
        return self.T(pk_seed, pk_adrs, b"".join(parts))

    def wots_pkgen(self, sk_seed: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
        p, sk_adrs, tmp = self.p, self._wots_sk_adrs(adrs), []
        for i in range(p.len):
            sk_adrs.set_chain(i)
            sk = self.PRF(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain(i)
            tmp.append(self._chain(sk, 0, p.w - 1, pk_seed, adrs))
        return self._wots_pk_compress(tmp, pk_seed, adrs)

    def wots_sign(self, m: bytes, sk_seed: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
        msg, sk_adrs, sig = self._wots_msg(m), self._wots_sk_adrs(adrs), []
        for i, v in enumerate(msg):
            sk_adrs.set_chain(i)
            sk = self.PRF(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain(i)
            sig.append(self._chain(sk, 0, v, pk_seed, adrs))
        return b"".join(sig)

    def wots_pk_from_sig(self, sig: bytes, m: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
        p, n, tmp = self.p, self.p.n, []
        for i, v in enumerate(self._wots_msg(m)):
            adrs.set_chain(i)
            tmp.append(self._chain(sig[i * n:(i + 1) * n], v, p.w - 1 - v, pk_seed, adrs))
        return self._wots_pk_compress(tmp, pk_seed, adrs)

    # ---- XMSS ----
    def xmss_node(self, sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: ADRS) -> bytes:
        if z == 0:
            adrs.set_type_and_clear(WOTS_HASH)
            adrs.set_keypair(i)
            return self.wots_pkgen(sk_seed, pk_seed, adrs)
        l = self.xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
        r = self.xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.set_tree_height(z)
        adrs.set_tree_index(i)
        return self.H(pk_seed, adrs, l + r)

    def xmss_sign(self, m: bytes, sk_seed: bytes, idx: int, pk_seed: bytes, adrs: ADRS) -> bytes:
        auth = [self.xmss_node(sk_seed, (idx >> j) ^ 1, j, pk_seed, adrs) for j in range(self.p.hp)]
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(idx)
        return self.wots_sign(m, sk_seed, pk_seed, adrs) + b"".join(auth)

    def _climb(self, node: bytes, leaf: int, auth: bytes, height: int, pk_seed: bytes, adrs: ADRS) -> bytes:
        """Walk an authentication path from a leaf to the root (shared by XMSS and FORS)."""
        n = self.p.n
        for j in range(height):
            adrs.set_tree_height(j + 1)
            sib = auth[j * n:(j + 1) * n]
            if (leaf >> j) & 1 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = self.H(pk_seed, adrs, node + sib)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = self.H(pk_seed, adrs, sib + node)
        return node

    def xmss_pk_from_sig(self, idx: int, sig: bytes, m: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
        p = self.p
        wlen = p.len * p.n
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(idx)
        node = self.wots_pk_from_sig(sig[:wlen], m, pk_seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.set_tree_index(idx)
        return self._climb(node, idx, sig[wlen:], p.hp, pk_seed, adrs)

    # ---- hypertree ----
    def _xmss_sig_bytes(self) -> int:
        return (self.p.hp + self.p.len) * self.p.n

    def ht_sign(self, m: bytes, sk_seed: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
        p = self.p
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        sig = self.xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
        out = [sig]
        root = self.xmss_pk_from_sig(idx_leaf, sig, m, pk_seed, adrs)
        for j in range(1, p.d):
            idx_leaf = idx_tree & ((1 << p.hp) - 1)
            idx_tree >>= p.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            sig = self.xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
            out.append(sig)
            if j < p.d - 1:
                root = self.xmss_pk_from_sig(idx_leaf, sig, root, pk_seed, adrs)
        return b"".join(out)

    def ht_verify(self, m: bytes, sig: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
        p, sz = self.p, self._xmss_sig_bytes()
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        node = self.xmss_pk_from_sig(idx_leaf, sig[:sz], m, pk_seed, adrs)
        for j in range(1, p.d):
            idx_leaf = idx_tree & ((1 << p.hp) - 1)
            idx_tree >>= p.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            node = self.xmss_pk_from_sig(idx_leaf, sig[j * sz:(j + 1) * sz], node, pk_seed, adrs)
        return secrets.compare_digest(node, pk_root)

    # ---- FORS ----
    def fors_skgen(self, sk_seed: bytes, pk_seed: bytes, adrs: ADRS, idx: int) -> bytes:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(FORS_PRF)
        sk_adrs.set_keypair(adrs.get_keypair())
        sk_adrs.set_tree_index(idx)
        return self.PRF(pk_seed, sk_seed, sk_adrs)

    def fors_node(self, sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: ADRS) -> bytes:
        if z == 0:
            sk = self.fors_skgen(sk_seed, pk_seed, adrs, i)
            adrs.set_tree_height(0)
            adrs.set_tree_index(i)
            return self.F(pk_seed, adrs, sk)
        l = self.fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
        r = self.fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
        adrs.set_tree_height(z)
        adrs.set_tree_index(i)
        return self.H(pk_seed, adrs, l + r)

    def fors_sign(self, md: bytes, sk_seed: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
        p, out = self.p, []
        for i, idx in enumerate(base_2b(md, p.a, p.k)):
            out.append(self.fors_skgen(sk_seed, pk_seed, adrs, (i << p.a) + idx))
            for j in range(p.a):
                s = (idx >> j) ^ 1
                out.append(self.fors_node(sk_seed, (i << (p.a - j)) + s, j, pk_seed, adrs))
        return b"".join(out)

    def fors_pk_from_sig(self, sig: bytes, md: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
        p, n, roots = self.p, self.p.n, []
        step = (p.a + 1) * n
        for i, idx in enumerate(base_2b(md, p.a, p.k)):
            part = sig[i * step:(i + 1) * step]
            adrs.set_tree_height(0)
            adrs.set_tree_index((i << p.a) + idx)
            node = self.F(pk_seed, adrs, part[:n])
            roots.append(self._climb(node, idx, part[n:], p.a, pk_seed, adrs))
        pk_adrs = adrs.copy()
        pk_adrs.set_type_and_clear(FORS_ROOTS)
        pk_adrs.set_keypair(adrs.get_keypair())
        return self.T(pk_seed, pk_adrs, b"".join(roots))

    # ---- top level (FIPS 205 sections 9 and 10) ----
    def keygen_internal(self, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
        adrs = ADRS()
        adrs.set_layer(self.p.d - 1)
        pk_root = self.xmss_node(sk_seed, 0, self.p.hp, pk_seed, adrs)
        return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root

    def keygen(self) -> tuple[bytes, bytes]:
        n = self.p.n
        return self.keygen_internal(secrets.token_bytes(n), secrets.token_bytes(n), secrets.token_bytes(n))

    def _split_digest(self, digest: bytes) -> tuple[bytes, int, int]:
        p = self.p
        md_len = (p.k * p.a + 7) // 8
        tree_bits = p.h - p.h // p.d
        leaf_bits = p.h // p.d
        tree_len = (tree_bits + 7) // 8
        leaf_len = (leaf_bits + 7) // 8
        md = digest[:md_len]
        idx_tree = int.from_bytes(digest[md_len:md_len + tree_len], "big") & ((1 << tree_bits) - 1)
        idx_leaf = int.from_bytes(digest[md_len + tree_len:md_len + tree_len + leaf_len], "big") & ((1 << leaf_bits) - 1)
        return md, idx_tree, idx_leaf

    def sign_internal(self, m: bytes, sk: bytes, addrnd: bytes | None) -> bytes:
        n = self.p.n
        sk_seed, sk_prf, pk_seed, pk_root = (sk[i * n:(i + 1) * n] for i in range(4))
        r = self.PRF_msg(sk_prf, addrnd if addrnd is not None else pk_seed, m)
        md, idx_tree, idx_leaf = self._split_digest(self.H_msg(r, pk_seed, pk_root, m))
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_keypair(idx_leaf)
        sig_fors = self.fors_sign(md, sk_seed, pk_seed, adrs)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        return r + sig_fors + self.ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)

    def verify_internal(self, m: bytes, sig: bytes, pk: bytes) -> bool:
        p, n = self.p, self.p.n
        if len(sig) != p.sig_bytes or len(pk) != p.pk_bytes:
            return False
        pk_seed, pk_root = pk[:n], pk[n:]
        r = sig[:n]
        fors_len = p.k * (1 + p.a) * n
        sig_fors, sig_ht = sig[n:n + fors_len], sig[n + fors_len:]
        md, idx_tree, idx_leaf = self._split_digest(self.H_msg(r, pk_seed, pk_root, m))
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_keypair(idx_leaf)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        return self.ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)

    # "Pure" external interface with a context string (FIPS 205 algorithms 22 and 24).
    @staticmethod
    def _encode(m: bytes, ctx: bytes) -> bytes:
        if len(ctx) > 255:
            raise ValueError("context longer than 255 bytes")
        return bytes([0, len(ctx)]) + ctx + m

    def sign(self, m: bytes, sk: bytes, ctx: bytes = b"", randomize: bool = True) -> bytes:
        addrnd = secrets.token_bytes(self.p.n) if randomize else None
        return self.sign_internal(self._encode(m, ctx), sk, addrnd)

    def verify(self, m: bytes, sig: bytes, pk: bytes, ctx: bytes = b"") -> bool:
        if len(ctx) > 255:
            return False
        return self.verify_internal(self._encode(m, ctx), sig, pk)
