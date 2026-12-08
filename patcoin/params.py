"""Consensus parameters. Changing any of these on a live network is a hard fork."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

from .encoding import tagged_hash
from .slhdsa import SLHDSA

COIN = 100_000_000                 # base units per coin
MAX_MONEY = 21_000_000 * COIN      # hard supply cap
POW_SPACE = 1 << 384               # hashes are 384-bit


@dataclass(frozen=True)
class ConsensusParams:
    name: str
    addr_prefix: str
    # address version byte -> signature scheme. Version 0 is reserved as unspendable.
    # New schemes can be added later by soft fork; old coins stay spendable.
    sig_schemes: tuple[tuple[int, str], ...]
    pow_limit: int                 # easiest allowed target
    target_spacing: int            # seconds per block
    retarget_window: int           # blocks averaged for difficulty
    halving_interval: int
    initial_subsidy: int
    coinbase_maturity: int
    max_block_bytes: int
    max_future_drift: int          # how far ahead of local clock a block time may be
    genesis_time: int
    genesis_message: bytes
    genesis_nonce: int | None = None     # pre-mined for networks whose genesis is expensive to find

    @property
    def chain_id(self) -> bytes:
        return tagged_hash("chain-id", self.name.encode())

    @property
    def sig_context(self) -> bytes:
        # FIPS 205 context string: signatures for one network are invalid on any other.
        return b"patcoin-tx/" + self.name.encode()

    def scheme(self, version: int) -> SLHDSA | None:
        return _scheme(dict(self.sig_schemes).get(version))

    @property
    def default_scheme_version(self) -> int:
        return self.sig_schemes[0][0]

    def subsidy(self, height: int) -> int:
        halvings = height // self.halving_interval
        return 0 if halvings >= 64 else self.initial_subsidy >> halvings


@lru_cache(maxsize=None)
def _scheme(name: str | None) -> SLHDSA | None:
    return SLHDSA(name) if name else None


MAIN = ConsensusParams(
    name="patcoin-main",
    addr_prefix="pat",
    sig_schemes=((1, "SLH-DSA-SHAKE-256s"),),   # NIST category 5, hash-based only
    # easiest allowed target = about 5e8 hashes per block, roughly 10 minutes on one
    # CPU core running this code. A low starting difficulty would let whoever mines
    # first mint thousands of coins before retargeting catches up (an "instamine").
    pow_limit=(POW_SPACE >> 29) - 1,
    target_spacing=600,
    retarget_window=72,
    halving_interval=210_000,
    initial_subsidy=50 * COIN,
    coinbase_maturity=100,
    max_block_bytes=4_000_000,
    max_future_drift=2 * 3600,
    genesis_time=1796601600,                     # 2026-12-07 00:00:00 UTC
    genesis_message=b"patcoin mainnet 2026-12-07: Post Quantum. Post SI. Post Pat. Hash-based signatures, nothing else.",
    genesis_nonce=342574472,                     # found with 32 cores in about 15 s
)

# Local testing network: trivial difficulty, fast blocks, the fast SLH-DSA variant.
REGTEST = ConsensusParams(
    name="patcoin-regtest",
    addr_prefix="tpat",
    sig_schemes=((1, "SLH-DSA-SHAKE-128f"),),
    pow_limit=(POW_SPACE >> 1) - 1,
    target_spacing=1,
    retarget_window=10,
    halving_interval=150,
    initial_subsidy=50 * COIN,
    coinbase_maturity=3,
    max_block_bytes=4_000_000,
    max_future_drift=2 * 3600,
    genesis_time=1796256000,
    genesis_message=b"patcoin regtest",
)

NETWORKS = {"main": MAIN, "regtest": REGTEST}
