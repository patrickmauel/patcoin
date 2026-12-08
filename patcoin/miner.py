from __future__ import annotations

import threading
import time

from .block import Block, BlockHeader, coinbase_tx, merkle_root
from .chain import Chain, Mempool
from .encoding import tagged_hash, u64

COINBASE_RESERVE = 10_000


def block_template(chain: Chain, mempool: Mempool | None, address: bytes, now: int | None = None,
                   extra: bytes = b"") -> Block:
    prev = chain.tip
    height = prev.height + 1
    txs, fees = mempool.select(chain.p.max_block_bytes - COINBASE_RESERVE) if mempool else ([], 0)
    cb = coinbase_tx(height, chain.p.subsidy(height) + fees, address, extra[:100])
    all_txs = [cb] + txs
    t = max(int(time.time()) if now is None else now, chain.median_time_past(prev) + 1)
    header = BlockHeader(prev.hash, merkle_root([x.wtxid for x in all_txs]), t, chain.next_target(prev))
    return Block(header, all_txs)


def solve(block: Block, max_tries: int = 1 << 62, stop: threading.Event | None = None) -> bool:
    """Search nonces until the header hash meets the target."""
    h = block.header
    prefix = h.pow_prefix()
    for i in range(max_tries):
        if stop is not None and i & 0x3FFF == 0 and stop.is_set():
            return False
        if int.from_bytes(tagged_hash("block", prefix + u64(h.nonce)), "big") <= h.target:
            return True
        h.nonce = (h.nonce + 1) & 0xFFFFFFFFFFFFFFFF
    return False
