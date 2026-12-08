# Threat model

## The design principle

You cannot prove a system is safe against an adversary smarter than you. What
you *can* do is minimize what you have to assume, and choose assumptions that
have survived the most attack:

1. **One primitive.** Everything (signatures, PoW, ids, addresses, wallet
   encryption) rests on SHAKE256 (Keccak). It is the SHA-3 standard, chosen in
   an open international competition, and has more than 15 years of public
   cryptanalysis with no meaningful break.
2. **No algebraic structure.** Shor's algorithm breaks ECDSA, Schnorr, RSA and
   Diffie-Hellman because they hide secrets in group structure. Structured
   post-quantum schemes (lattices, isogenies, codes) remove that particular
   structure but add new math that may yet fall. SIKE, an isogeny scheme in
   NIST's final round, was broken in 2022 with classical math on a laptop.
   Hash-based signatures have no such structure. Their security proof reduces
   to properties of the hash.
3. **Big margins.** The signatures are NIST category 5 (comparable to AES-256),
   and hashes are 384 bits. Grover's algorithm only square-roots the cost of
   brute-force search: about 2^192 for a 384-bit preimage and 2^128 at
   category 5. Both are far out of reach.
4. **Little code.** About 1,800 lines, no dependencies, canonical encodings and
   domain separation everywhere. Each line is something an auditor (or an AI
   auditor) can check, and each one is attack surface removed.

## What is defended, and how

| Threat | Defence |
|---|---|
| Quantum computer forges signatures (Shor) | No discrete-log or factoring anywhere. SLH-DSA security is hash-based. |
| Quantum speedup on hashes (Grover, BHT) | 384-bit hashes and category 5 signatures leave at least about 2^128 quantum work. |
| Breakthrough in lattice, isogeny or code math (human or AI-discovered) | Not used. |
| Attacks on old, exposed public keys | Addresses are hashes of keys. A key appears only when its coins are spent, and the wallet uses a fresh key for every receive and change output. SLH-DSA is stateless and safe for 2^64 signatures per key, so even reuse is not catastrophic (unlike XMSS or LMS). |
| Signature replay on another chain, fork or testnet | The sighash commits to the chain id, and the FIPS 205 context string names the network. Tested. |
| Signature or transaction malleability | The txid excludes signatures. Encodings are canonical: non-minimal varints and trailing bytes are rejected. |
| Merkle tree mutation (Bitcoin's CVE-2012-2459) | Leaves and inner nodes use different tags, and the leaf count is committed. |
| Cross-protocol hash confusion | Every hash use has its own tag, for example `txid`, `block`, `address` or `sighash`. |
| Address typos and wrong-network sends | 48-bit checksum and a per-network prefix. |
| Hardware wallets that lie about the amount | The sighash commits to the amount and address being spent. |
| Stolen wallet file | The seed is encrypted with scrypt (128 MiB-scale work factor) plus a SHAKE256 keystream and MAC. |
| Bugs in the signature code | Matches NIST ACVP known-answer vectors byte for byte, including invalid signature cases. |

## What is not defended (read this)

The cryptography is the strongest part of this system. The weak parts are the
same ones that sink most new coins, and smarter attackers make them worse,
not better.

1. **51% attacks. This is the biggest real risk.** A new proof-of-work chain
   with little hashpower can be rewritten by anyone who rents more compute.
   Small coins get double-spent this way regularly. No cryptography fixes this:
   security comes from hashpower and economic weight. Until both are large,
   wait for many confirmations or use checkpoints.
2. **This is a reference implementation, not production software.**
   - Python is not constant-time. Signing leaks timing, so sign on an offline
     or air-gapped machine. Verifying is safe because it touches only public
     data.
   - The P2P layer is HTTP and JSON with static peers. The public seed sits
     behind HTTPS (Caddy). The node has per-client rate limits, a
     connection cap, request and response size caps, a mempool cap, and
     refuses side branches that fork more than 288 blocks back. It still has
     no peer discovery, ban scoring or eclipse-attack protection. It binds to
     127.0.0.1 by default.
   - The full UTXO set and all blocks live in memory. The node will not scale
     to a large chain.
   - The mempool only accepts transactions that spend confirmed outputs, and
     there is no fee bumping.
   - **No independent audit has been done.** Real money needs a second
     implementation (ideally in Rust or C), fuzzing, and an external review.
3. **Single hash family.** If Keccak itself broke, everything would break.
   That is very unlikely, but it is the one assumption left. A hedge would add
   a second signature from SLH-DSA-SHA2, so both SHA-2 and SHA-3 would have to
   fail. The cost is double-size signatures. The address version byte allows
   adding this later as a new address type.
4. **Large signatures.** A 256s signature is 29,792 bytes, about 450 times
   Bitcoin's Schnorr signature. A 4 MB block holds roughly 130 one-input
   payments, about 0.2 transactions per second. That is acceptable for a
   store-of-value base layer and too slow for coffee payments without a
   second layer.
5. **Quantum mining.** Grover could give a quadratic mining speedup. That is
   true of every PoW coin, and it would be decades away at economic scale.
   Difficulty adjustment absorbs it as more hashpower.
6. **People.** AI-driven phishing, fake wallets, malware and social engineering
   are the most likely ways users actually lose coins. Defend against them
   with offline signing, verifying addresses out of band, and keeping the seed
   on paper.
7. **Difficulty and timestamp manipulation.** Per-block retargeting with a
   median-time-past rule and 4x clamping limits time-warp attacks, but this
   has not been analysed as thoroughly as Bitcoin's rules.

## Crypto agility

Each address starts with a version byte that names its signature scheme.
Version 0 is permanently unspendable. A new scheme, such as an SLH-DSA-SHA2
hybrid or something better, can be added as a new version without
invalidating existing coins. Plan migrations long before they are needed.
