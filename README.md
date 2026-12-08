# patcoin

A minimal Bitcoin-style cryptocurrency (proof of work, UTXOs, 21M cap, halvings)
where **every security assumption reduces to one well-studied hash function,
SHAKE256**. There are no elliptic curves, no lattices, no pairings and no RSA,
so there is no algebraic structure for Shor's algorithm, or a future
mathematical breakthrough (human or AI), to attack.

Pure Python 3.10+, standard library only, about 1,800 lines. This is a
**reference implementation**: correct and tested, but not production-ready. See
[THREAT_MODEL.md](THREAT_MODEL.md) for what that means.

## Cryptography at a glance

| Job | patcoin | Bitcoin |
|---|---|---|
| Signatures | **SLH-DSA-SHAKE-256s** (NIST FIPS 205, category 5) | ECDSA / Schnorr on secp256k1 (broken by Shor) |
| Hashes (txid, block, merkle, address) | SHAKE256, 384-bit output, domain-separated | SHA-256d, 256-bit |
| Proof of work | SHAKE256 over the 164-byte header | SHA-256d |
| Addresses | hash of the public key (key revealed only when spent) | same idea, but most coins sit on exposed keys |
| Wallet at rest | scrypt + SHAKE256 stream cipher and MAC | varies |

The SLH-DSA code is checked **byte for byte against NIST's official ACVP test
vectors** for all six SHAKE parameter sets (`tests/test_slhdsa.py`).

## Monetary rules (mainnet)

- 10-minute blocks, 50-coin starting reward, halving every 210,000 blocks, so at most 21,000,000 coins.
- 1 coin = 100,000,000 base units.
- Difficulty retargets every block from the last 72 blocks, with the change clamped to 4x.
- Mining rewards mature after 100 blocks. Blocks are capped at 4 MB.

## Quick start (local test network)

```bash
python3 -m patcoin --network regtest wallet create
```

```bash
python3 -m patcoin --network regtest node --mine-to <address printed above>
```

In another terminal:

```bash
python3 -m patcoin --network regtest wallet balance
```

```bash
python3 -m patcoin --network regtest wallet send <someone's tpat1... address> 1.5
```

### Wallet in your browser

```bash
patcoin --network regtest wallet ui
```

This opens <http://127.0.0.1:18480/>, where you can unlock with your wallet password, see your balance and coins, copy or create receiving addresses, and send with a review step. The node must be running.

Security:
- It is reachable only from your computer.
- It refuses requests from other websites (Host, Origin and CSRF checks).
- It auto-locks after 10 idle minutes.
- It asks for your password again before signing any payment.
- It never signs anything other than the exact amount and fee you reviewed.
- It runs no third-party code (strict Content-Security-Policy).

The front page is a landing page with **Sign up** and **Log in**:
- Log in as `pat` (change it with `--owner`) to open this node's own wallet.
- Anyone else who can reach the page can sign up. Each new person gets a separate wallet in `~/.patcoin/<network>/accounts/`, encrypted with their own password, plus a one-time recovery key.
- Sign-ups are rate limited (5 per 10 minutes, 1,000 total). Turn them off with `--no-signup`.
- New users are trusting this machine: their seeds are decrypted in its memory while they are logged in.

To use it from your phone, put both devices on [Tailscale](https://tailscale.com) and proxy the port over the tailnet with HTTPS. Run `sudo tailscale set --operator=$USER` once beforehand, then:

```bash
tailscale serve --bg --https=8480 http://127.0.0.1:18480
```

```bash
patcoin --network regtest wallet ui --no-browser --remote https://<this-machine>.<tailnet>.ts.net:8480
```

The server still listens only on 127.0.0.1. Tailscale encrypts the connection and only your own devices can reach it. `--remote` adds that one https address to the allowed Host and Origin lists.

Two nodes peer with `--port` and `--peer http://host:port` (pass `--peer` once per peer).
Data lives in `~/.patcoin/<network>/` (override with `--datadir`).
Back up your wallet with `patcoin wallet backup`: the single 64-hex-character seed restores every address.

Regtest uses SLH-DSA-SHAKE-**128f** and near-zero difficulty so it runs fast;
mainnet uses **256s**.

## Public website and mainnet launch

`patcoin site --domain patcoin.example` serves the landing page and a read-only explorer. It has no accounts and holds no keys. `deploy/setup.sh` turns a fresh Ubuntu server into the seed node plus website, with HTTPS, systemd sandboxing and a firewall. [LAUNCH.md](LAUNCH.md) is the step-by-step launch guide.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

The suite has 62 tests and takes about a minute. It covers the NIST vectors, double
spends, bad, swapped and cross-network signatures, coinbase maturity and
overpayment, PoW, difficulty and timestamp rules, reorgs (including invalid
heavier branches), persistence, and wallet encryption and restore.

## Layout

```
patcoin/slhdsa.py    FIPS 205 SLH-DSA (SHAKE sets)
patcoin/encoding.py  canonical binary encoding, tagged SHAKE256 hash
patcoin/params.py    consensus parameters (mainnet, regtest)
patcoin/address.py   addresses with checksum
patcoin/tx.py        transactions, sighash
patcoin/block.py     headers, merkle tree, genesis
patcoin/chain.py     consensus validation, UTXO set, reorgs, mempool
patcoin/miner.py     block templates, nonce search
patcoin/wallet.py    deterministic encrypted wallet
patcoin/node.py      HTTP/JSON node, peer sync, relay, miner thread
patcoin/cli.py       command line
```
