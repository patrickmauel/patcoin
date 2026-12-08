# Launching patcoin mainnet

Here is how the pieces fit together:

```
 visitors ──https──▶  your server (patcoin.example)
                       ├─ Caddy: HTTPS, forwards traffic
                       ├─ patcoin site   landing page + read-only explorer
                       └─ patcoin node   public seed node at https://patcoin.example/p2p
                                ▲
 your computer ──https──────────┘   node --peer …/p2p --mine-to <your address>
 anyone else ───────────────────    same command; their wallet stays on their machine
```

The server never holds anyone's keys. Every wallet, yours included, lives on its owner's own computer.

## 1. Before you start (things only you can do)

- [x] **Code published** at https://github.com/patrickmauel/patcoin (MIT license).
- [ ] **Buy a domain**, for example from Cloudflare, Porkbun or Namecheap.
- [ ] **Rent a server.** Any small Ubuntu 24.04 machine works: 2 GB RAM, 1–2 vCPUs, about $5–10 a month (Hetzner CX22, DigitalOcean Basic, Vultr). Add your SSH key when you create it.
- [ ] **Point DNS at it.** Create an `A` record for `patcoin.example`, and one for `www`, with the server's IP address.
- [ ] **Decide on the photos.** They are copyrighted and show real people (see the last section).
- [ ] **Talk to a lawyer** if you plan to sell coins, take money, or promote patcoin as an investment. The lowest-risk launch is plain proof of work: no premine, no sale, and no promises.

## 2. Set up the server (about 5 minutes)

On the server:

```bash
git clone https://github.com/patrickmauel/patcoin.git && cd patcoin
```

The landing photos are not in the repository. If you want them on the site, copy them from your computer into the checkout before running setup (git ignores them, so `git pull` leaves them alone):

```bash
scp ~/Documents/patcoin/patcoin/webui/img/*.jpg root@patcoin.example:patcoin/patcoin/webui/img/
```


```bash
sudo bash deploy/setup.sh patcoin.example https://github.com/patrickmauel/patcoin.git
```

Then open `https://patcoin.example/`. The certificate is issued the first time the site is visited after DNS points at the server. To check the seed node:

```bash
curl https://patcoin.example/p2p/info
```

To deploy a new version later, run `git pull` and the same `setup.sh` command again.

## 3. Your own computer: wallet and mining

Mainnet is the default network, so these commands need no `--network` flag.

```bash
patcoin wallet create
```

```bash
patcoin wallet backup
```

Write the backup key on paper. It is the only way to recover the coins.

```bash
patcoin node --peer https://patcoin.example/p2p --mine-to <the address printed by wallet create>
```

```bash
patcoin wallet ui
```

The wallet UI runs on `http://127.0.0.1:8480`. To use it from your phone over Tailscale, proxy it on a tailnet port other than the ones you already use for 443 and 8480:

```bash
tailscale serve --bg --https=8481 http://127.0.0.1:8480
```

```bash
patcoin wallet ui --no-browser --remote https://<this-machine>.<tailnet>.ts.net:8481
```

## 4. Fair launch

- Mainnet's easiest difficulty is about 5×10⁸ hashes per block, roughly 10 minutes on one CPU core running this code. The first miner cannot mint thousands of coins in an afternoon.
- The genesis block is fixed in the code (dated 2026-12-07). It is the same block for everyone.
- Publish the code and announce a start time **before** you mine block 1, so others can start at the same moment. Anyone can check block times in the explorer.

## 5. Honest caveats to keep on the site

- **New chains are cheap to attack.** Someone who rents more computing power than all honest miners combined can rewrite recent blocks (a "51% attack"). Wait for many confirmations before treating a payment as final.
- **This is unaudited Python.** It is written carefully and tested, but has had no independent review. Signing is not constant-time, so sign on a machine you trust.
- **The photos (Einstein portrait, Anchorman still, Holmes) are copyrighted and show real people.** On a public crypto site they invite takedown notices and likeness claims. Holmes's face promoting a coin is the riskiest. Replace them before you announce.
