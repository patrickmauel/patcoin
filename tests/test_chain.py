import dataclasses
import os
import tempfile
import unittest

from patcoin.address import (AddressError, address_from_pubkey, decode_address,
                             encode_address)
from patcoin.block import Block, coinbase_tx, merkle_root
from patcoin.chain import Chain, Mempool, ValidationError
from patcoin.encoding import DecodeError, Reader, varint
from patcoin.miner import block_template, solve
from patcoin.params import COIN, MAIN, REGTEST
from patcoin.tx import OutPoint, Tx, TxIn, TxOut
from patcoin.wallet import Wallet, WalletError

P = REGTEST
T0 = P.genesis_time


class Harness:
    def __init__(self, datadir=None):
        self.chain = Chain(P, datadir)
        self.mempool = Mempool(self.chain)
        self.chain.listeners.append(self.mempool.revalidate)
        self.tmp = tempfile.mkdtemp()
        self.alice = Wallet.create(P, os.path.join(self.tmp, "a.json"), None)
        self.bob = Wallet.create(P, os.path.join(self.tmp, "b.json"), None)
        self.alice_addr = self.alice.new_address()
        self.bob_addr = self.bob.new_address()

    def now(self):
        return T0 + self.chain.height + 1

    def mine(self, n=1, to=None, use_mempool=True, chain=None):
        chain = chain or self.chain
        to = decode_address(P.addr_prefix, to or self.alice_addr)
        for _ in range(n):
            b = block_template(chain, self.mempool if use_mempool else None, to, now=T0 + chain.height + 1)
            self.assertTrue(solve(b))
            chain.add_block(b, now=b.header.time)
        return b

    def assertTrue(self, x):
        assert x

    def coins(self, wallet):
        return self.chain.coins_for(set(wallet.address_bytes()))

    def balance(self, wallet):
        return sum(c.amount for _, c in self.coins(wallet))

    def send(self, frm, to_addr, amount, fee_rate=1):
        return frm.build_send(self.coins(frm), to_addr, amount, fee_rate, self.chain.height)


class TestEncoding(unittest.TestCase):
    def test_noncanonical_varint_rejected(self):
        self.assertEqual(Reader(varint(300)).varint(), 300)
        with self.assertRaises(DecodeError):
            Reader(b"\xfd\x00\x05").varint()

    def test_trailing_bytes_rejected(self):
        h = Harness()
        b = h.mine()
        with self.assertRaises(DecodeError):
            Block.deserialize(b.serialize() + b"\x00")

    def test_merkle_commits_to_count(self):
        a, b, c = (bytes([i]) * 48 for i in range(3))
        self.assertNotEqual(merkle_root([a, b, c]), merkle_root([a, b, c, c]))

    def test_address_checksum_and_network(self):
        addr = address_from_pubkey(1, b"k" * 32)
        text = encode_address("tpat", addr)
        self.assertEqual(decode_address("tpat", text), addr)
        typo = text[:-3] + ("a" if text[-3] != "a" else "b") + text[-2:]
        with self.assertRaises(AddressError):
            decode_address("tpat", typo)
        with self.assertRaises(AddressError):
            decode_address("pat", text)


class TestChain(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def test_mining_and_subsidy(self):
        self.h.mine(5)
        self.assertEqual(self.h.chain.height, 5)
        self.assertEqual(self.h.balance(self.h.alice), 5 * 50 * COIN)

    def test_halving(self):
        self.assertEqual(P.subsidy(0), 50 * COIN)
        self.assertEqual(P.subsidy(P.halving_interval), 25 * COIN)
        self.assertEqual(P.subsidy(64 * P.halving_interval), 0)
        total = sum(MAIN.subsidy(i * MAIN.halving_interval) * MAIN.halving_interval for i in range(64))
        self.assertLessEqual(total, 21_000_000 * COIN)

    def test_send_and_fees(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        tx = h.send(h.alice, h.bob_addr, 7 * COIN)
        h.mempool.accept(tx)
        b = h.mine(1, to=h.bob.new_address())
        self.assertNotIn(tx.txid, h.mempool.txs)
        size = len(tx.serialize())
        self.assertEqual(b.txs[0].outputs[0].amount, P.subsidy(h.chain.height) + size)
        self.assertEqual(h.balance(h.bob), 7 * COIN + P.subsidy(h.chain.height) + size)

    def test_immature_coinbase_rejected(self):
        h = self.h
        h.mine(1)
        with self.assertRaises(WalletError):
            h.send(h.alice, h.bob_addr, COIN)
        (op, coin), = h.coins(h.alice)
        tx = Tx([TxIn(op)], [TxOut(COIN, decode_address(P.addr_prefix, h.bob_addr))])
        with self.assertRaises(ValidationError):
            h.mempool.accept(tx)

    def test_bad_signature_rejected(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        tx = h.send(h.alice, h.bob_addr, COIN)
        sig = bytearray(tx.inputs[0].sig)
        sig[100] ^= 1
        tx.inputs[0].sig = bytes(sig)
        with self.assertRaisesRegex(ValidationError, "invalid signature"):
            h.mempool.accept(tx)

    def test_tampered_output_invalidates_signature(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        tx = h.send(h.alice, h.bob_addr, COIN)
        tx.outputs[0] = TxOut(tx.outputs[0].amount, decode_address(P.addr_prefix, h.alice.new_address()))
        with self.assertRaisesRegex(ValidationError, "invalid signature"):
            h.mempool.accept(tx)

    def test_wrong_key_rejected(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        tx = h.send(h.alice, h.bob_addr, COIN)
        _, _, other_pk = h.bob._key(0)
        tx.inputs[0].pubkey = other_pk
        with self.assertRaisesRegex(ValidationError, "does not match"):
            h.mempool.accept(tx)

    def test_signature_from_other_network_rejected(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        other = dataclasses.replace(P, name="patcoin-other")
        tx = h.send(h.alice, h.bob_addr, COIN)
        (op, coin), = [(o, c) for o, c in h.coins(h.alice) if o == tx.inputs[0].prev]
        _, sk, pk = h.alice._key(h.alice.address_bytes()[coin.address])
        tx.inputs[0].sig = other.scheme(1).sign(tx.sighash(0, coin.out, other.chain_id), sk, other.sig_context)
        with self.assertRaisesRegex(ValidationError, "invalid signature"):
            h.mempool.accept(tx)

    def test_txid_ignores_signatures(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        tx = h.send(h.alice, h.bob_addr, COIN)
        txid, wtxid = tx.txid, tx.wtxid
        tx.inputs[0].sig = bytes(len(tx.inputs[0].sig))
        self.assertEqual(tx.txid, txid)
        self.assertNotEqual(tx.wtxid, wtxid)

    def test_double_spend_rejected(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        tx1 = h.send(h.alice, h.bob_addr, COIN)
        tx2 = h.send(h.alice, h.alice.new_address(), COIN)
        self.assertEqual(tx1.inputs[0].prev, tx2.inputs[0].prev)
        h.mempool.accept(tx1)
        with self.assertRaisesRegex(ValidationError, "conflicts"):
            h.mempool.accept(tx2)
        # both in one block
        b = block_template(h.chain, None, decode_address(P.addr_prefix, h.alice_addr), now=h.now())
        b.txs += [tx1, tx2]
        b.header.merkle_root = merkle_root([t.wtxid for t in b.txs])
        solve(b)
        with self.assertRaisesRegex(ValidationError, "missing or already spent"):
            h.chain.add_block(b, now=b.header.time)
        h.mine(1)
        with self.assertRaises(ValidationError):
            h.mempool.accept(tx2)

    def test_coinbase_overpay_rejected(self):
        h = self.h
        b = block_template(h.chain, None, decode_address(P.addr_prefix, h.alice_addr), now=h.now())
        b.txs[0] = coinbase_tx(1, 50 * COIN + 1, b.txs[0].outputs[0].address)
        b.header.merkle_root = merkle_root([t.wtxid for t in b.txs])
        solve(b)
        with self.assertRaisesRegex(ValidationError, "pays too much"):
            h.chain.add_block(b, now=b.header.time)

    def test_bad_pow_and_target_rejected(self):
        h = self.h
        b = block_template(h.chain, None, decode_address(P.addr_prefix, h.alice_addr), now=h.now())
        while b.header.meets_target():
            b.header.nonce += 1
        with self.assertRaisesRegex(ValidationError, "proof of work"):
            h.chain.add_block(b, now=b.header.time)
        b.header.target = P.pow_limit // 2
        with self.assertRaisesRegex(ValidationError, "difficulty"):
            h.chain.add_block(b, now=b.header.time)

    def test_future_and_past_timestamps_rejected(self):
        h = self.h
        h.mine(3)
        addr = decode_address(P.addr_prefix, h.alice_addr)
        b = block_template(h.chain, None, addr, now=h.now() + 3 * 3600)
        solve(b)
        with self.assertRaisesRegex(ValidationError, "future"):
            h.chain.add_block(b, now=h.now())
        b = block_template(h.chain, None, addr, now=h.now())
        b.header.time = h.chain.median_time_past(h.chain.tip)
        solve(b)
        with self.assertRaisesRegex(ValidationError, "median"):
            h.chain.add_block(b, now=h.now())

    def test_difficulty_rises_when_blocks_come_fast(self):
        h = self.h
        addr = decode_address(P.addr_prefix, h.alice_addr)
        for i in range(12):
            b = block_template(h.chain, None, addr, now=0)      # min allowed time: blocks look ~instant
            solve(b)
            h.chain.add_block(b, now=b.header.time)
        self.assertLess(h.chain.tip.header.target, P.pow_limit // 2)

    def test_reorg_to_more_work_and_back_out_spends(self):
        h = self.h
        h.mine(1 + P.coinbase_maturity)
        fork_point = h.chain.tip
        utxo_before = dict(h.chain.utxo)
        tx = h.send(h.alice, h.bob_addr, COIN)
        h.mempool.accept(tx)
        h.mine(1)
        self.assertGreater(h.balance(h.bob), 0)

        # competing branch from fork_point, built on a second node, 2 blocks long
        other = Chain(P)
        for e in h.chain.main[1:fork_point.height + 1]:
            other.add_block(e.block, now=1 << 40)
        bob_addr = decode_address(P.addr_prefix, h.bob.new_address())
        for i in range(2):
            b = block_template(other, None, bob_addr, now=T0 + other.height + 1, extra=b"other")
            solve(b)
            other.add_block(b, now=1 << 40)
            h.chain.add_block(b, now=1 << 40)
        self.assertEqual(h.chain.tip.hash, other.tip.hash)
        # alice's spend was undone and is back in the mempool
        self.assertIn(tx.txid, h.mempool.txs)
        self.assertEqual(h.balance(h.bob), 2 * P.subsidy(fork_point.height + 1))
        self.assertNotIn(tx.txid, h.chain.tx_index)                 # its block was undone
        self.assertEqual(len(h.chain.tx_index), sum(len(e.block.txs) for e in h.chain.main))
        for op, coin in utxo_before.items():
            self.assertEqual(h.chain.utxo[op], coin)

    def test_invalid_block_on_heavier_branch_ignored(self):
        h = self.h
        h.mine(2)
        good_tip = h.chain.tip
        other = Chain(P)
        other.add_block(h.chain.main[1].block, now=1 << 40)
        addr = decode_address(P.addr_prefix, h.bob_addr)
        b1 = block_template(other, None, addr, now=T0 + 2, extra=b"x")
        solve(b1)
        other.add_block(b1, now=1 << 40)
        b2 = block_template(other, None, addr, now=T0 + 3, extra=b"x")
        b2.txs[0] = coinbase_tx(3, 999 * COIN, addr)   # overpays
        b2.header.merkle_root = merkle_root([t.wtxid for t in b2.txs])
        solve(b2)
        h.chain.add_block(b1, now=1 << 40)              # equal work: no switch
        self.assertIs(h.chain.tip, good_tip)
        with self.assertRaises(ValidationError):
            h.chain.add_block(b2, now=1 << 40)
        self.assertIs(h.chain.tip, good_tip)
        with self.assertRaises(ValidationError):
            h.chain.add_block(b2, now=1 << 40)

    def test_persistence(self):
        d = tempfile.mkdtemp()
        h = Harness(d)
        h.mine(4)
        tip = h.chain.tip.hash
        h.chain.close()
        c2 = Chain(P, d)
        self.assertEqual(c2.tip.hash, tip)
        self.assertEqual(c2.utxo, h.chain.utxo)
        c2.close()


class TestWallet(unittest.TestCase):
    def test_encrypted_roundtrip_and_wrong_password(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "w.json")
        w = Wallet.create(P, path, "correct horse battery")
        a = w.new_address()
        with open(path) as f:
            self.assertNotIn(w.backup_seed_hex(), f.read())
        w2 = Wallet.load(P, path, "correct horse battery")
        self.assertEqual(w2.backup_seed_hex(), w.backup_seed_hex())
        self.assertEqual(w2.addresses(), [a])
        with self.assertRaises(WalletError):
            Wallet.load(P, path, "wrong")
        with self.assertRaises(WalletError):
            Wallet.create(P, path, None)

    def test_restore_gives_same_addresses(self):
        d = tempfile.mkdtemp()
        w = Wallet.create(P, os.path.join(d, "1.json"), None)
        a = [w.new_address() for _ in range(2)]
        r = Wallet.create(P, os.path.join(d, "2.json"), None, bytes.fromhex(w.backup_seed_hex()))
        self.assertEqual([r.new_address() for _ in range(2)], a)


if __name__ == "__main__":
    unittest.main()
