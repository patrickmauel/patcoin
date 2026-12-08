"""SLH-DSA checked byte-for-byte against NIST ACVP known-answer vectors."""

import json
import os
import unittest

from patcoin.slhdsa import PARAMS, SLHDSA

with open(os.path.join(os.path.dirname(__file__), "slhdsa_vectors.json")) as _f:
    V = json.load(_f)
H = bytes.fromhex


class TestSLHDSA(unittest.TestCase):
    def test_param_sizes(self):
        # signature sizes from FIPS 205 table 2
        expect = {"128s": 7856, "128f": 17088, "192s": 16224, "192f": 35664, "256s": 29792, "256f": 49856}
        for k, v in expect.items():
            self.assertEqual(PARAMS["SLH-DSA-SHAKE-" + k].sig_bytes, v)

    def test_keygen_vectors(self):
        for t in V["keyGen"]:
            with self.subTest(t["ps"]):
                sk, pk = SLHDSA(t["ps"]).keygen_internal(H(t["skSeed"]), H(t["skPrf"]), H(t["pkSeed"]))
                self.assertEqual(sk, H(t["sk"]))
                self.assertEqual(pk, H(t["pk"]))

    def test_siggen_vectors(self):
        for t in V["sigGen"]:
            with self.subTest(ps=t["ps"], iface=t["interface"], det=t["deterministic"]):
                s = SLHDSA(t["ps"])
                m = H(t["message"])
                if t["interface"] == "external":
                    m = s._encode(m, H(t["context"]))
                sig = s.sign_internal(m, H(t["sk"]), H(t["addrnd"]) if t["addrnd"] else None)
                self.assertEqual(sig, H(t["signature"]))

    def test_sigver_vectors(self):
        self.assertTrue(any(not t["testPassed"] for t in V["sigVer"]))
        for t in V["sigVer"]:
            with self.subTest(ps=t["ps"], reason=t["reason"]):
                ok = SLHDSA(t["ps"]).verify(H(t["message"]), H(t["signature"]), H(t["pk"]), H(t["context"]))
                self.assertEqual(ok, t["testPassed"])

    def test_roundtrip_and_tamper(self):
        s = SLHDSA("SLH-DSA-SHAKE-128f")
        sk, pk = s.keygen()
        sig = s.sign(b"hello", sk, b"ctx")
        self.assertTrue(s.verify(b"hello", sig, pk, b"ctx"))
        self.assertFalse(s.verify(b"hellp", sig, pk, b"ctx"))
        self.assertFalse(s.verify(b"hello", sig, pk, b"other-ctx"))
        bad = bytearray(sig)
        bad[len(sig) // 2] ^= 1
        self.assertFalse(s.verify(b"hello", bytes(bad), pk, b"ctx"))
        self.assertFalse(s.verify(b"hello", sig[:-1], pk, b"ctx"))


if __name__ == "__main__":
    unittest.main()
