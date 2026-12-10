"""Offline tests for the x402 rail: Keccak vectors, secp256k1
sign/recover, EIP-712 domain separation, payload shape. No network."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from spendguard.x402rail import (
    KITE_TESTNET, build_payment_payload, keccak256, privkey_to_address,
    recover_address, requirements_for, sign_digest, transfer_digest,
    usd_to_atomic,
)

# Well-known test key (Hardhat account #0) — public, holds nothing.
TEST_KEY = bytes.fromhex(
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
TEST_ADDR = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"


class TestKeccak(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_abc(self):
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_long_input_multiblock(self):
        digest = keccak256(b"\x00" * 500)
        self.assertEqual(len(digest), 32)
        self.assertNotEqual(digest, keccak256(b"\x00" * 499))


class TestSecp256k1(unittest.TestCase):
    def test_known_address(self):
        self.assertEqual(privkey_to_address(TEST_KEY), TEST_ADDR)

    def test_sign_recover_roundtrip(self):
        digest = keccak256(b"spendguard test")
        r, s, recid = sign_digest(TEST_KEY, digest)
        self.assertEqual(recover_address(digest, r, s, recid), TEST_ADDR)

    def test_low_s(self):
        digest = keccak256(b"low s check")
        _, s, _ = sign_digest(TEST_KEY, digest)
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        self.assertLessEqual(s, n // 2)

    def test_deterministic_rfc6979(self):
        digest = keccak256(b"deterministic")
        self.assertEqual(sign_digest(TEST_KEY, digest), sign_digest(TEST_KEY, digest))


class TestEip3009(unittest.TestCase):
    def _digest(self, **over):
        args = dict(
            name="pieUSD", version="1", chain_id=2368,
            token=KITE_TESTNET.asset, frm=TEST_ADDR,
            to="0x1111111111111111111111111111111111111111",
            value=10**15, valid_after=0, valid_before=1_800_000_000,
            nonce=b"\x01" * 32,
        )
        args.update(over)
        return transfer_digest(**args)

    def test_domain_separation_chain(self):
        self.assertNotEqual(self._digest(), self._digest(chain_id=2366))

    def test_domain_separation_token(self):
        self.assertNotEqual(
            self._digest(),
            self._digest(token="0x2222222222222222222222222222222222222222"),
        )

    def test_value_binding(self):
        self.assertNotEqual(self._digest(), self._digest(value=10**15 + 1))

    def test_payload_signature_recovers(self):
        req = requirements_for(
            KITE_TESTNET, "0x1111111111111111111111111111111111111111",
            usd_to_atomic(0.001, KITE_TESTNET),
        )
        payload = build_payment_payload(
            privkey=TEST_KEY, requirements=req, network=KITE_TESTNET,
            now=1_766_000_000, nonce=b"\x02" * 32,
        )
        auth = payload["payload"]["authorization"]
        sig = bytes.fromhex(payload["payload"]["signature"][2:])
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:64], "big")
        recid = sig[64] - 27
        digest = self._digest(
            value=int(auth["value"]), valid_before=int(auth["validBefore"]),
            nonce=bytes.fromhex(auth["nonce"][2:]),
        )
        self.assertEqual(recover_address(digest, r, s, recid), TEST_ADDR)
        self.assertEqual(auth["from"], TEST_ADDR)


if __name__ == "__main__":
    unittest.main()
