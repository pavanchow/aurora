import struct
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from verify import binding, seal, verify_quote


def public_pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


class Quote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = rsa.generate_private_key(65537, 2048)
        cls.pem = public_pem(cls.signer)
        cls.challenge = bytes(range(32))
        cls.pcr_digest = bytes(reversed(range(32)))
        cls.message = (
            struct.pack(">IHHH", 0xff544347, 0x8018, 34, 11) + b"N" * 32
            + struct.pack(">H", 32) + cls.challenge
            + struct.pack(">QIIBQ", 100, 2, 3, 1, 4)
            + struct.pack(">IHB3sH", 1, 11, 3, b"\x95\x00\x00", 32) + cls.pcr_digest
        )

    def sign(self, message):
        return message + self.signer.sign(message, padding.PKCS1v15(), hashes.SHA256())

    def test_signed_digest_and_binding(self):
        packet = self.sign(self.message)
        self.assertEqual(verify_quote(packet, self.pem, self.challenge), self.pcr_digest)
        for wrong in (bytes(32), self.challenge[:-1], self.challenge + b"0"):
            with self.assertRaises(ValueError):
                verify_quote(packet, self.pem, wrong)

    def test_signed_malformed_fields(self):
        for offset in (*range(10), 42, 43, 92, *range(101, 113)):
            with self.subTest(offset=offset):
                changed = bytearray(self.message)
                changed[offset] ^= 1
                with self.assertRaises(ValueError):
                    verify_quote(self.sign(bytes(changed)), self.pem, self.challenge)

    def test_wrong_signer_or_signature(self):
        packet = self.sign(self.message)
        other = rsa.generate_private_key(65537, 2048)
        for wrong in (b"invalid", public_pem(other), public_pem(X25519PrivateKey.generate())):
            with self.assertRaises(ValueError):
                verify_quote(packet, wrong, self.challenge)
        for offset in (10, 44, 76, 100, 113, 144, 145, 400):
            changed = bytearray(packet)
            changed[offset] ^= 1
            with self.assertRaises(ValueError):
                verify_quote(bytes(changed), self.pem, self.challenge)

    def test_exact_length(self):
        packet = self.sign(self.message)
        for length in range(len(packet)):
            with self.assertRaises(ValueError):
                verify_quote(packet[:length], self.pem, self.challenge)
        with self.assertRaises(ValueError):
            verify_quote(packet + b"0", self.pem, self.challenge)


class Session(unittest.TestCase):
    key = bytes.fromhex("7a1a4e709bf085ac494aba0469b9b1eda0ab1f78b16aabb79ffeda90623e8522")
    nonce = b"\xab" * 32
    token = b"B" * 32

    def test_go_hpke_fixture(self):
        # Go crypto/hpke.Open with recipient private bytes 0x41 repeated 32 times.
        digest = binding(self.nonce, self.key, 0x0102030405060708, 0x1122334455667788)
        self.assertEqual(digest.hex(), "61c281ad612076ebeb32a2c4976c0dd941f22fca34e057834a4fdc319f0ea14c")
        with patch("verify.X25519PrivateKey") as sender:
            sender.generate.return_value = X25519PrivateKey.from_private_bytes(bytes(range(32)))
            envelope, proof = seal(self.key, digest, self.token)
        self.assertEqual(envelope.hex(), (
            "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"
            "9b7e587e26f20dd21b51996bec4393bd1d9404066ec99a807ec866246c815331"
            "8ca04772f0503e58e8c39e2761df36b5"
        ))
        self.assertEqual(proof.hex(), "59bfe3e216e4d240a420b00a3cc0f0850c34309a6f76869381ef7ded2ab37ab0")

    def test_fresh_sender(self):
        digest = binding(self.nonce, self.key, 1, 1)
        first, proof = seal(self.key, digest, self.token)
        second, again = seal(self.key, digest, self.token)
        self.assertEqual((len(first), len(second), len(proof)), (80, 80, 32))
        self.assertNotEqual(first[:32], second[:32])
        self.assertEqual(proof, again)

    def test_bad_inputs(self):
        for wrong in (-1, 1 << 64, True):
            with self.assertRaises(ValueError):
                binding(self.nonce, self.key, wrong, 1)
            with self.assertRaises(ValueError):
                binding(self.nonce, self.key, 1, wrong)
        for wrong in (bytes(31), bytes(33)):
            for fields in ((wrong, self.key), (self.nonce, wrong)):
                with self.assertRaises(ValueError):
                    binding(*fields, 1, 1)
            for i in range(3):
                fields = [self.key, self.nonce, self.token]
                fields[i] = wrong
                with self.assertRaises(ValueError):
                    seal(*fields)
        with self.assertRaises(ValueError):
            seal(bytes(32), self.nonce, self.token)
