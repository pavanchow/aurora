"""Offline verifier for one pinned swtpm signing key and one synthetic session."""

from hashlib import sha256
import hmac

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def _check32(*fields: bytes) -> None:
    if any(not isinstance(value, bytes) or len(value) != 32 for value in fields):
        raise ValueError("expected 32-byte field")


def binding(nonce: bytes, key: bytes, generation: int, counter: int) -> bytes:
    _check32(nonce, key)
    if any(type(n) is not int or not 0 <= n < 1 << 64 for n in (generation, counter)):
        raise ValueError("invalid generation or counter")
    versions = generation.to_bytes(8, "big") + counter.to_bytes(8, "big")
    return sha256(b"aurora-x64-v1" + nonce + key + versions).digest()


def verify_quote(quote: bytes, pem: bytes, binding: bytes) -> bytes:
    """Return the signed PCR digest. The caller must still compare it to enrollment."""
    _check32(binding)
    if not isinstance(quote, bytes) or len(quote) != 145 + 256:
        raise ValueError("wrong quote length")
    if not isinstance(pem, bytes):
        raise ValueError("invalid signing key")
    message, signature = quote[:145], quote[145:]
    try:
        signer = serialization.load_pem_public_key(pem)
        if not isinstance(signer, rsa.RSAPublicKey) or signer.key_size != 2048:
            raise ValueError("expected RSA-2048 signing key")
        signer.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, UnsupportedAlgorithm) as exc:
        raise ValueError("invalid quote signature") from exc

    # TPM_GENERATED, TPM_ST_ATTEST_QUOTE, 34-byte SHA-256 qualified name.
    if message[:10] != bytes.fromhex("ff544347 8018 0022 000b"):
        raise ValueError("wrong quote type or signer name format")
    if message[42:76] != b"\x00\x20" + binding:
        raise ValueError("quote binding mismatch")
    if message[92] != 1:
        raise ValueError("unsafe TPM clock")
    # One SHA-256 bank, exactly PCRs 0, 2, 4 and 7, then a 32-byte digest.
    if message[101:113] != bytes.fromhex("00000001 000b 03 950000 0020"):
        raise ValueError("wrong PCR selection or digest length")
    return message[113:]


_KEM = b"KEM\x00\x20"
_SUITE = b"HPKE\x00\x20\x00\x01\x00\x03"


def _extract(salt: bytes, suite: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.digest(salt, b"HPKE-v1" + suite + label + ikm, "sha256")


def _expand(prk: bytes, suite: bytes, label: bytes, context: bytes, size: int) -> bytes:
    info = size.to_bytes(2, "big") + b"HPKE-v1" + suite + label + context
    return HKDFExpand(hashes.SHA256(), size, info).derive(prk)


def seal(key: bytes, binding: bytes, token: bytes) -> tuple[bytes, bytes]:
    """RFC 9180 base mode at sequence zero, matching the Aurora receiver."""
    _check32(key, binding, token)
    sender = X25519PrivateKey.generate()
    enc = sender.public_key().public_bytes_raw()
    dh = sender.exchange(X25519PublicKey.from_public_bytes(key))
    prk = _extract(b"", _KEM, b"eae_prk", dh)
    shared = _expand(prk, _KEM, b"shared_secret", enc + key, 32)
    context = (b"\x00" + _extract(b"", _SUITE, b"psk_id_hash", b"")
               + _extract(b"", _SUITE, b"info_hash", binding))
    secret = _extract(shared, _SUITE, b"secret", b"")
    aead_key = _expand(secret, _SUITE, b"key", context, 32)
    nonce = _expand(secret, _SUITE, b"base_nonce", context, 12)
    ciphertext = ChaCha20Poly1305(aead_key).encrypt(nonce, token, b"")
    return enc + ciphertext, hmac.digest(token, binding, "sha256")
