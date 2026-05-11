"""AES-256 helpers using EAX mode."""

from __future__ import annotations

from dataclasses import dataclass

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

AES_KEY_SIZE = 32


@dataclass(frozen=True)
class AESCiphertext:
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def generate_aes_key() -> bytes:
    """Generate a 256-bit AES session key."""
    return get_random_bytes(AES_KEY_SIZE)


def encrypt_bytes(plaintext: bytes, key: bytes) -> AESCiphertext:
    """Encrypt bytes with AES-256/EAX."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key.")

    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return AESCiphertext(nonce=cipher.nonce, ciphertext=ciphertext, tag=tag)


def decrypt_bytes(payload: AESCiphertext, key: bytes) -> bytes:
    """Decrypt bytes with AES-256/EAX and verify integrity."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key.")

    cipher = AES.new(key, AES.MODE_EAX, nonce=payload.nonce)
    plaintext = cipher.decrypt(payload.ciphertext)
    cipher.verify(payload.tag)
    return plaintext


def encrypt_text(plaintext: str, key: bytes, encoding: str = "utf-8") -> AESCiphertext:
    return encrypt_bytes(plaintext.encode(encoding), key)


def decrypt_text(payload: AESCiphertext, key: bytes, encoding: str = "utf-8") -> str:
    return decrypt_bytes(payload, key).decode(encoding)
