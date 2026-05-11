"""RSA helpers for secure session-key exchange."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

DEFAULT_RSA_BITS = 2048


@dataclass(frozen=True)
class RSAKeyPair:
    private_key_pem: bytes
    public_key_pem: bytes


def generate_rsa_keypair(bits: int = DEFAULT_RSA_BITS) -> RSAKeyPair:
    """Generate an RSA key pair."""
    key = RSA.generate(bits)
    return RSAKeyPair(
        private_key_pem=key.export_key(),
        public_key_pem=key.publickey().export_key(),
    )


def wrap_session_key(session_key: bytes, recipient_public_key_pem: bytes) -> bytes:
    """Encrypt an AES session key using the recipient's RSA public key."""
    recipient_key = RSA.import_key(recipient_public_key_pem)
    cipher_rsa = PKCS1_OAEP.new(recipient_key)
    return cipher_rsa.encrypt(session_key)


def unwrap_session_key(encrypted_session_key: bytes, recipient_private_key_pem: bytes) -> bytes:
    """Decrypt an AES session key using the recipient's RSA private key."""
    private_key = RSA.import_key(recipient_private_key_pem)
    cipher_rsa = PKCS1_OAEP.new(private_key)
    return cipher_rsa.decrypt(encrypted_session_key)


def save_key(key_pem: bytes, destination: str | Path) -> Path:
    """Persist a PEM-encoded key to disk."""
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key_pem)
    return path


def load_key(source: str | Path) -> bytes:
    """Load a PEM-encoded key from disk."""
    path = Path(source)
    if not path.exists():
        raise FileNotFoundError(f"Key file not found: {path}")
    return path.read_bytes()
