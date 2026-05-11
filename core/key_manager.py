"""Key generation helpers for the application layer."""

from __future__ import annotations

from pathlib import Path

from modules.asymmetric import (
    RSAKeyPair,
    generate_rsa_keypair,
    load_key,
    save_key,
)
from modules.symmetric import generate_aes_key


class KeyManager:
    """Centralize key generation so the app layer stays thin."""

    @staticmethod
    def generate_session_key() -> bytes:
        return generate_aes_key()

    @staticmethod
    def generate_rsa_keypair() -> RSAKeyPair:
        return generate_rsa_keypair()

    @staticmethod
    def save_rsa_keypair(
        key_pair: RSAKeyPair,
        private_key_path: str | Path,
        public_key_path: str | Path,
    ) -> tuple[Path, Path]:
        private_path = save_key(key_pair.private_key_pem, private_key_path)
        public_path = save_key(key_pair.public_key_pem, public_key_path)
        return private_path, public_path

    @staticmethod
    def load_private_key(private_key_path: str | Path) -> bytes:
        return load_key(private_key_path)

    @staticmethod
    def load_public_key(public_key_path: str | Path) -> bytes:
        return load_key(public_key_path)
