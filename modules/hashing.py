"""SHA-256 hashing utilities."""

from __future__ import annotations

import hashlib


def sha256_digest(data: bytes) -> bytes:
    """Return the raw SHA-256 digest."""
    return hashlib.sha256(data).digest()


def sha256_hexdigest(data: bytes) -> str:
    """Return the SHA-256 digest as a hex string."""
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data: bytes, expected_hex_digest: str) -> bool:
    """Verify a SHA-256 hex digest."""
    return sha256_hexdigest(data) == expected_hex_digest
