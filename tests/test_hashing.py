from modules.hashing import sha256_hexdigest, verify_sha256


def test_sha256_integrity_verification() -> None:
    """SHA-256 verification succeeds when the digest matches the message."""
    message = b"integrity protected"
    digest = sha256_hexdigest(message)
    assert verify_sha256(message, digest) is True
