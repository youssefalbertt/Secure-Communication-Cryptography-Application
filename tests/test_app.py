import pytest

from app.main import AuthenticationError, SecureCommunicationSuite
from modules.asymmetric import generate_rsa_keypair
from modules.hashing import verify_sha256


def test_end_to_end_encryption_workflow() -> None:
    """End-to-end app workflow encrypts, decrypts, and verifies one message."""
    recipient_keys = generate_rsa_keypair()
    suite = SecureCommunicationSuite()

    try:
        envelope = suite.submit_message(
            username="alice",
            password="secret",
            message="Hello Bob",
            recipient_public_key_pem=recipient_keys.public_key_pem,
        )
        opened = suite.receive_message(envelope, recipient_keys.private_key_pem)
    finally:
        suite.shutdown()

    assert opened.sender == "alice"
    assert opened.message == "Hello Bob"
    assert opened.hash_hex == envelope.hash_hex
    assert opened.integrity_verified is True
    assert verify_sha256(opened.message.encode("utf-8"), opened.hash_hex) is True


def test_receive_authenticated_message_rejects_invalid_server_side_credentials() -> None:
    """Server-side receive step rejects a tampered password payload."""
    recipient_keys = generate_rsa_keypair()
    suite = SecureCommunicationSuite()

    try:
        envelope = suite.submit_message(
            username="alice",
            password="secret",
            message="Hello Bob",
            recipient_public_key_pem=recipient_keys.public_key_pem,
        )
        tampered_envelope = envelope.__class__(
            encrypted_session_key=envelope.encrypted_session_key,
            encrypted_sender=envelope.encrypted_sender,
            encrypted_password=envelope.encrypted_message,
            encrypted_message=envelope.encrypted_message,
            encrypted_hash=envelope.encrypted_hash,
            hash_hex=envelope.hash_hex,
        )
        with pytest.raises(AuthenticationError):
            suite.receive_authenticated_message(
                tampered_envelope,
                recipient_keys.private_key_pem,
            )
    finally:
        suite.shutdown()


def test_submit_message_rejects_empty_plaintext() -> None:
    """Authenticated message submission rejects blank plaintext."""
    recipient_keys = generate_rsa_keypair()
    suite = SecureCommunicationSuite()
    try:
        with pytest.raises(ValueError):
            suite.submit_message(
                username="alice",
                password="secret",
                message="   ",
                recipient_public_key_pem=recipient_keys.public_key_pem,
            )
    finally:
        suite.shutdown()


def test_submit_message_rejects_failed_authentication() -> None:
    """Authenticated message submission fails when credentials are invalid."""
    recipient_keys = generate_rsa_keypair()
    suite = SecureCommunicationSuite()
    try:
        with pytest.raises(AuthenticationError):
            suite.submit_message(
                username="alice",
                password="",
                message="Hello Bob",
                recipient_public_key_pem=recipient_keys.public_key_pem,
            )
    finally:
        suite.shutdown()


def test_submit_session_message_encrypts_without_reauthenticating() -> None:
    """Session message submission encrypts correctly without rechecking the password."""
    recipient_keys = generate_rsa_keypair()
    suite = SecureCommunicationSuite()
    try:
        envelope = suite.submit_session_message(
            username="alice",
            message="Hello again",
            recipient_public_key_pem=recipient_keys.public_key_pem,
        )
        opened = suite.receive_message(envelope, recipient_keys.private_key_pem)
    finally:
        suite.shutdown()

    assert opened.sender == "alice"
    assert opened.password == ""
    assert opened.message == "Hello again"
