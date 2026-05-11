from unittest import TestCase

from app.main import AuthenticationError, SecureCommunicationSuite
from modules.asymmetric import generate_rsa_keypair
from modules.hashing import verify_sha256


class AppWorkflowTests(TestCase):
    def test_end_to_end_encryption_workflow(self) -> None:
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

        self.assertEqual(opened.sender, "alice")
        self.assertEqual(opened.message, "Hello Bob")
        self.assertEqual(opened.hash_hex, envelope.hash_hex)
        self.assertTrue(opened.integrity_verified)
        self.assertTrue(verify_sha256(opened.message.encode("utf-8"), opened.hash_hex))

    def test_receive_authenticated_message_rejects_invalid_server_side_credentials(self) -> None:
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
            with self.assertRaises(AuthenticationError):
                suite.receive_authenticated_message(
                    tampered_envelope,
                    recipient_keys.private_key_pem,
                )
        finally:
            suite.shutdown()

    def test_submit_message_rejects_empty_plaintext(self) -> None:
        recipient_keys = generate_rsa_keypair()
        suite = SecureCommunicationSuite()
        try:
            with self.assertRaises(ValueError):
                suite.submit_message(
                    username="alice",
                    password="secret",
                    message="   ",
                    recipient_public_key_pem=recipient_keys.public_key_pem,
                )
        finally:
            suite.shutdown()

    def test_submit_message_rejects_failed_authentication(self) -> None:
        recipient_keys = generate_rsa_keypair()
        suite = SecureCommunicationSuite()
        try:
            with self.assertRaises(AuthenticationError):
                suite.submit_message(
                    username="alice",
                    password="",
                    message="Hello Bob",
                    recipient_public_key_pem=recipient_keys.public_key_pem,
                )
        finally:
            suite.shutdown()

    def test_submit_session_message_encrypts_without_reauthenticating(self) -> None:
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

        self.assertEqual(opened.sender, "alice")
        self.assertEqual(opened.password, "")
        self.assertEqual(opened.message, "Hello again")
