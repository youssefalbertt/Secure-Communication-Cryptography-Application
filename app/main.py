"""Main integration workflow for the Secure Communication Suite."""

from __future__ import annotations

from queue import Queue
from typing import cast

from app.worker import (
    DecryptedEnvelope,
    EncryptedEnvelope,
    EncryptionRequest,
    EncryptionWorker,
    WorkerError,
    decrypt_envelope,
)
from core.auth import AuthService


class SecureCommunicationError(Exception):
    """Base application error."""


class AuthenticationError(SecureCommunicationError):
    """Raised when user authentication fails."""


class EncryptionPipelineError(SecureCommunicationError):
    """Raised when the worker fails to encrypt a message."""


class SecureCommunicationSuite:
    def __init__(self, auth_service: AuthService | None = None) -> None:
        self.auth_service = auth_service or AuthService()
        self.plaintext_queue: Queue = Queue()
        self.ciphertext_queue: Queue = Queue()
        self.worker = EncryptionWorker(self.plaintext_queue, self.ciphertext_queue)
        self.worker.start()

    def submit_message(
        self,
        username: str,
        password: str,
        message: str,
        recipient_public_key_pem: bytes,
    ) -> EncryptedEnvelope:
        if not self.auth_service.authenticate(username, password):
            raise AuthenticationError("Authentication failed.")
        return self._submit_encryption_request(
            username=username,
            password=password,
            message=message,
            recipient_public_key_pem=recipient_public_key_pem,
        )

    def submit_session_message(
        self,
        username: str,
        message: str,
        recipient_public_key_pem: bytes,
    ) -> EncryptedEnvelope:
        return self._submit_encryption_request(
            username=username,
            password="",
            message=message,
            recipient_public_key_pem=recipient_public_key_pem,
        )

    def receive_message(
        self,
        envelope: EncryptedEnvelope,
        recipient_private_key_pem: bytes,
    ) -> DecryptedEnvelope:
        return decrypt_envelope(envelope, recipient_private_key_pem)

    def receive_authenticated_message(
        self,
        envelope: EncryptedEnvelope,
        recipient_private_key_pem: bytes,
    ) -> DecryptedEnvelope:
        opened = decrypt_envelope(envelope, recipient_private_key_pem)
        if not self.auth_service.authenticate(opened.sender, opened.password):
            raise AuthenticationError("Server-side authentication failed.")
        return opened

    def shutdown(self) -> None:
        self.plaintext_queue.put(None)
        self.worker.join(timeout=5)

    def _submit_encryption_request(
        self,
        username: str,
        password: str,
        message: str,
        recipient_public_key_pem: bytes,
    ) -> EncryptedEnvelope:
        if not username.strip():
            raise ValueError("Username cannot be empty.")
        if not message.strip():
            raise ValueError("Message cannot be empty.")

        request = EncryptionRequest(
            sender=username,
            password=password,
            message=message,
            recipient_public_key_pem=recipient_public_key_pem,
        )
        self.plaintext_queue.put(request)
        result = self.ciphertext_queue.get()
        if result is None:
            raise EncryptionPipelineError("Encryption worker stopped unexpectedly.")
        if isinstance(result, WorkerError):
            raise EncryptionPipelineError(
                f"{result.error_type}: {result.message}\n{result.traceback_text}"
            )
        return cast(EncryptedEnvelope, result)
