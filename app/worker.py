"""Threaded encryption pipeline for secure message processing."""

from __future__ import annotations

import traceback
from dataclasses import dataclass
from queue import Queue
from threading import Thread

from core.key_manager import KeyManager
from modules.asymmetric import unwrap_session_key, wrap_session_key
from modules.hashing import sha256_hexdigest
from modules.symmetric import AESCiphertext, decrypt_bytes, encrypt_bytes


@dataclass(frozen=True)
class EncryptionRequest:
    sender: str
    password: str
    message: str
    recipient_public_key_pem: bytes


@dataclass(frozen=True)
class EncryptedEnvelope:
    encrypted_session_key: bytes
    encrypted_sender: AESCiphertext
    encrypted_password: AESCiphertext
    encrypted_message: AESCiphertext
    encrypted_hash: AESCiphertext
    hash_hex: str


@dataclass(frozen=True)
class DecryptedEnvelope:
    sender: str
    password: str
    message: str
    hash_hex: str
    integrity_verified: bool


@dataclass(frozen=True)
class WorkerError:
    error_type: str
    message: str
    traceback_text: str


class EncryptionWorker(Thread):
    """Consume plaintext jobs, then produce encrypted envelopes."""

    def __init__(self, plaintext_queue: Queue, ciphertext_queue: Queue) -> None:
        super().__init__(daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue

    def run(self) -> None:
        while True:
            job = self.plaintext_queue.get()
            try:
                if job is None:
                    self.ciphertext_queue.put(None)
                    return

                try:
                    envelope = self._process_job(job)
                    self.ciphertext_queue.put(envelope)
                except Exception as exc:
                    self.ciphertext_queue.put(
                        WorkerError(
                            error_type=type(exc).__name__,
                            message=str(exc),
                            traceback_text=traceback.format_exc(),
                        )
                    )
            finally:
                self.plaintext_queue.task_done()

    def _process_job(self, job: EncryptionRequest) -> EncryptedEnvelope:
        sender_bytes = job.sender.encode("utf-8")
        password_bytes = job.password.encode("utf-8")
        message_bytes = job.message.encode("utf-8")
        hash_hex = sha256_hexdigest(message_bytes)
        session_key = KeyManager.generate_session_key()

        encrypted_sender = encrypt_bytes(sender_bytes, session_key)
        encrypted_password = encrypt_bytes(password_bytes, session_key)
        encrypted_message = encrypt_bytes(message_bytes, session_key)
        encrypted_hash = encrypt_bytes(hash_hex.encode("utf-8"), session_key)
        encrypted_session_key = wrap_session_key(session_key, job.recipient_public_key_pem)

        return EncryptedEnvelope(
            encrypted_session_key=encrypted_session_key,
            encrypted_sender=encrypted_sender,
            encrypted_password=encrypted_password,
            encrypted_message=encrypted_message,
            encrypted_hash=encrypted_hash,
            hash_hex=hash_hex,
        )


def decrypt_envelope(
    envelope: EncryptedEnvelope,
    recipient_private_key_pem: bytes,
) -> DecryptedEnvelope:
    """Open a secure envelope and verify its integrity."""
    session_key = unwrap_session_key(
        envelope.encrypted_session_key,
        recipient_private_key_pem,
    )
    sender = decrypt_bytes(envelope.encrypted_sender, session_key).decode("utf-8")
    password = decrypt_bytes(envelope.encrypted_password, session_key).decode("utf-8")
    message_bytes = decrypt_bytes(envelope.encrypted_message, session_key)
    decrypted_hash = decrypt_bytes(envelope.encrypted_hash, session_key).decode("utf-8")
    recalculated_hash = sha256_hexdigest(message_bytes)

    return DecryptedEnvelope(
        sender=sender,
        password=password,
        message=message_bytes.decode("utf-8"),
        hash_hex=decrypted_hash,
        integrity_verified=(decrypted_hash == recalculated_hash == envelope.hash_hex),
    )
