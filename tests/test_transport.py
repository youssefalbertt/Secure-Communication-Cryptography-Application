from unittest import TestCase

from app.transport import (
    SecureMessagePacket,
    envelope_from_dict,
    envelope_to_dict,
    packet_from_message,
    packet_to_message,
)
from app.worker import EncryptedEnvelope
from modules.symmetric import AESCiphertext


class TransportTests(TestCase):
    def test_envelope_round_trip(self) -> None:
        envelope = EncryptedEnvelope(
            encrypted_session_key=b"session-key",
            encrypted_sender=AESCiphertext(
                nonce=b"nonce-0",
                ciphertext=b"cipher-0",
                tag=b"tag-0",
            ),
            encrypted_password=AESCiphertext(
                nonce=b"nonce-p",
                ciphertext=b"cipher-p",
                tag=b"tag-p",
            ),
            encrypted_message=AESCiphertext(
                nonce=b"nonce-1",
                ciphertext=b"cipher-1",
                tag=b"tag-1",
            ),
            encrypted_hash=AESCiphertext(
                nonce=b"nonce-2",
                ciphertext=b"cipher-2",
                tag=b"tag-2",
            ),
            hash_hex="abc123",
        )

        decoded = envelope_from_dict(envelope_to_dict(envelope))
        self.assertEqual(decoded, envelope)

    def test_packet_round_trip(self) -> None:
        packet = SecureMessagePacket(
            sender="alice",
            envelope=EncryptedEnvelope(
                encrypted_session_key=b"session-key",
                encrypted_sender=AESCiphertext(
                    nonce=b"nonce-0",
                    ciphertext=b"cipher-0",
                    tag=b"tag-0",
                ),
                encrypted_password=AESCiphertext(
                    nonce=b"nonce-p",
                    ciphertext=b"cipher-p",
                    tag=b"tag-p",
                ),
                encrypted_message=AESCiphertext(
                    nonce=b"nonce-1",
                    ciphertext=b"cipher-1",
                    tag=b"tag-1",
                ),
                encrypted_hash=AESCiphertext(
                    nonce=b"nonce-2",
                    ciphertext=b"cipher-2",
                    tag=b"tag-2",
                ),
                hash_hex="hash-value",
            ),
        )

        decoded = packet_from_message(packet_to_message(packet))
        self.assertEqual(decoded, packet)
