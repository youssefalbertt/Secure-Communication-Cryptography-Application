from app.transport import (
    SecureMessagePacket,
    envelope_from_dict,
    envelope_to_dict,
    packet_from_message,
    packet_to_message,
)
from app.worker import EncryptedEnvelope
from modules.symmetric import AESCiphertext


def test_envelope_round_trip() -> None:
    """Encrypted envelope serialization round-trip preserves every field."""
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
    assert decoded == envelope


def test_packet_round_trip() -> None:
    """Secure message packet serialization round-trip preserves packet contents."""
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
    assert decoded == packet
