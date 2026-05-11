"""Socket transport helpers and payload serialization."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from socket import socket

from app.worker import EncryptedEnvelope
from modules.symmetric import AESCiphertext


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def send_json(sock: socket, payload: dict) -> None:
    message = json.dumps(payload).encode("utf-8") + b"\n"
    sock.sendall(message)


def receive_json(sock: socket) -> dict:
    chunks = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Connection closed by peer.")
        chunks.extend(chunk)
        if b"\n" in chunk:
            break

    raw_message, _, _ = chunks.partition(b"\n")
    return json.loads(raw_message.decode("utf-8"))


@dataclass(frozen=True)
class SecureMessagePacket:
    sender: str
    envelope: EncryptedEnvelope


def envelope_to_dict(envelope: EncryptedEnvelope) -> dict[str, str]:
    return {
        "encrypted_session_key": _b64encode(envelope.encrypted_session_key),
        "sender_nonce": _b64encode(envelope.encrypted_sender.nonce),
        "sender_ciphertext": _b64encode(envelope.encrypted_sender.ciphertext),
        "sender_tag": _b64encode(envelope.encrypted_sender.tag),
        "password_nonce": _b64encode(envelope.encrypted_password.nonce),
        "password_ciphertext": _b64encode(envelope.encrypted_password.ciphertext),
        "password_tag": _b64encode(envelope.encrypted_password.tag),
        "message_nonce": _b64encode(envelope.encrypted_message.nonce),
        "message_ciphertext": _b64encode(envelope.encrypted_message.ciphertext),
        "message_tag": _b64encode(envelope.encrypted_message.tag),
        "hash_nonce": _b64encode(envelope.encrypted_hash.nonce),
        "hash_ciphertext": _b64encode(envelope.encrypted_hash.ciphertext),
        "hash_tag": _b64encode(envelope.encrypted_hash.tag),
        "hash_hex": envelope.hash_hex,
    }


def envelope_from_dict(payload: dict[str, str]) -> EncryptedEnvelope:
    return EncryptedEnvelope(
        encrypted_session_key=_b64decode(payload["encrypted_session_key"]),
        encrypted_sender=AESCiphertext(
            nonce=_b64decode(payload["sender_nonce"]),
            ciphertext=_b64decode(payload["sender_ciphertext"]),
            tag=_b64decode(payload["sender_tag"]),
        ),
        encrypted_password=AESCiphertext(
            nonce=_b64decode(payload["password_nonce"]),
            ciphertext=_b64decode(payload["password_ciphertext"]),
            tag=_b64decode(payload["password_tag"]),
        ),
        encrypted_message=AESCiphertext(
            nonce=_b64decode(payload["message_nonce"]),
            ciphertext=_b64decode(payload["message_ciphertext"]),
            tag=_b64decode(payload["message_tag"]),
        ),
        encrypted_hash=AESCiphertext(
            nonce=_b64decode(payload["hash_nonce"]),
            ciphertext=_b64decode(payload["hash_ciphertext"]),
            tag=_b64decode(payload["hash_tag"]),
        ),
        hash_hex=payload["hash_hex"],
    )


def packet_to_message(packet: SecureMessagePacket) -> dict:
    return {
        "type": "secure_message",
        "sender": packet.sender,
        "envelope": envelope_to_dict(packet.envelope),
    }


def packet_from_message(payload: dict) -> SecureMessagePacket:
    return SecureMessagePacket(
        sender=payload["sender"],
        envelope=envelope_from_dict(payload["envelope"]),
    )


def login_message(envelope: EncryptedEnvelope) -> dict:
    return {
        "type": "session_login",
        "envelope": envelope_to_dict(envelope),
    }


def login_envelope_from_message(payload: dict) -> EncryptedEnvelope:
    return envelope_from_dict(payload["envelope"])
