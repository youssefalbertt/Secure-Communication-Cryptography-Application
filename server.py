"""Localhost server demo for the Secure Communication Suite."""

from __future__ import annotations

import argparse
import socket
import threading
from pathlib import Path

from app.gui import ConnectionDashboard
from app.main import AuthenticationError, SecureCommunicationSuite
from app.transport import login_envelope_from_message, packet_from_message, receive_json, send_json
from core.key_manager import KeyManager

HOST = "127.0.0.1"
PORT = 5000
KEYS_DIR = Path("keys")
SERVER_IDENTITY = "server"
SESSION_LOGIN_MARKER = "__SESSION_LOGIN__"


def ensure_server_keys() -> tuple[bytes, bytes]:
    private_path = KEYS_DIR / f"{SERVER_IDENTITY}_private.pem"
    public_path = KEYS_DIR / f"{SERVER_IDENTITY}_public.pem"

    if not private_path.exists() or not public_path.exists():
        key_pair = KeyManager.generate_rsa_keypair()
        KeyManager.save_rsa_keypair(key_pair, private_path, public_path)

    return (
        KeyManager.load_private_key(private_path),
        KeyManager.load_public_key(public_path),
    )


def serve(
    host: str,
    port: int,
    dashboard: ConnectionDashboard,
    max_clients: int | None = None,
) -> None:
    private_key, public_key = ensure_server_keys()
    suite = SecureCommunicationSuite()
    dashboard.set_status(f"Listening on {host}:{port}")
    dashboard.log("Server keys loaded.")
    handled_clients = 0

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind((host, port))
            server_socket.listen(1)
            dashboard.log("Waiting for client connection...")

            while True:
                client_socket, client_address = server_socket.accept()
                dashboard.set_status(f"Connected to {client_address[0]}:{client_address[1]}")
                dashboard.log(f"Client connected from {client_address[0]}:{client_address[1]}")

                with client_socket:
                    send_json(
                        client_socket,
                        {
                            "type": "server_hello",
                            "identity": SERVER_IDENTITY,
                            "public_key": public_key.decode("utf-8"),
                        },
                    )
                    dashboard.log("Sent server public key to client.")
                    authenticated_user: str | None = None

                    while True:
                        try:
                            payload = receive_json(client_socket)
                        except ConnectionError:
                            dashboard.log("Client disconnected.")
                            break

                        message_type = payload.get("type")
                        if message_type == "session_login":
                            login_envelope = login_envelope_from_message(payload)
                            try:
                                opened = suite.receive_authenticated_message(
                                    login_envelope,
                                    private_key,
                                )
                            except AuthenticationError as exc:
                                dashboard.log("Rejected login: invalid client credentials.")
                                send_json(
                                    client_socket,
                                    {
                                        "type": "session_login_result",
                                        "authenticated": False,
                                        "error": str(exc),
                                    },
                                )
                                continue

                            if opened.message != SESSION_LOGIN_MARKER:
                                send_json(
                                    client_socket,
                                    {
                                        "type": "session_login_result",
                                        "authenticated": False,
                                        "error": "Invalid login payload.",
                                    },
                                )
                                continue

                            authenticated_user = opened.sender
                            dashboard.log(f"Session opened for {authenticated_user}.")
                            dashboard.set_status(f"Authenticated session: {authenticated_user}")
                            send_json(
                                client_socket,
                                {
                                    "type": "session_login_result",
                                    "authenticated": True,
                                    "username": authenticated_user,
                                },
                            )
                            continue

                        if message_type == "logout":
                            dashboard.log(
                                f"Session closed for {authenticated_user or 'unauthenticated client'}."
                            )
                            send_json(client_socket, {"type": "logout_ack"})
                            break

                        if message_type != "secure_message":
                            raise ValueError("Unexpected payload type received from client.")

                        if authenticated_user is None:
                            send_json(
                                client_socket,
                                {
                                    "type": "delivery_receipt",
                                    "integrity_verified": False,
                                    "error": "Login required before sending messages.",
                                },
                            )
                            continue

                        packet = packet_from_message(payload)
                        opened = suite.receive_message(packet.envelope, private_key)
                        if opened.sender != authenticated_user:
                            dashboard.log(
                                f"Rejected secure message: session sender mismatch for {authenticated_user}."
                            )
                            send_json(
                                client_socket,
                                {
                                    "type": "delivery_receipt",
                                    "integrity_verified": False,
                                    "error": "Session sender mismatch.",
                                },
                            )
                            continue

                        dashboard.log(f"Received secure message from {opened.sender}.")
                        dashboard.log(f"Decrypted message: {opened.message}")
                        dashboard.log(f"SHA-256: {opened.hash_hex}")
                        dashboard.log(f"Integrity verified: {opened.integrity_verified}")

                        send_json(
                            client_socket,
                            {
                                "type": "delivery_receipt",
                                "integrity_verified": opened.integrity_verified,
                                "hash_hex": opened.hash_hex,
                                "message": opened.message,
                            },
                        )
                        dashboard.log("Delivery receipt sent to client.")
                        dashboard.set_status(f"Last message received from {opened.sender}")

                    handled_clients += 1
                    if max_clients is not None and handled_clients >= max_clients:
                        dashboard.log("Max client limit reached. Shutting down test server.")
                        return
    except Exception as exc:
        dashboard.set_status("Server error")
        dashboard.log(f"Error: {type(exc).__name__}: {exc}")
    finally:
        suite.shutdown()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure Communication Suite server.")
    parser.add_argument("--host", default=HOST, help="Host interface to bind.")
    parser.add_argument("--port", type=int, default=PORT, help="TCP port to bind.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    dashboard = ConnectionDashboard(
        title="Secure Communication Suite - Server",
        local_label="Server",
        remote_label="Client",
    )
    threading.Thread(
        target=serve,
        args=(args.host, args.port, dashboard),
        daemon=True,
    ).start()
    dashboard.run()


if __name__ == "__main__":
    main()
