import socket
import threading
import time
from pathlib import Path
from unittest import TestCase

from app.main import SecureCommunicationSuite
from app.transport import (
    SecureMessagePacket,
    login_message,
    packet_to_message,
    receive_json,
    send_json,
)
from client import run_client
from server import SESSION_LOGIN_MARKER, serve
from modules.asymmetric import generate_rsa_keypair


class _DashboardStub:
    def __init__(self) -> None:
        self.statuses: list[str] = []
        self.logs: list[str] = []
        self.send_states: list[bool] = []

    def set_status(self, text: str) -> None:
        self.statuses.append(text)

    def log(self, message: str) -> None:
        self.logs.append(message)

    def set_send_enabled(self, enabled: bool) -> None:
        self.send_states.append(enabled)

    def set_login_enabled(self, enabled: bool) -> None:
        self.send_states.append(enabled)

    def set_logout_enabled(self, enabled: bool) -> None:
        self.send_states.append(enabled)

    def clear_message(self) -> None:
        return


class NetworkDemoTests(TestCase):
    def test_client_and_server_exchange_secure_message(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            host, port = probe.getsockname()

        server_dashboard = _DashboardStub()
        client_dashboard = _DashboardStub()

        server_thread = threading.Thread(
            target=serve,
            args=(host, port, server_dashboard, 1),
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.5)

        run_client(
            host=host,
            port=port,
            username="alice",
            password="secret",
            message="network test message",
            dashboard=client_dashboard,
        )

        server_thread.join(timeout=5)

        self.assertIn("Message delivered", client_dashboard.statuses)
        self.assertTrue(
            any("Integrity verified: True" in message for message in server_dashboard.logs)
        )
        self.assertTrue(
            any("Server decrypted message: network test message" in message for message in client_dashboard.logs)
        )

    def test_server_ignores_spoofed_packet_sender_and_uses_authenticated_sender(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            host, port = probe.getsockname()

        server_dashboard = _DashboardStub()
        client_dashboard = _DashboardStub()

        server_thread = threading.Thread(
            target=serve,
            args=(host, port, server_dashboard, 1),
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.5)

        suite = SecureCommunicationSuite()
        try:
            with socket.create_connection((host, port), timeout=10) as client_socket:
                hello_message = receive_json(client_socket)
                public_key = hello_message["public_key"].encode("utf-8")

                login_envelope = suite.submit_message(
                    username="alice",
                    password="secret",
                    message=SESSION_LOGIN_MARKER,
                    recipient_public_key_pem=public_key,
                )
                send_json(client_socket, login_message(login_envelope))
                login_result = receive_json(client_socket)
                self.assertTrue(login_result["authenticated"])

                envelope = suite.submit_session_message(
                    username="alice",
                    message="network test message",
                    recipient_public_key_pem=public_key,
                )
                spoofed_packet = SecureMessagePacket(sender="mallory", envelope=envelope)
                send_json(client_socket, packet_to_message(spoofed_packet))
                receipt = receive_json(client_socket)
                self.assertEqual(receipt["type"], "delivery_receipt")
                self.assertTrue(receipt["integrity_verified"])
                send_json(client_socket, {"type": "logout"})
                self.assertEqual(receive_json(client_socket)["type"], "logout_ack")
        finally:
            suite.shutdown()

        server_thread.join(timeout=5)

        self.assertTrue(
            any("Received secure message from alice." in message for message in server_dashboard.logs)
        )
        self.assertTrue(
            all("mallory" not in message for message in server_dashboard.logs)
        )

    def test_client_rejects_untrusted_server_public_key(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            host, port = probe.getsockname()

        server_dashboard = _DashboardStub()
        client_dashboard = _DashboardStub()

        server_thread = threading.Thread(
            target=serve,
            args=(host, port, server_dashboard, 1),
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.5)

        fake_key_path = Path("tests") / "_tmp_fake_server_public.pem"
        fake_key_path.unlink(missing_ok=True)
        try:
            fake_key_path.write_bytes(generate_rsa_keypair().public_key_pem)

            run_client(
                host=host,
                port=port,
                username="alice",
                password="secret",
                message="network test message",
                dashboard=client_dashboard,
                trusted_server_key_path=fake_key_path,
            )
        finally:
            fake_key_path.unlink(missing_ok=True)

        server_thread.join(timeout=5)

        self.assertIn("Client error", client_dashboard.statuses)
        self.assertTrue(
            any("Server public key verification failed." in message for message in client_dashboard.logs)
        )
