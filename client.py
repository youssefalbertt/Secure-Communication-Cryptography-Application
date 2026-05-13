"""Localhost client demo for the Secure Communication Suite."""

from __future__ import annotations

import argparse
import hashlib
import socket
import threading
from pathlib import Path

from app.gui import ConnectionDashboard
from app.main import SecureCommunicationSuite
from app.transport import (
    SecureMessagePacket,
    login_message,
    packet_to_message,
    receive_json,
    send_json,
)

HOST = "127.0.0.1"
PORT = 5000
SESSION_LOGIN_MARKER = "__SESSION_LOGIN__"
TRUSTED_SERVER_PUBLIC_KEY = Path("keys") / "server_public.pem"


def public_key_fingerprint(key_pem: bytes) -> str:
    # Used only for logging; it gives a short identity hint for the verified key.
    return hashlib.sha256(key_pem).hexdigest()


def load_trusted_server_public_key(path: str | Path = TRUSTED_SERVER_PUBLIC_KEY) -> bytes:
    # This is the "pinned" public key the client already trusts before connecting.
    trusted_path = Path(path)
    if not trusted_path.exists():
        raise FileNotFoundError(f"Trusted server public key file not found: {trusted_path}")
    return trusted_path.read_bytes()


class ClientSession:
    # This object owns everything related to one live client session:
    # the socket, the verified server key, and the logged-in username.
    def __init__(
        self,
        host: str,
        port: int,
        dashboard: ConnectionDashboard,
        trusted_server_key_path: str | Path = TRUSTED_SERVER_PUBLIC_KEY,
    ) -> None:
        self.host = host
        self.port = port
        self.dashboard = dashboard
        self.trusted_server_key_path = Path(trusted_server_key_path)
        # The suite handles the crypto workflow and its background worker thread.
        self.suite = SecureCommunicationSuite()
        self.client_socket: socket.socket | None = None
        self.public_key: bytes | None = None
        self.username: str | None = None
        self.lock = threading.Lock()

    def login(self, username: str, password: str) -> None:
        if not username:
            self.dashboard.set_status("Input error")
            self.dashboard.log("Error: Username cannot be empty.")
            return
        if not password:
            self.dashboard.set_status("Input error")
            self.dashboard.log("Error: Password cannot be empty.")
            return

        with self.lock:
            if self.client_socket is not None:
                self.dashboard.set_status("Session active")
                self.dashboard.log("Already logged in. Logout before opening a new session.")
                return

            self.dashboard.set_login_enabled(False)
            self.dashboard.set_status(f"Connecting to {self.host}:{self.port}")
            self.dashboard.log("Client started.")

            try:
                # Step 1: open the TCP connection to the server.
                client_socket = socket.create_connection((self.host, self.port), timeout=10)

                # Step 2: the server immediately sends its identity packet with its RSA public key.
                hello_message = receive_json(client_socket)
                if hello_message.get("type") != "server_hello":
                    raise ValueError("Server did not provide a public key.")

                # The key arrives as text in JSON, so we convert it back to bytes.
                public_key = hello_message["public_key"].encode("utf-8")
                server_identity = hello_message.get("identity", "server")

                # Step 3: compare the received key against the pinned local trusted key.
                # If they do not match, the client refuses to trust this server.
                trusted_public_key = load_trusted_server_public_key(self.trusted_server_key_path)
                if public_key != trusted_public_key:
                    raise ValueError("Server public key verification failed.")

                self.dashboard.log(f"Received public key from {server_identity}.")
                self.dashboard.log(
                    "Verified server public key fingerprint: "
                    f"{public_key_fingerprint(public_key)[:16]}..."
                )

                # Step 4: build an encrypted login request.
                # The username and password are packed into an encrypted envelope
                # using the server's public key so the server can safely decrypt them.
                login_envelope = self.suite.submit_message(
                    username=username,
                    password=password,
                    message=SESSION_LOGIN_MARKER,
                    recipient_public_key_pem=public_key,
                )

                # Step 5: send the encrypted login payload and wait for the server's answer.
                send_json(client_socket, login_message(login_envelope))
                login_result = receive_json(client_socket)
                if login_result.get("type") != "session_login_result":
                    raise ValueError("Server did not return a login result.")
                if not login_result.get("authenticated"):
                    raise ValueError(login_result.get("error", "Login failed."))

                # Step 6: if login worked, store all session state for later messages.
                self.client_socket = client_socket
                self.public_key = public_key
                self.username = login_result["username"]
                self.dashboard.log(f"Session opened for {self.username}.")
                self.dashboard.set_status(f"Logged in as {self.username}")
                self.dashboard.set_send_enabled(True)
                self.dashboard.set_logout_enabled(True)
            except Exception as exc:
                self.dashboard.set_status("Client error")
                self.dashboard.log(f"Error: {type(exc).__name__}: {exc}")
                # If login failed after the socket was created, close that temporary connection.
                if 'client_socket' in locals():
                    client_socket.close()
                self.dashboard.set_login_enabled(True)

    def send_message(self, message: str) -> None:
        # A secure message can only be sent after the login step created a session.
        if not message:
            self.dashboard.set_status("Input error")
            self.dashboard.log("Error: Message cannot be empty.")
            return

        with self.lock:
            if self.client_socket is None or self.public_key is None or self.username is None:
                self.dashboard.set_status("Session required")
                self.dashboard.log("Error: Login before sending messages.")
                return

            try:
                # Step 1: encrypt the plaintext message for the already-verified server.
                envelope = self.suite.submit_session_message(
                    username=self.username,
                    message=message,
                    recipient_public_key_pem=self.public_key,
                )

                # Step 2: wrap the encrypted envelope in a transport packet and send it.
                packet = SecureMessagePacket(sender=self.username, envelope=envelope)
                send_json(self.client_socket, packet_to_message(packet))
                self.dashboard.log("Secure message sent to server.")
                self.dashboard.log(f"Original message: {message}")
                self.dashboard.log(f"Local SHA-256: {envelope.hash_hex}")

                # Step 3: wait for the server's receipt after it decrypts and verifies the message.
                receipt = receive_json(self.client_socket)
                if receipt.get("type") != "delivery_receipt":
                    raise ValueError("Server did not send a delivery receipt.")
                if "error" in receipt:
                    raise ValueError(receipt["error"])

                self.dashboard.log("Server receipt received.")
                self.dashboard.log(f"Server decrypted message: {receipt['message']}")
                self.dashboard.log(f"Integrity verified: {receipt['integrity_verified']}")
                self.dashboard.set_status("Message delivered")
                self.dashboard.clear_message()
            except Exception as exc:
                self.dashboard.set_status("Client error")
                self.dashboard.log(f"Error: {type(exc).__name__}: {exc}")
                # A broken send path usually means the session is no longer safe to reuse.
                self._close_socket()
                self.dashboard.set_send_enabled(False)
                self.dashboard.set_logout_enabled(False)
                self.dashboard.set_login_enabled(True)

    def logout(self) -> None:
        # Logout is explicit in this protocol: the client asks the server to close the session.
        with self.lock:
            if self.client_socket is None:
                self.dashboard.set_status("Idle")
                self.dashboard.log("No active session to logout.")
                self.dashboard.set_login_enabled(True)
                self.dashboard.set_send_enabled(False)
                self.dashboard.set_logout_enabled(False)
                return

            try:
                send_json(self.client_socket, {"type": "logout"})
                # The client expects a final acknowledgment so both sides agree the session ended.
                response = receive_json(self.client_socket)
                if response.get("type") != "logout_ack":
                    raise ValueError("Server did not acknowledge logout.")
                self.dashboard.log(f"Session closed for {self.username}.")
                self.dashboard.set_status("Logged out")
            except Exception as exc:
                self.dashboard.set_status("Client error")
                self.dashboard.log(f"Error: {type(exc).__name__}: {exc}")
            finally:
                self._close_socket()
                self.dashboard.set_login_enabled(True)
                self.dashboard.set_send_enabled(False)
                self.dashboard.set_logout_enabled(False)

    def shutdown(self) -> None:
        # Full cleanup used when the program exits.
        with self.lock:
            self._close_socket()
            self.suite.shutdown()

    def _close_socket(self) -> None:
        # Reset all session-related state together so the next login starts clean.
        if self.client_socket is not None:
            try:
                self.client_socket.close()
            finally:
                self.client_socket = None
                self.public_key = None
                self.username = None


def run_client(
    host: str,
    port: int,
    username: str,
    password: str,
    message: str,
    dashboard: ConnectionDashboard,
    trusted_server_key_path: str | Path = TRUSTED_SERVER_PUBLIC_KEY,
) -> None:
    # Small helper used mainly by tests to perform one complete client run.
    session = ClientSession(host, port, dashboard, trusted_server_key_path)
    try:
        session.login(username, password)
        if session.client_socket is not None:
            session.send_message(message)
            session.logout()
    finally:
        session.shutdown()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure Communication Suite client.")
    parser.add_argument("--host", default=HOST, help="Server host.")
    parser.add_argument("--port", type=int, default=PORT, help="Server TCP port.")
    parser.add_argument("--username", default="alice", help="Sender username.")
    parser.add_argument("--password", default="secret", help="Sender password.")
    parser.add_argument(
        "--message",
        default="Hello from the Secure Communication Suite client.",
        help="Plaintext message to send.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    session: ClientSession

    def start_login(username: str, password: str) -> None:
        # Network and crypto work run in background threads so the Tkinter window stays responsive.
        threading.Thread(
            target=session.login,
            args=(username, password),
            daemon=True,
        ).start()

    def start_send(_username: str, _password: str, message: str) -> None:
        threading.Thread(
            target=session.send_message,
            args=(message,),
            daemon=True,
        ).start()

    def start_logout() -> None:
        threading.Thread(
            target=session.logout,
            daemon=True,
        ).start()

    dashboard = ConnectionDashboard(
        title="Secure Communication Suite - Client",
        local_label="Client",
        remote_label="Server",
        login_callback=start_login,
        send_callback=start_send,
        logout_callback=start_logout,
        default_username=args.username,
        default_password=args.password,
        default_message=args.message,
    )
    # The dashboard is created first so the session methods can write logs and status updates into it.
    session = ClientSession(args.host, args.port, dashboard)

    dashboard.log("Login once with your username and password, then send messages in the open session.")
    dashboard.log(f"Target server: {args.host}:{args.port}")
    try:
        dashboard.run()
    finally:
        session.shutdown()


if __name__ == "__main__":
    main()
