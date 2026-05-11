"""Command-line interface for the Secure Communication Suite."""

from __future__ import annotations

import base64
from pathlib import Path

import typer

from app.main import (
    AuthenticationError,
    EncryptionPipelineError,
    SecureCommunicationSuite,
)
from core.auth import AuthService
from core.key_manager import KeyManager

KEYS_DIR = Path("keys")
app = typer.Typer(
    help="Secure Communication Suite CLI for RSA key management and encrypted message demos."
)


def _format_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _validate_non_empty(value: str, field_name: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError(f"{field_name} cannot be empty.")
    return value


def _handle_cli_error(exc: Exception) -> None:
    if isinstance(exc, FileNotFoundError):
        typer.secho(f"Key error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    if isinstance(exc, (AuthenticationError, EncryptionPipelineError, ValueError)):
        typer.secho(f"Application error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    typer.secho(
        f"Unexpected error: {type(exc).__name__}: {exc}",
        fg=typer.colors.RED,
        err=True,
    )
    raise typer.Exit(code=1)


@app.command("generate-keys")
def generate_keys(
    identity: str = typer.Argument(..., help="Identity name used in the key filenames."),
) -> None:
    """Generate and save a new RSA key pair."""
    identity = _validate_non_empty(identity, "Identity")
    key_pair = KeyManager.generate_rsa_keypair()
    private_path, public_path = KeyManager.save_rsa_keypair(
        key_pair,
        KEYS_DIR / f"{identity}_private.pem",
        KEYS_DIR / f"{identity}_public.pem",
    )
    typer.echo(f"Private key saved to: {private_path}")
    typer.echo(f"Public key saved to: {public_path}")


@app.command("register-user")
def register_user(
    username: str = typer.Option(..., prompt=True, help="Username to store in the auth file."),
    password: str = typer.Option(
        ...,
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Password to store in the auth file.",
    ),
) -> None:
    """Register a user in the file-backed authentication store."""
    username = _validate_non_empty(username, "Username")
    password = _validate_non_empty(password, "Password")

    try:
        AuthService().register_user(username, password)
        typer.echo(f"User registered: {username}")
    except Exception as exc:
        _handle_cli_error(exc)


@app.command("send-message")
def send_message(
    sender: str = typer.Option(..., prompt=True, help="Sender username."),
    password: str = typer.Option(
        ...,
        prompt=True,
        hide_input=True,
        help="Sender password for placeholder authentication.",
    ),
    recipient: str = typer.Option(..., prompt=True, help="Recipient identity name."),
    message: str = typer.Option(..., prompt=True, help="Plaintext message to encrypt."),
) -> None:
    """Encrypt a message, wrap the session key, then decrypt for demo output."""
    sender = _validate_non_empty(sender, "Sender username")
    password = _validate_non_empty(password, "Sender password")
    recipient = _validate_non_empty(recipient, "Recipient identity name")
    message = _validate_non_empty(message, "Message")

    try:
        public_key = KeyManager.load_public_key(KEYS_DIR / f"{recipient}_public.pem")
        private_key = KeyManager.load_private_key(KEYS_DIR / f"{recipient}_private.pem")

        suite = SecureCommunicationSuite()
        try:
            envelope = suite.submit_message(sender, password, message, public_key)
            opened = suite.receive_message(envelope, private_key)
        finally:
            suite.shutdown()

        typer.echo("Encrypted Output")
        typer.echo(f"Wrapped AES key: {_format_base64(envelope.encrypted_session_key)}")
        typer.echo(f"Ciphertext: {_format_base64(envelope.encrypted_message.ciphertext)}")
        typer.echo(f"Nonce: {_format_base64(envelope.encrypted_message.nonce)}")
        typer.echo(f"Tag: {_format_base64(envelope.encrypted_message.tag)}")
        typer.echo(f"Encrypted hash: {_format_base64(envelope.encrypted_hash.ciphertext)}")

        typer.echo("")
        typer.echo("Decrypted Output")
        typer.echo(f"Message: {opened.message}")
        typer.echo(f"SHA-256: {opened.hash_hex}")
        typer.echo(f"Integrity verified: {opened.integrity_verified}")
    except Exception as exc:
        _handle_cli_error(exc)


@app.command("demo")
def demo() -> None:
    """Run an interactive demo: generate keys if needed, then send a message."""
    try:
        recipient = _validate_non_empty(
            typer.prompt("Recipient identity name"),
            "Recipient identity name",
        )
        public_key_path = KEYS_DIR / f"{recipient}_public.pem"
        private_key_path = KEYS_DIR / f"{recipient}_private.pem"

        if not public_key_path.exists() or not private_key_path.exists():
            typer.echo("Recipient keys not found. Generating a new RSA key pair first.")
            generate_keys(recipient)

        send_message()
    except Exception as exc:
        _handle_cli_error(exc)


if __name__ == "__main__":
    app()
