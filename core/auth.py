"""File-backed authentication service."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from pathlib import Path

DEFAULT_USERS_FILE = Path("data") / "users.txt"
DEFAULT_USERS = {
    "alice": "secret",
    "bob": "secret123",
}
HASH_ITERATIONS = 100_000


def _hash_password(password: str, salt: bytes) -> str:
    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        HASH_ITERATIONS,
    )
    return derived_key.hex()


class AuthService:
    """Authenticate users against a simple text file store."""

    def __init__(self, users_file: str | Path = DEFAULT_USERS_FILE) -> None:
        self.users_file = Path(users_file)
        self._ensure_users_file()

    def authenticate(self, username: str, password: str) -> bool:
        username = username.strip()
        password = password.strip()
        if not username or not password:
            return False

        users = self.load_users()
        record = users.get(username)
        if record is None:
            return False

        calculated_hash = _hash_password(password, bytes.fromhex(record["salt"]))
        return hmac.compare_digest(calculated_hash, record["password_hash"])

    def register_user(self, username: str, password: str, overwrite: bool = False) -> None:
        username = username.strip()
        password = password.strip()
        if not username or not password:
            raise ValueError("Username and password cannot be empty.")

        users = self.load_users()
        if username in users and not overwrite:
            raise ValueError(f"User already exists: {username}")

        users[username] = self._build_user_record(password)
        self._write_users(users)

    def load_users(self) -> dict[str, dict[str, str]]:
        self._ensure_users_file()
        users: dict[str, dict[str, str]] = {}
        migrated = False

        for line in self.users_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            parts = [part.strip() for part in line.split(":")]
            if len(parts) == 2:
                username, password = parts
                if username:
                    users[username] = self._build_user_record(password)
                    migrated = True
                continue

            if len(parts) != 3:
                continue

            username, salt_hex, password_hash = parts
            if username:
                users[username] = {
                    "salt": salt_hex,
                    "password_hash": password_hash,
                }

        if migrated:
            self._write_users(users)

        return users

    def _ensure_users_file(self) -> None:
        if self.users_file.exists():
            return

        self.users_file.parent.mkdir(parents=True, exist_ok=True)
        self._write_users(DEFAULT_USERS)

    def _build_user_record(self, password: str) -> dict[str, str]:
        salt = secrets.token_bytes(16)
        return {
            "salt": salt.hex(),
            "password_hash": _hash_password(password, salt),
        }

    def _write_users(self, users: dict[str, str] | dict[str, dict[str, str]]) -> None:
        self.users_file.parent.mkdir(parents=True, exist_ok=True)
        lines = ["# username:salt_hex:password_hash_hex"]
        normalized_users: dict[str, dict[str, str]] = {}
        for username, record in users.items():
            if isinstance(record, dict):
                normalized_users[username] = record
            else:
                normalized_users[username] = self._build_user_record(record)

        for username in sorted(normalized_users):
            record = normalized_users[username]
            lines.append(f"{username}:{record['salt']}:{record['password_hash']}")
        self.users_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
