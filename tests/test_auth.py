import shutil
from pathlib import Path

from core.auth import AuthService


def test_authenticates_user_from_hashed_text_file() -> None:
    """Authentication succeeds for valid credentials and fails for wrong ones."""
    temp_dir = Path("tests") / "_tmp_auth"
    temp_dir.mkdir(exist_ok=True)
    users_file = temp_dir / "users_authenticate.txt"

    try:
        auth = AuthService(users_file)
        auth.register_user("alice", "secret", overwrite=True)

        assert auth.authenticate("alice", "secret") is True
        assert auth.authenticate("alice", "wrong") is False
        assert auth.authenticate("unknown", "secret") is False
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_register_user_persists_to_text_file() -> None:
    """Registering a user stores a hashed record instead of plain text."""
    temp_dir = Path("tests") / "_tmp_auth"
    temp_dir.mkdir(exist_ok=True)
    users_file = temp_dir / "users_register.txt"

    try:
        auth = AuthService(users_file)
        auth.register_user("charlie", "p@ssw0rd")

        assert auth.authenticate("charlie", "p@ssw0rd") is True
        file_contents = users_file.read_text(encoding="utf-8")
        user_line = file_contents.strip().splitlines()[1]
        assert "charlie:" in file_contents
        assert "charlie:p@ssw0rd" not in file_contents
        assert len(user_line.split(":")) == 3
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_migrates_plaintext_file_to_hashed_format() -> None:
    """Legacy plaintext user files are migrated to the hashed format automatically."""
    temp_dir = Path("tests") / "_tmp_auth"
    temp_dir.mkdir(exist_ok=True)
    users_file = temp_dir / "users_migrate.txt"
    users_file.write_text("# username:password\nalice:secret\n", encoding="utf-8")

    try:
        auth = AuthService(users_file)
        assert auth.authenticate("alice", "secret") is True

        migrated_contents = users_file.read_text(encoding="utf-8")
        assert "alice:secret" not in migrated_contents
        assert len(migrated_contents.strip().splitlines()[1].split(":")) == 3
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
