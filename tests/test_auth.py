from pathlib import Path
from unittest import TestCase

from core.auth import AuthService


class AuthServiceTests(TestCase):
    def test_authenticates_user_from_hashed_text_file(self) -> None:
        users_file = Path("tests") / "_tmp_users_authenticate.txt"
        try:
            auth = AuthService(users_file)
            auth.register_user("alice", "secret", overwrite=True)
            self.assertTrue(auth.authenticate("alice", "secret"))
            self.assertFalse(auth.authenticate("alice", "wrong"))
            self.assertFalse(auth.authenticate("unknown", "secret"))
        finally:
            users_file.unlink(missing_ok=True)

    def test_register_user_persists_to_text_file(self) -> None:
        users_file = Path("tests") / "_tmp_users_register.txt"
        users_file.unlink(missing_ok=True)

        try:
            auth = AuthService(users_file)
            auth.register_user("charlie", "p@ssw0rd")

            self.assertTrue(auth.authenticate("charlie", "p@ssw0rd"))
            file_contents = users_file.read_text(encoding="utf-8")
            user_line = file_contents.strip().splitlines()[1]
            self.assertIn("charlie:", file_contents)
            self.assertNotIn("charlie:p@ssw0rd", file_contents)
            self.assertEqual(len(user_line.split(":")), 3)
        finally:
            users_file.unlink(missing_ok=True)

    def test_migrates_plaintext_file_to_hashed_format(self) -> None:
        users_file = Path("tests") / "_tmp_users_migrate.txt"
        users_file.write_text("# username:password\nalice:secret\n", encoding="utf-8")

        try:
            auth = AuthService(users_file)
            self.assertTrue(auth.authenticate("alice", "secret"))

            migrated_contents = users_file.read_text(encoding="utf-8")
            self.assertNotIn("alice:secret", migrated_contents)
            self.assertEqual(len(migrated_contents.strip().splitlines()[1].split(":")), 3)
        finally:
            users_file.unlink(missing_ok=True)
