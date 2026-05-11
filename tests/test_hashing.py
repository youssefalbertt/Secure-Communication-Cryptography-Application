from unittest import TestCase

from modules.hashing import sha256_hexdigest, verify_sha256


class HashingTests(TestCase):
    def test_sha256_integrity_verification(self) -> None:
        message = b"integrity protected"
        digest = sha256_hexdigest(message)
        self.assertTrue(verify_sha256(message, digest))
