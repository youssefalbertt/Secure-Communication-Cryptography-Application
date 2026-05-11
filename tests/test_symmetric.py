from unittest import TestCase

from modules.symmetric import decrypt_text, encrypt_text, generate_aes_key


class SymmetricTests(TestCase):
    def test_aes_eax_round_trip(self) -> None:
        key = generate_aes_key()
        payload = encrypt_text("confidential", key)
        plaintext = decrypt_text(payload, key)
        self.assertEqual(plaintext, "confidential")
