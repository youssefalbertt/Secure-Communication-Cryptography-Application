from modules.symmetric import decrypt_text, encrypt_text, generate_aes_key


def test_aes_eax_round_trip() -> None:
    """AES/EAX encryption round-trip returns the original plaintext."""
    key = generate_aes_key()
    payload = encrypt_text("confidential", key)
    plaintext = decrypt_text(payload, key)
    assert plaintext == "confidential"
