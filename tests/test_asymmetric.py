from modules.asymmetric import generate_rsa_keypair, unwrap_session_key, wrap_session_key
from modules.symmetric import generate_aes_key


def test_rsa_wrap_and_unwrap_session_key() -> None:
    """RSA wraps an AES session key and restores the exact same key on unwrap."""
    key_pair = generate_rsa_keypair()
    session_key = generate_aes_key()

    wrapped_key = wrap_session_key(session_key, key_pair.public_key_pem)
    unwrapped_key = unwrap_session_key(wrapped_key, key_pair.private_key_pem)

    assert session_key == unwrapped_key
