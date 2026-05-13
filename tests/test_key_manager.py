import shutil
from pathlib import Path

from core.key_manager import KeyManager


def test_save_and_load_rsa_keypair() -> None:
    """Key manager saves and reloads the same RSA key pair from disk."""
    key_pair = KeyManager.generate_rsa_keypair()
    temp_dir = Path("tests") / "_tmp_keys"
    temp_dir.mkdir(exist_ok=True)

    try:
        private_path = temp_dir / "private.pem"
        public_path = temp_dir / "public.pem"
        KeyManager.save_rsa_keypair(key_pair, private_path, public_path)

        assert KeyManager.load_private_key(private_path) == key_pair.private_key_pem
        assert KeyManager.load_public_key(public_path) == key_pair.public_key_pem
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
