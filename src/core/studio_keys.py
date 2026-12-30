import base64
import os
from pathlib import Path

import win32crypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEY_MAGIC = b"USB-DRM-STUDIO-KEY-V1\x00"


def _key_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise RuntimeError("LOCALAPPDATA is not set; cannot store Studio signing key.")
    return Path(local_app_data) / "USB DRM Studio" / "studio_signing_key.dpapi"


def load_studio_private_key() -> Ed25519PrivateKey:
    path = _key_path()
    try:
        protected = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        private_key = Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        protected = KEY_MAGIC + win32crypt.CryptProtectData(
            private_pem, "USB DRM Studio local demonstration signing key",
            None, None, None, 0,
        )
        try:
            with path.open("xb") as key_file:
                key_file.write(protected)
        except FileExistsError:
            protected = path.read_bytes()

    if not protected.startswith(KEY_MAGIC):
        raise ValueError(f"Invalid Studio signing key file: {path}")
    _, private_pem = win32crypt.CryptUnprotectData(
        protected[len(KEY_MAGIC):], None, None, None, 0
    )
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Studio signing key is not an Ed25519 private key.")
    return key


def studio_public_key_bytes(
    private_key: Ed25519PrivateKey | None = None,
) -> bytes:
    private_key = private_key or load_studio_private_key()
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_public_key_file(path: Path) -> Ed25519PublicKey:
    encoded = path.read_text(encoding="ascii").strip()
    return Ed25519PublicKey.from_public_bytes(
        base64.b64decode(encoded, validate=True)
    )
