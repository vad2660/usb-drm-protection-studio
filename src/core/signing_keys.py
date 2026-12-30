import base64
import os
from pathlib import Path

import win32crypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from src.core import trust_store

KEY_MAGIC = b"USB-SHIELD-DPAPI-V1\x00"


def private_key_path(purpose: str = "license") -> Path:
    if purpose not in {"license", "release"}:
        raise ValueError("purpose must be 'license' or 'release'")
    override = os.environ.get("USB_SHIELD_SIGNING_KEY")
    if override:
        base_path = Path(override).expanduser().resolve()
        return base_path if purpose == "license" else base_path.with_name(
            f"{base_path.stem}_release{base_path.suffix}"
        )
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise RuntimeError("LOCALAPPDATA is not set; cannot locate the signing key")
    return Path(local_app_data) / "USBShield" / f"signing_key_{purpose}.dpapi"


def load_private_key(purpose: str = "license") -> Ed25519PrivateKey:
    key_path = private_key_path(purpose)
    try:
        encrypted_key = key_path.read_bytes()
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Signing key not found at {key_path}. Run "
            "'py -m src.generator.signing_key_tool' first."
        ) from exc
    if not encrypted_key.startswith(KEY_MAGIC):
        raise ValueError(f"Invalid signing-key file: {key_path}")
    _, private_key_bytes = win32crypt.CryptUnprotectData(
        encrypted_key[len(KEY_MAGIC) :], None, None, None, 0
    )
    return serialization.load_pem_private_key(private_key_bytes, password=None)


def load_public_key(purpose: str = "license") -> Ed25519PublicKey:
    return load_private_key(purpose).public_key()


def protect_private_key(private_key_bytes: bytes) -> bytes:
    encrypted_key = win32crypt.CryptProtectData(
        private_key_bytes, "USB Shield signing key", None, None, None, 0
    )
    return KEY_MAGIC + encrypted_key


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _initialize_key(purpose: str, configured_key: str) -> tuple[Path, str]:
    key_path = private_key_path(purpose)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        private_key = load_private_key(purpose)
    else:
        if configured_key:
            raise FileNotFoundError(
                f"The private key matching the configured {purpose} trust anchor "
                f"is not available at {key_path}."
            )
        private_key = Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        try:
            with key_path.open("xb") as key_file:
                key_file.write(protect_private_key(private_pem))
        except FileExistsError:
            private_key = load_private_key(purpose)

    public_key_b64 = base64.b64encode(public_key_bytes(private_key)).decode("ascii")
    if configured_key and configured_key != public_key_b64:
        raise RuntimeError(
            f"The {purpose} signing key does not match src/core/trust_store.py."
        )
    return key_path, public_key_b64


def initialize_signing_keys() -> tuple[Path, Path]:
    license_path, license_public_key = _initialize_key(
        "license", trust_store.LICENSE_PUBLIC_KEY_B64
    )
    release_path, release_public_key = _initialize_key(
        "release", trust_store.RELEASE_PUBLIC_KEY_B64
    )
    trust_file = Path(trust_store.__file__)
    trust_file.write_text(
        '"""Generated developer trust anchors. Do not replace them with private keys."""\n\n'
        f'LICENSE_PUBLIC_KEY_B64 = "{license_public_key}"\n'
        f'RELEASE_PUBLIC_KEY_B64 = "{release_public_key}"\n',
        encoding="utf-8",
    )
    return license_path, release_path
