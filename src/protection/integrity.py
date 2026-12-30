import base64
import hashlib
import hmac
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.core.trust_store import RELEASE_PUBLIC_KEY_B64

MANIFEST_DOMAIN = b"USB-SHIELD-BUILD-MANIFEST-V1\x00"


def _canonical_manifest(file_name: str, sha256: str) -> bytes:
    body = {"file": file_name, "sha256": sha256, "version": 1}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_integrity_manifest(
    executable: Path,
    private_key,
    *,
    manifest_path: Path | None = None,
    file_name: str | None = None,
) -> Path:
    executable = executable.resolve()
    file_name = file_name or executable.name
    digest_builder = hashlib.sha256()
    with executable.open("rb") as executable_file:
        for chunk in iter(lambda: executable_file.read(1024 * 1024), b""):
            digest_builder.update(chunk)
    digest = digest_builder.hexdigest()
    manifest_body = _canonical_manifest(file_name, digest)
    signature = private_key.sign(MANIFEST_DOMAIN + manifest_body)
    manifest_path = manifest_path or executable.with_name(
        executable.name + ".integrity.json"
    )
    manifest_path.write_text(
        json.dumps(
            {
                "file": file_name,
                "sha256": digest,
                "signature": base64.b64encode(signature).decode("ascii"),
                "version": 1,
            },
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return manifest_path


def verify_executable_integrity(
    executable: Path,
    public_key: Ed25519PublicKey | None = None,
    *,
    manifest_path: Path | None = None,
    expected_file_name: str | None = None,
) -> None:
    executable = executable.resolve()
    manifest_path = manifest_path or executable.with_name(
        executable.name + ".integrity.json"
    )
    expected_file_name = expected_file_name or executable.name
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        file_name = manifest["file"]
        expected_digest = manifest["sha256"]
        signature = base64.b64decode(manifest["signature"], validate=True)
        version = manifest["version"]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Build integrity manifest is missing or invalid: {exc}") from exc

    if (
        type(version) is not int
        or version != 1
        or not isinstance(file_name, str)
        or file_name != expected_file_name
        or not isinstance(expected_digest, str)
        or len(expected_digest) != 64
        or not isinstance(signature, bytes)
    ):
        raise RuntimeError("Build integrity manifest does not match this executable")

    digest_builder = hashlib.sha256()
    try:
        with executable.open("rb") as executable_file:
            for chunk in iter(lambda: executable_file.read(1024 * 1024), b""):
                digest_builder.update(chunk)
    except OSError as exc:
        raise RuntimeError(f"Cannot read executable for integrity check: {exc}") from exc
    actual_digest = digest_builder.hexdigest()
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise RuntimeError("Executable integrity check failed")

    if public_key is None:
        try:
            public_key = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(RELEASE_PUBLIC_KEY_B64, validate=True)
            )
        except (ValueError, TypeError) as exc:
            raise RuntimeError("Build verification public key is not configured") from exc

    try:
        public_key.verify(
            signature, MANIFEST_DOMAIN + _canonical_manifest(file_name, expected_digest)
        )
    except InvalidSignature as exc:
        raise RuntimeError("Build integrity manifest signature is invalid") from exc
