import base64
import hashlib
import json
import os
import shutil
import stat
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Iterator

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DISTRIBUTION_DOMAIN = b"USB-DRM-DISTRIBUTION-V1\x00"
ENCRYPTED_DISTRIBUTION_DOMAIN = b"USB-DRM-ENCRYPTED-DISTRIBUTION-V1\x00"
ENCRYPTED_DISTRIBUTION_MAGIC = b"USBDRM1\x00"
ENCRYPTED_DISTRIBUTION_NAME = "distribution.payload"
MANIFEST_NAME = "distribution.integrity.json"
CONFIG_NAME = "protected_distribution.json"


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _license_encryption_key(license_data: str, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=ENCRYPTED_DISTRIBUTION_DOMAIN,
    ).derive(license_data.encode("utf-8"))


def _sign_distribution_body(
    bundle_root: Path,
    body: dict,
    private_key: Ed25519PrivateKey,
) -> None:
    signature = private_key.sign(DISTRIBUTION_DOMAIN + _canonical(body))
    (bundle_root / MANIFEST_NAME).write_text(
        json.dumps(
            {
                **body,
                "signature": base64.b64encode(signature).decode("ascii"),
            },
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def create_encrypted_distribution(
    bundle_root: Path,
    relative_root: str,
    entry_point: str,
    product_id: str,
    license_data: str,
    private_key: Ed25519PrivateKey,
) -> Path:
    """Encrypt a portable distribution so its executable is not stored in plaintext."""
    bundle_root = bundle_root.resolve()
    distribution_root = (bundle_root / relative_root).resolve()
    entry = PurePosixPath(entry_point)
    if entry.is_absolute() or ".." in entry.parts or not entry.parts:
        raise ValueError("Entry point must be a safe relative path.")
    entry_file = (distribution_root / Path(*entry.parts)).resolve()
    if not entry_file.is_file() or not entry_file.is_relative_to(distribution_root):
        raise FileNotFoundError("Distribution entry-point executable was not found.")

    payload_path = bundle_root / ENCRYPTED_DISTRIBUTION_NAME
    salt = os.urandom(16)
    nonce = os.urandom(12)
    encryptor = Cipher(
        algorithms.AES(_license_encryption_key(license_data, salt)),
        modes.GCM(nonce),
    ).encryptor()
    with tempfile.TemporaryDirectory(prefix=".usbdrm-archive-") as temp_name:
        archive_path = Path(temp_name) / "distribution.zip"
        with zipfile.ZipFile(
            archive_path, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for path in sorted(distribution_root.rglob("*")):
                if path.is_symlink():
                    raise ValueError(f"Symbolic links are not supported: {path}")
                if path.is_file():
                    archive.write(
                        path,
                        path.relative_to(distribution_root).as_posix(),
                    )

        with archive_path.open("rb") as source, payload_path.open("wb") as target:
            target.write(ENCRYPTED_DISTRIBUTION_MAGIC + salt + nonce)
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                target.write(encryptor.update(chunk))
            target.write(encryptor.finalize())
            target.write(encryptor.tag)

    config = {
        "entry_point": (PurePosixPath(relative_root) / entry).as_posix(),
        "product_id": product_id,
        "version": 2,
    }
    (bundle_root / CONFIG_NAME).write_text(
        json.dumps(config, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    body = {
        "entry_point": config["entry_point"],
        "payload_sha256": _sha256(payload_path),
        "product_id": product_id,
        "version": 2,
    }
    _sign_distribution_body(bundle_root, body, private_key)
    return payload_path


def _read_distribution_metadata(
    bundle_root: Path,
    public_key: Ed25519PublicKey,
    expected_product_id: str | None,
) -> tuple[dict, dict]:
    manifest_path = bundle_root / MANIFEST_NAME
    config_path = bundle_root / CONFIG_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        config = json.loads(config_path.read_text(encoding="utf-8"))
        signature = base64.b64decode(manifest.pop("signature"), validate=True)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Distribution manifest/config is missing or invalid: {exc}") from exc

    if (
        type(manifest.get("version")) is not int
        or manifest["version"] != 2
        or type(config.get("version")) is not int
        or config["version"] != 2
        or manifest.get("product_id") != config.get("product_id")
        or manifest.get("entry_point") != config.get("entry_point")
        or (
            expected_product_id is not None
            and config.get("product_id") != expected_product_id
        )
    ):
        raise RuntimeError("Encrypted distribution manifest does not match its configuration.")
    try:
        public_key.verify(signature, DISTRIBUTION_DOMAIN + _canonical(manifest))
    except InvalidSignature as exc:
        raise RuntimeError("Distribution manifest signature is invalid.") from exc
    return manifest, config


def _extract_verified_archive(archive_path: Path, destination: Path) -> None:
    with zipfile.ZipFile(archive_path) as archive:
        for item in archive.infolist():
            relative = PurePosixPath(item.filename)
            if (
                "\\" in item.filename
                or relative.is_absolute()
                or ".." in relative.parts
                or not relative.parts
            ):
                raise RuntimeError("Encrypted distribution contains an unsafe file path.")
            mode = item.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise RuntimeError("Encrypted distribution contains a symbolic link.")
            target = (destination / Path(*relative.parts)).resolve()
            if not target.is_relative_to(destination):
                raise RuntimeError("Encrypted distribution contains an unsafe file path.")
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as source, target.open("wb") as output:
                    shutil.copyfileobj(source, output)


@contextmanager
def open_encrypted_distribution(
    bundle_root: Path,
    public_key: Ed25519PublicKey,
    expected_product_id: str,
    license_data: str,
) -> Iterator[Path]:
    """Verify, decrypt, and temporarily extract a USB-bound distribution."""
    bundle_root = bundle_root.resolve()
    manifest, config = _read_distribution_metadata(
        bundle_root, public_key, expected_product_id
    )
    payload_path = bundle_root / ENCRYPTED_DISTRIBUTION_NAME
    if (
        not isinstance(manifest.get("payload_sha256"), str)
        or _sha256(payload_path) != manifest["payload_sha256"]
    ):
        raise RuntimeError("Encrypted distribution payload is missing or modified.")

    with tempfile.TemporaryDirectory(prefix="usbdrm-") as temp_name:
        temporary_root = Path(temp_name)
        archive_path = temporary_root / "distribution.zip"
        try:
            with payload_path.open("rb") as source:
                header = source.read(len(ENCRYPTED_DISTRIBUTION_MAGIC) + 28)
                header_length = len(ENCRYPTED_DISTRIBUTION_MAGIC) + 28
                if (
                    len(header) != header_length
                    or not header.startswith(ENCRYPTED_DISTRIBUTION_MAGIC)
                ):
                    raise RuntimeError("Encrypted distribution payload has an invalid header.")
                salt_start = len(ENCRYPTED_DISTRIBUTION_MAGIC)
                salt = header[salt_start : salt_start + 16]
                nonce = header[salt_start + 16 : salt_start + 28]
                source.seek(0, 2)
                payload_size = source.tell()
                if payload_size < header_length + 16:
                    raise RuntimeError("Encrypted distribution payload is truncated.")
                source.seek(payload_size - 16)
                tag = source.read(16)
                source.seek(header_length)
                decryptor = Cipher(
                    algorithms.AES(_license_encryption_key(license_data, salt)),
                    modes.GCM(nonce, tag),
                ).decryptor()
                remaining = payload_size - header_length - 16
                with archive_path.open("wb") as archive:
                    while remaining:
                        chunk = source.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise RuntimeError("Encrypted distribution payload is truncated.")
                        remaining -= len(chunk)
                        archive.write(decryptor.update(chunk))
                    archive.write(decryptor.finalize())
        except InvalidTag as exc:
            raise PermissionError(
                "USB-ліцензія не відповідає зашифрованому дистрибутиву."
            ) from exc

        extracted_root = temporary_root / "ProtectedDistribution"
        extracted_root.mkdir()
        _extract_verified_archive(archive_path, extracted_root)
        entry = PurePosixPath(str(config.get("entry_point", "")))
        prefix = PurePosixPath("ProtectedDistribution")
        if (
            entry.is_absolute()
            or ".." in entry.parts
            or not entry.parts
            or entry.parts[0] != prefix.parts[0]
        ):
            raise RuntimeError("Encrypted distribution entry point is invalid.")
        executable = (temporary_root / Path(*entry.parts)).resolve()
        if not executable.is_relative_to(extracted_root) or not executable.is_file():
            raise RuntimeError("Encrypted distribution entry point is missing.")
        yield executable


def create_distribution_manifest(
    bundle_root: Path,
    relative_root: str,
    entry_point: str,
    product_id: str,
    private_key: Ed25519PrivateKey,
) -> Path:
    bundle_root = bundle_root.resolve()
    distribution_root = (bundle_root / relative_root).resolve()
    entry = PurePosixPath(entry_point)
    if entry.is_absolute() or ".." in entry.parts or not entry.parts:
        raise ValueError("Entry point must be a safe relative path.")
    entry_file = (distribution_root / Path(*entry.parts)).resolve()
    if not entry_file.is_file() or not entry_file.is_relative_to(distribution_root):
        raise FileNotFoundError("Distribution entry-point executable was not found.")

    files = []
    for path in sorted(distribution_root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Symbolic links are not supported: {path}")
        if path.is_file():
            files.append(
                {
                    "path": path.relative_to(bundle_root).as_posix(),
                    "sha256": _sha256(path),
                }
            )
    if not files:
        raise ValueError("Distribution does not contain any files.")

    config = {
        "entry_point": (PurePosixPath(relative_root) / entry).as_posix(),
        "product_id": product_id,
        "version": 1,
    }
    (bundle_root / CONFIG_NAME).write_text(
        json.dumps(config, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    body = {
        "entry_point": config["entry_point"],
        "files": files,
        "product_id": product_id,
        "version": 1,
    }
    _sign_distribution_body(bundle_root, body, private_key)
    return bundle_root / MANIFEST_NAME


def verify_distribution(
    bundle_root: Path,
    public_key: Ed25519PublicKey,
    expected_product_id: str | None = None,
) -> Path:
    bundle_root = bundle_root.resolve()
    manifest_path = bundle_root / MANIFEST_NAME
    config_path = bundle_root / CONFIG_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        config = json.loads(config_path.read_text(encoding="utf-8"))
        signature = base64.b64decode(manifest.pop("signature"), validate=True)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Distribution manifest/config is missing or invalid: {exc}") from exc

    if (
        type(manifest.get("version")) is not int
        or manifest["version"] != 1
        or type(config.get("version")) is not int
        or config["version"] != 1
        or manifest.get("product_id") != config.get("product_id")
        or manifest.get("entry_point") != config.get("entry_point")
        or (
            expected_product_id is not None
            and config.get("product_id") != expected_product_id
        )
    ):
        raise RuntimeError("Distribution manifest does not match its configuration.")
    try:
        public_key.verify(signature, DISTRIBUTION_DOMAIN + _canonical(manifest))
    except InvalidSignature as exc:
        raise RuntimeError("Distribution manifest signature is invalid.") from exc

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise RuntimeError("Distribution manifest does not list any files.")
    for entry in files:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("sha256"), str)
            or len(entry["sha256"]) != 64
        ):
            raise RuntimeError("Distribution manifest contains an invalid file record.")
        relative = PurePosixPath(entry["path"])
        if relative.is_absolute() or ".." in relative.parts or not relative.parts:
            raise RuntimeError("Distribution manifest contains an unsafe file path.")
        target = (bundle_root / Path(*relative.parts)).resolve()
        if not target.is_relative_to(bundle_root) or not target.is_file():
            raise RuntimeError(f"Protected distribution file is missing: {relative}")
        if _sha256(target) != entry["sha256"]:
            raise RuntimeError(f"Protected distribution file was modified: {relative}")

    entry = PurePosixPath(str(config.get("entry_point", "")))
    if entry.is_absolute() or ".." in entry.parts or not entry.parts:
        raise RuntimeError("Distribution entry point is invalid.")
    executable = (bundle_root / Path(*entry.parts)).resolve()
    if not executable.is_relative_to(bundle_root) or not executable.is_file():
        raise RuntimeError("Distribution entry-point executable is missing.")
    return executable
