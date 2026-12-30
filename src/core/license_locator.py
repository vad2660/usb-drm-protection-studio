import json
from dataclasses import dataclass
from pathlib import Path

import pythoncom
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.core.crypto_vault import CryptoVault
from src.core.hardware_extractor import USBDeviceExtractor
from src.core.studio_keys import load_public_key_file


@dataclass(frozen=True)
class USBLicenseMatch:
    path: Path
    device_model: str
    public_key: Ed25519PublicKey | None
    product_id: str


def find_authorized_usb_license(
    expected_product_id: str | None = "SECURE_APP_V1",
) -> USBLicenseMatch | None:
    """Find a mounted USB license whose signature matches that device's HWID."""
    com_initialized = False
    try:
        pythoncom.CoInitialize()
        com_initialized = True
        extractor = USBDeviceExtractor()
        if extractor._wmi_conn is None:
            raise RuntimeError("WMI could not be initialized.")

        for device in extractor.get_usb_devices():
            hwid = CryptoVault.generate_hwid_fingerprint(
                device["SerialNumber"],
                device["PNPDeviceID"],
                device["Size"],
                device["BytesPerSector"],
                device["TotalSectors"],
                device["VolumeSerialNumbers"],
            )
            for drive in device["LogicalDrives"]:
                volume_root = Path(f"{drive}\\")
                license_candidates = (
                    volume_root / "Security" / "license.key",
                    volume_root / "license.key",
                )
                license_path = next(
                    (
                        candidate
                        for candidate in license_candidates
                        if candidate.is_file()
                    ),
                    None,
                )
                if license_path is None:
                    continue
                public_key_path = license_path.with_name("license.pub")
                public_key = (
                    load_public_key_file(public_key_path)
                    if public_key_path.is_file()
                    else None
                )
                product_id = expected_product_id
                bundle_config = license_path.with_name("protected_distribution.json")
                if bundle_config.is_file():
                    try:
                        config = json.loads(bundle_config.read_text(encoding="utf-8"))
                        configured_product = config.get("product_id")
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise RuntimeError(
                            f"Protected distribution configuration is invalid: {exc}"
                        ) from exc
                    if not isinstance(configured_product, str) or not configured_product:
                        raise RuntimeError("Protected distribution product ID is invalid.")
                    product_id = configured_product
                signed_license = license_path.read_text(encoding="utf-8").strip()
                valid, _ = CryptoVault.verify_license(
                    signed_license,
                    hwid,
                    public_key,
                    expected_product_id=product_id,
                )
                if valid:
                    return USBLicenseMatch(
                        license_path, device["Model"], public_key, product_id
                    )
        return None
    finally:
        if com_initialized:
            pythoncom.CoUninitialize()
