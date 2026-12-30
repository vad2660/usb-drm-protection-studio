import base64
import hashlib
import json
from datetime import date, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from src.core.trust_store import LICENSE_PUBLIC_KEY_B64

LICENSE_DOMAIN = b"USB-SHIELD-LICENSE-V1\x00"


class CryptoVault:
    """Create and verify device-bound licenses using Ed25519 signatures."""

    @staticmethod
    def generate_hwid_fingerprint(
        serial: str,
        pnp_id: str,
        size_bytes: int,
        bytes_per_sector: int,
        total_sectors: int,
        volume_serial_numbers: list[str],
    ) -> str:
        normalized_volume_serials = sorted(
            {
                serial.strip().upper()
                for serial in volume_serial_numbers
                if serial and serial.strip()
            }
        )
        identity = {
            "bytes_per_sector": int(bytes_per_sector),
            "pnp_device_id": pnp_id.strip().upper(),
            "serial_number": serial.strip().upper(),
            "size_bytes": int(size_bytes),
            "total_sectors": int(total_sectors),
            "volume_serial_numbers": normalized_volume_serials,
        }
        if not identity["serial_number"] or not identity["pnp_device_id"]:
            raise ValueError("USB serial number and PNP device ID are required")
        if identity["size_bytes"] <= 0 or identity["bytes_per_sector"] <= 0:
            raise ValueError("USB size and sector size must be positive")
        if identity["total_sectors"] <= 0:
            raise ValueError("USB total sector count must be positive")
        if not normalized_volume_serials:
            raise ValueError("At least one volume serial number is required")

        canonical_identity = json.dumps(
            identity, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(b"USB-SHIELD-HWID-V2\x00" + canonical_identity).hexdigest()

    @staticmethod
    def create_license_payload(
        hwid: str, product_id: str, days_valid: int = 365
    ) -> dict[str, str]:
        if days_valid <= 0:
            raise ValueError("days_valid must be positive")
        today = date.today()
        return {
            "expiry": (today + timedelta(days=days_valid)).isoformat(),
            "hwid": hwid,
            "issue_date": today.isoformat(),
            "product_id": product_id,
            "version": "2",
        }

    @classmethod
    def sign_license(
        cls,
        payload: dict[str, str],
        private_key: Ed25519PrivateKey | None = None,
    ) -> str:
        if private_key is None:
            from src.core.signing_keys import load_private_key

            private_key = load_private_key()

        payload_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        signature = private_key.sign(LICENSE_DOMAIN + payload_bytes)
        return ".".join(
            (
                "v2",
                base64.urlsafe_b64encode(payload_bytes).decode("ascii"),
                base64.urlsafe_b64encode(signature).decode("ascii"),
            )
        )

    @classmethod
    def verify_license(
        cls,
        license_string: str,
        current_hwid: str,
        public_key: Ed25519PublicKey | None = None,
        expected_product_id: str | None = "SECURE_APP_V1",
    ) -> tuple[bool, str]:
        try:
            version, encoded_payload, encoded_signature = license_string.split(".")
            if version != "v2":
                return False, "Непідтримуваний формат ліцензії; потрібна нова ліцензія"

            payload_bytes = base64.b64decode(
                encoded_payload, altchars=b"-_", validate=True
            )
            signature = base64.b64decode(
                encoded_signature, altchars=b"-_", validate=True
            )
            if public_key is None:
                public_key = Ed25519PublicKey.from_public_bytes(
                    base64.b64decode(LICENSE_PUBLIC_KEY_B64, validate=True)
                )
            public_key.verify(signature, LICENSE_DOMAIN + payload_bytes)

            payload = json.loads(payload_bytes)
            if not isinstance(payload, dict) or payload.get("version") != "2":
                return False, "Некоректний формат даних ліцензії"
            if not isinstance(payload.get("product_id"), str) or not payload["product_id"]:
                return False, "Ліцензія призначена для іншого продукту"
            if (
                expected_product_id is not None
                and payload["product_id"] != expected_product_id
            ):
                return False, "Ліцензія призначена для іншого продукту"
            if payload.get("hwid") != current_hwid:
                return False, "Ліцензія належить іншому USB-носію"

            expiry = date.fromisoformat(payload["expiry"])
            if date.today() > expiry:
                return False, "Термін дії ліцензії вичерпано"
            date.fromisoformat(payload["issue_date"])
            return True, "OK"
        except InvalidSignature:
            return False, "Підпис ліцензії недійсний"
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            return False, f"Некоректна ліцензія: {exc}"


def public_key_from_bytes(raw_public_key: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw_public_key)
