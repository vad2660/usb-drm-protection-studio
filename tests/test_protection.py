import base64
import json
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.core.crypto_vault import CryptoVault
from src.core.hardware_extractor import USBDeviceExtractor
from src.protection.integrity import (
    create_integrity_manifest,
    verify_executable_integrity,
)


class FakeDisk:
    Model = "Test USB"
    SerialNumber = "SERIAL-123"
    PNPDeviceID = r"USB\VID_1234&PID_5678\SERIAL-123"
    DeviceID = r"\\.\PHYSICALDRIVE8"
    Size = "16000000000"
    BytesPerSector = "512"
    TotalSectors = "31250000"

    def associators(self, _):
        return [FakePartition()]


class FakePartition:
    def associators(self, _):
        return [FakeLogicalDisk()]


class FakeLogicalDisk:
    DeviceID = "E:"
    VolumeSerialNumber = "A1B2-C3D4"


class FakeWmiConnection:
    def __init__(self, disks):
        self.disks = disks

    def query(self, _):
        return self.disks


class HardwareBindingTests(unittest.TestCase):
    def test_fingerprint_uses_hardware_geometry_not_drive_letter(self):
        first_device = {
            "SerialNumber": "SERIAL-123",
            "PNPDeviceID": r"USB\VID_1234&PID_5678\SERIAL-123",
            "Size": 16000000000,
            "BytesPerSector": 512,
            "TotalSectors": 31250000,
            "VolumeSerialNumbers": ["A1B2-C3D4"],
            "LogicalDrives": ["E:"],
        }
        second_device = {**first_device, "LogicalDrives": ["F:"]}

        def fingerprint(device):
            return CryptoVault.generate_hwid_fingerprint(
                device["SerialNumber"],
                device["PNPDeviceID"],
                device["Size"],
                device["BytesPerSector"],
                device["TotalSectors"],
                device["VolumeSerialNumbers"],
            )

        original = fingerprint(first_device)
        same_hardware_different_letter = fingerprint(second_device)
        different_geometry = CryptoVault.generate_hwid_fingerprint(
            "SERIAL-123",
            first_device["PNPDeviceID"],
            32000000000,
            512,
            62500000,
            ["A1B2-C3D4"],
        )
        self.assertEqual(original, same_hardware_different_letter)
        self.assertNotEqual(original, different_geometry)
        with self.assertRaises(ValueError):
            CryptoVault.generate_hwid_fingerprint("", "PNP", 1, 1, 1, ["VOL"])
        different_volume = CryptoVault.generate_hwid_fingerprint(
            "SERIAL-123",
            first_device["PNPDeviceID"],
            16000000000,
            512,
            31250000,
            ["DIFFERENT"],
        )
        self.assertNotEqual(original, different_volume)
        with self.assertRaises(ValueError):
            CryptoVault.generate_hwid_fingerprint(
                "SERIAL-123", "PNP", 1, 1, 1, []
            )

    def test_extractor_omits_devices_without_hardware_identifiers(self):
        extractor = USBDeviceExtractor.__new__(USBDeviceExtractor)
        extractor._wmi_conn = FakeWmiConnection([FakeDisk()])
        devices = extractor.get_usb_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["BytesPerSector"], 512)
        self.assertEqual(devices[0]["TotalSectors"], 31250000)
        self.assertEqual(devices[0]["VolumeSerialNumbers"], ["A1B2-C3D4"])

        invalid_disk = FakeDisk()
        invalid_disk.SerialNumber = ""
        extractor._wmi_conn = FakeWmiConnection([invalid_disk])
        self.assertEqual(extractor.get_usb_devices(), [])

        invalid_volume = FakeDisk()
        invalid_volume.associators = lambda _: [FakePartitionWithoutSerial()]
        extractor._wmi_conn = FakeWmiConnection([invalid_volume])
        with patch.object(
            extractor, "_get_windows_volume_serial_number", return_value=""
        ):
            self.assertEqual(extractor.get_usb_devices(), [])

    def test_ui_scan_can_include_devices_without_volume_serial_numbers(self):
        invalid_volume = FakeDisk()
        invalid_volume.associators = lambda _: [FakePartitionWithoutSerial()]
        extractor = USBDeviceExtractor.__new__(USBDeviceExtractor)
        extractor._wmi_conn = FakeWmiConnection([invalid_volume])

        with patch.object(
            extractor, "_get_windows_volume_serial_number", return_value=""
        ):
            self.assertEqual(extractor.get_usb_devices(), [])
            devices = extractor.get_usb_devices(include_ineligible=True)

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["LogicalDrives"], ["E:"])
        self.assertEqual(devices[0]["VolumeSerialNumbers"], [])

    def test_extractor_uses_windows_volume_serial_when_wmi_omits_it(self):
        extractor = USBDeviceExtractor.__new__(USBDeviceExtractor)
        extractor._wmi_conn = FakeWmiConnection([FakeDisk()])
        with patch.object(
            extractor, "_get_windows_volume_serial_number", return_value="A1B2-C3D4"
        ):
            devices = extractor.get_usb_devices()

        self.assertEqual(devices[0]["VolumeSerialNumbers"], ["A1B2-C3D4"])


class FakePartitionWithoutSerial:
    def associators(self, _):
        return [FakeLogicalDiskWithoutSerial()]


class FakeLogicalDiskWithoutSerial:
    DeviceID = "E:"
    VolumeSerialNumber = ""


class SignedLicenseTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.hwid = CryptoVault.generate_hwid_fingerprint(
            "SERIAL-123",
            r"USB\VID_1234&PID_5678\SERIAL-123",
            16000000000,
            512,
            31250000,
            ["A1B2-C3D4"],
        )
        self.payload = CryptoVault.create_license_payload(
            self.hwid, "SECURE_APP_V1"
        )

    def test_license_signature_and_hardware_binding(self):
        license_data = CryptoVault.sign_license(self.payload, self.private_key)
        self.assertEqual(
            CryptoVault.verify_license(license_data, self.hwid, self.public_key),
            (True, "OK"),
        )
        self.assertFalse(
            CryptoVault.verify_license(license_data, "other-device", self.public_key)[0]
        )

    def test_license_modification_and_old_hmac_format_are_rejected(self):
        license_data = CryptoVault.sign_license(self.payload, self.private_key)
        parts = license_data.split(".")
        changed_payload = base64.urlsafe_b64encode(
            json.dumps(
                {**self.payload, "hwid": "attacker"},
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).decode()
        tampered = ".".join((parts[0], changed_payload, parts[2]))
        self.assertEqual(
            CryptoVault.verify_license(tampered, self.hwid, self.public_key),
            (False, "Підпис ліцензії недійсний"),
        )
        self.assertFalse(
            CryptoVault.verify_license("legacy.payload.signature", self.hwid)[0]
        )

    def test_expired_license_is_rejected(self):
        expired_payload = {
            **self.payload,
            "expiry": (date.today() - timedelta(days=1)).isoformat(),
        }
        expired_license = CryptoVault.sign_license(expired_payload, self.private_key)
        self.assertEqual(
            CryptoVault.verify_license(
                expired_license, self.hwid, self.public_key
            )[1],
            "Термін дії ліцензії вичерпано",
        )


class BuildIntegrityTests(unittest.TestCase):
    def test_signed_manifest_detects_modified_executable(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            executable = Path(temp_dir) / "protected.exe"
            executable.write_bytes(b"original executable bytes")
            manifest = create_integrity_manifest(executable, private_key)

            verify_executable_integrity(executable, private_key.public_key())
            executable.write_bytes(b"patched executable bytes")
            with self.assertRaisesRegex(RuntimeError, "integrity check failed"):
                verify_executable_integrity(executable, private_key.public_key())
            self.assertTrue(manifest.is_file())

    def test_manifest_signature_is_required(self):
        private_key = Ed25519PrivateKey.generate()
        other_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            executable = Path(temp_dir) / "protected.exe"
            executable.write_bytes(b"original executable bytes")
            create_integrity_manifest(executable, private_key)
            with self.assertRaisesRegex(RuntimeError, "signature is invalid"):
                verify_executable_integrity(executable, other_key.public_key())

if __name__ == "__main__":
    unittest.main()
