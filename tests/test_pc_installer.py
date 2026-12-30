import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.core.license_locator import find_authorized_usb_license
from src.installer.pc_installer import (
    INSTALL_MARKER_NAME,
    PRODUCT_ID,
    STUDIO_EXECUTABLE,
    USER_GUIDE_FILENAME,
    USER_GUIDE_PAYLOAD_FILENAME,
    UNINSTALL_COMMAND_NAME,
    _uninstaller_command,
    _shortcut_icon_location,
    find_install_payload,
    install_application,
)


class LicenseLocatorTests(unittest.TestCase):
    def test_finds_license_only_when_its_usb_hwid_is_valid(self):
        device = {
            "SerialNumber": "SERIAL-1",
            "PNPDeviceID": r"USB\VID_1234&PID_5678\SERIAL-1",
            "Size": 16_000_000,
            "BytesPerSector": 512,
            "TotalSectors": 31_250,
            "VolumeSerialNumbers": ["ABCD-1234"],
            "LogicalDrives": [],
            "Model": "Test USB",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            volume = Path(temp_dir)
            (volume / "license.key").write_text("signed-license", encoding="utf-8")
            device["LogicalDrives"] = [str(volume)]
            extractor = type(
                "FakeExtractor",
                (),
                {"_wmi_conn": object(), "get_usb_devices": lambda self: [device]},
            )()
            with (
                patch("src.core.license_locator.USBDeviceExtractor", return_value=extractor),
                patch("src.core.license_locator.pythoncom.CoInitialize"),
                patch("src.core.license_locator.pythoncom.CoUninitialize"),
                patch(
                    "src.core.license_locator.CryptoVault.verify_license",
                    return_value=(True, "OK"),
                ) as verify_license,
            ):
                match = find_authorized_usb_license()

        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.path.name, "license.key")
        self.assertEqual(match.device_model, "Test USB")
        verify_license.assert_called_once()

    def test_finds_license_in_security_folder_on_usb(self):
        device = {
            "SerialNumber": "SERIAL-1",
            "PNPDeviceID": r"USB\VID_1234&PID_5678\SERIAL-1",
            "Size": 16_000_000,
            "BytesPerSector": 512,
            "TotalSectors": 31_250,
            "VolumeSerialNumbers": ["ABCD-1234"],
            "LogicalDrives": [],
            "Model": "Test USB",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            volume = Path(temp_dir)
            security = volume / "Security"
            security.mkdir()
            (security / "license.key").write_text(
                "signed-license", encoding="utf-8"
            )
            (security / "protected_distribution.json").write_text(
                '{"product_id":"COURSE_DEMO"}',
                encoding="utf-8",
            )
            device["LogicalDrives"] = [str(volume)]
            extractor = type(
                "FakeExtractor",
                (),
                {"_wmi_conn": object(), "get_usb_devices": lambda self: [device]},
            )()
            with (
                patch(
                    "src.core.license_locator.USBDeviceExtractor",
                    return_value=extractor,
                ),
                patch("src.core.license_locator.pythoncom.CoInitialize"),
                patch("src.core.license_locator.pythoncom.CoUninitialize"),
                patch(
                    "src.core.license_locator.CryptoVault.verify_license",
                    return_value=(True, "OK"),
                ),
            ):
                match = find_authorized_usb_license(expected_product_id=None)

        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.path, security / "license.key")
        self.assertEqual(match.product_id, "COURSE_DEMO")

    def test_rejects_license_that_does_not_match_usb(self):
        device = {
            "SerialNumber": "SERIAL-1",
            "PNPDeviceID": r"USB\VID_1234&PID_5678\SERIAL-1",
            "Size": 16_000_000,
            "BytesPerSector": 512,
            "TotalSectors": 31_250,
            "VolumeSerialNumbers": ["ABCD-1234"],
            "LogicalDrives": [],
            "Model": "Test USB",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            volume = Path(temp_dir)
            (volume / "license.key").write_text("invalid-license", encoding="utf-8")
            device["LogicalDrives"] = [str(volume)]
            extractor = type(
                "FakeExtractor",
                (),
                {"_wmi_conn": object(), "get_usb_devices": lambda self: [device]},
            )()
            with (
                patch("src.core.license_locator.USBDeviceExtractor", return_value=extractor),
                patch("src.core.license_locator.pythoncom.CoInitialize"),
                patch("src.core.license_locator.pythoncom.CoUninitialize"),
                patch(
                    "src.core.license_locator.CryptoVault.verify_license",
                    return_value=(False, "signature is invalid"),
                ),
            ):
                self.assertIsNone(find_authorized_usb_license())


class PCInstallerTests(unittest.TestCase):
    def test_shortcut_uses_installed_icon_file_instead_of_cached_exe_icon(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            install = Path(temp_dir)
            target = install / STUDIO_EXECUTABLE
            icon = install / "app_icon.ico"
            icon.write_bytes(b"icon")

            self.assertEqual(
                _shortcut_icon_location(target),
                f"{icon},0",
            )

    def test_finds_studio_payload(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload = root / "payload"
            payload.mkdir()
            (root / "icon").mkdir()
            (root / "icon" / "app_icon.ico").write_bytes(b"icon")
            (payload / STUDIO_EXECUTABLE).write_bytes(b"test executable")
            (payload / f"{STUDIO_EXECUTABLE}.integrity.json").write_text(
                "{}", encoding="utf-8"
            )
            (payload / USER_GUIDE_PAYLOAD_FILENAME).write_text(
                "Guide contents", encoding="utf-8"
            )
            with patch(
                "src.installer.pc_installer.verify_executable_integrity"
            ) as verify:
                result = find_install_payload(payload)

        self.assertEqual(result.studio, payload / STUDIO_EXECUTABLE)
        self.assertEqual(result.icon.name, "app_icon.ico")
        self.assertEqual(
            result.user_guide,
            payload / USER_GUIDE_PAYLOAD_FILENAME,
        )
        self.assertEqual(result.user_guide.suffix, ".txt")
        self.assertEqual(verify.call_count, 1)

    def test_installs_studio_without_standalone_launcher_payload(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload = root / "payload"
            destination = root / "installed"
            payload.mkdir()
            (root / "icon").mkdir()
            (root / "icon" / "app_icon.ico").write_bytes(b"branded icon")
            (payload / STUDIO_EXECUTABLE).write_bytes(b"studio bytes")
            (payload / f"{STUDIO_EXECUTABLE}.integrity.json").write_text(
                "manifest", encoding="utf-8"
            )
            (payload / USER_GUIDE_PAYLOAD_FILENAME).write_text(
                "User guide contents", encoding="utf-8"
            )
            shortcut = root / "USB DRM Protection Studio.lnk"
            with (
                patch(
                    "src.installer.pc_installer.verify_executable_integrity"
                ),
                patch(
                    "src.installer.pc_installer._create_desktop_shortcut",
                    return_value=shortcut,
                ),
                patch(
                    "src.protection.executable_icon.notify_executable_icon_changed"
                ),
            ):
                installed = install_application(payload, destination)

            executable = payload / STUDIO_EXECUTABLE
            self.assertEqual(installed, destination / STUDIO_EXECUTABLE)
            self.assertEqual(installed.read_bytes(), executable.read_bytes())
            self.assertEqual(
                (destination / f"{STUDIO_EXECUTABLE}.integrity.json").read_text(
                    encoding="utf-8"
                ),
                "manifest",
            )
            self.assertFalse((destination / "usb_protected_launcher.exe").exists())
            self.assertFalse(
                (destination / "usb_protected_launcher.exe.integrity.json").exists()
            )
            self.assertEqual(
                (destination / "app_icon.ico").read_bytes(),
                b"branded icon",
            )
            self.assertEqual(
                (destination / USER_GUIDE_FILENAME).read_text(encoding="utf-8"),
                "User guide contents",
            )
            self.assertTrue((destination / INSTALL_MARKER_NAME).is_file())
            uninstall_command = destination / UNINSTALL_COMMAND_NAME
            self.assertTrue(uninstall_command.is_file())
            self.assertIn(
                "USB_DRM_INSTALL_DIR=%~dp0",
                uninstall_command.read_text(encoding="ascii"),
            )
            self.assertFalse((destination / "uninstall.ps1").exists())

    def test_stages_manifests_before_verifying_executables(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload = root / "payload"
            destination = root / "installed"
            payload.mkdir()
            (root / "icon").mkdir()
            (root / "icon" / "app_icon.ico").write_bytes(b"icon")
            (payload / STUDIO_EXECUTABLE).write_bytes(b"studio bytes")
            (payload / f"{STUDIO_EXECUTABLE}.integrity.json").write_text(
                "manifest", encoding="utf-8"
            )
            (payload / USER_GUIDE_PAYLOAD_FILENAME).write_text(
                "Guide contents", encoding="utf-8"
            )

            def verify_staged_executable(executable):
                if executable.parent.name.startswith(".secureusb-install-"):
                    self.assertTrue(
                        executable.with_name(
                            executable.name + ".integrity.json"
                        ).is_file()
                    )

            with (
                patch(
                    "src.installer.pc_installer.verify_executable_integrity",
                    side_effect=verify_staged_executable,
                ),
                patch(
                    "src.installer.pc_installer._create_desktop_shortcut",
                    return_value=root / "shortcut.lnk",
                ),
                patch(
                    "src.protection.executable_icon.notify_executable_icon_changed"
                ),
            ):
                install_application(payload, destination)

    def test_existing_install_requires_explicit_overwrite(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload = root / "payload"
            destination = root / "installed"
            payload.mkdir()
            destination.mkdir()
            (payload / STUDIO_EXECUTABLE).write_bytes(b"new payload")
            (payload / f"{STUDIO_EXECUTABLE}.integrity.json").write_text(
                "{}", encoding="utf-8"
            )
            (payload / USER_GUIDE_PAYLOAD_FILENAME).write_text(
                "Guide contents", encoding="utf-8"
            )
            existing = destination / STUDIO_EXECUTABLE
            existing.write_bytes(b"existing app")
            with patch(
                "src.installer.pc_installer.verify_executable_integrity"
            ):
                with self.assertRaises(FileExistsError):
                    install_application(payload, destination)
            self.assertEqual(existing.read_bytes(), b"existing app")

    def test_upgrade_removes_legacy_standalone_launcher_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload = root / "payload"
            destination = root / "installed"
            payload.mkdir()
            destination.mkdir()
            (payload / STUDIO_EXECUTABLE).write_bytes(b"new studio")
            (payload / f"{STUDIO_EXECUTABLE}.integrity.json").write_text(
                "manifest", encoding="utf-8"
            )
            (payload / USER_GUIDE_PAYLOAD_FILENAME).write_text(
                "Guide contents", encoding="utf-8"
            )
            (destination / INSTALL_MARKER_NAME).write_text(
                (
                    f'{{"product_id":"{PRODUCT_ID}",'
                    f'"executable":"{STUDIO_EXECUTABLE}"}}'
                ),
                encoding="utf-8",
            )
            legacy_files = (
                "app_demo_gui.exe",
                "app_demo_gui.exe.integrity.json",
                "uninstall.ps1",
                "User Guide.md",
            )
            for name in legacy_files:
                (destination / name).write_text("legacy", encoding="utf-8")

            with (
                patch("src.installer.pc_installer.verify_executable_integrity"),
                patch(
                    "src.installer.pc_installer._create_desktop_shortcut",
                    return_value=root / "shortcut.lnk",
                ),
                patch(
                    "src.protection.executable_icon.notify_executable_icon_changed"
                ),
            ):
                install_application(payload, destination, overwrite=True)

            for name in legacy_files:
                self.assertFalse((destination / name).exists())

    def test_uninstaller_removes_the_owned_install_folder_and_shortcut(self):
        command = _uninstaller_command()
        encoded_script = command.split("-EncodedCommand ", 1)[1].splitlines()[0]
        script = base64.b64decode(encoded_script).decode("utf-16le")

        self.assertIn("-EncodedCommand", command)
        self.assertIn("Uninstallation failed.", command)
        self.assertIn('cd /d "%TEMP%"', command)
        self.assertNotIn("uninstall.ps1", command)
        self.assertIn("CreateShortcut($shortcut)", script)
        self.assertIn("$link.TargetPath -eq $expectedTarget", script)
        self.assertIn("Remove-Item -LiteralPath $shortcut -Force", script)
        self.assertIn("Get-ChildItem -LiteralPath $install -Force", script)
        self.assertIn("Remove-Item -Recurse -Force", script)


if __name__ == "__main__":
    unittest.main()
