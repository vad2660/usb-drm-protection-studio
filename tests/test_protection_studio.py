import tempfile
import subprocess
import struct
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.core.crypto_vault import CryptoVault
from src.core.license_locator import USBLicenseMatch
from src.protection.distribution_manifest import (
    create_distribution_manifest,
    create_encrypted_distribution,
    open_encrypted_distribution,
    verify_distribution,
)
from src.protection.integrity import (
    create_integrity_manifest,
    verify_executable_integrity,
)
from src.protection.executable_icon import (
    RT_GROUP_ICON,
    _read_pyinstaller_package,
    _resources_with_default_icon_group,
    notify_executable_icon_changed,
)
from src.protection.protection_engine import ProtectionEngine
from src.ui.protection_studio_gui import (
    _resolve_source,
    device_hwid,
    provision_usb_distribution,
    validate_protected_usb,
)
from src.ui.window_icon import application_icon_path, set_application_icon
from src.usb_protected_launcher import (
    STARTUP_BLOCKED_MESSAGE,
    _require_launcher_on_license_volume,
    _show_startup_error,
    _verify_startup_executable,
    gui_main_callback,
)


class DistributionManifestTests(unittest.TestCase):
    def test_application_icon_uses_project_icon_asset_for_source_run(self):
        icon_path = application_icon_path()

        self.assertEqual(icon_path.name, "app_icon.ico")
        self.assertEqual(icon_path.parent.name, "icon")
        self.assertTrue(icon_path.is_file())

    def test_application_icon_uses_pyinstaller_bundle_when_frozen(self):
        with patch("src.ui.window_icon.sys.frozen", True, create=True):
            with patch(
                "src.ui.window_icon.sys._MEIPASS",
                r"C:\bundle",
                create=True,
            ):
                self.assertEqual(
                    application_icon_path(),
                    Path(r"C:\bundle\icon\app_icon.ico"),
                )

    def test_application_icon_is_applied_to_window(self):
        root = Mock()

        set_application_icon(root)

        root.iconbitmap.assert_called_once_with(
            default=str(application_icon_path())
        )

    def test_icon_change_flushes_item_and_shell_association_notifications(self):
        shell32 = Mock()
        with tempfile.TemporaryDirectory() as temp_dir:
            executable = Path(temp_dir) / "program.exe"
            executable.write_bytes(b"executable")
            with patch(
                "src.protection.executable_icon.ctypes.WinDLL",
                return_value=shell32,
            ):
                notify_executable_icon_changed(executable)

        self.assertEqual(shell32.SHChangeNotify.call_count, 2)
        item_change, association_change = (
            shell32.SHChangeNotify.call_args_list
        )
        self.assertEqual(item_change.args[:2], (0x00002000, 0x1005))
        self.assertEqual(association_change.args, (0x08000000, 0x1000, None, None))

    def test_source_primary_icon_is_also_installed_as_default_group_id(self):
        source_resources = [
            (3, 2, 1037, b"large icon"),
            (RT_GROUP_ICON, 101, 1037, b"source primary icon"),
            (RT_GROUP_ICON, 113, 1037, b"source small icon"),
        ]

        copied_resources = _resources_with_default_icon_group(source_resources)

        self.assertIn(
            (RT_GROUP_ICON, 1, 0, b"source primary icon"),
            copied_resources,
        )
        self.assertIn(source_resources[1], copied_resources)
        self.assertIn(source_resources[2], copied_resources)

    def test_pyinstaller_package_reader_preserves_the_complete_appended_archive(self):
        magic = b"MEI\x0c\x0b\n\x0b\x0e"
        package = b"embedded PKG data"
        cookie = struct.pack(
            "!8sIIII64s",
            magic,
            len(package) + 88,
            0,
            0,
            314,
            b"python314.dll".ljust(64, b"\0"),
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            launcher = Path(temp_dir) / "launcher.exe"
            launcher.write_bytes(b"PE executable bytes" + package + cookie)

            self.assertEqual(_read_pyinstaller_package(launcher), package + cookie)

    def test_pyinstaller_package_reader_rejects_missing_cookie(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            launcher = Path(temp_dir) / "launcher.exe"
            launcher.write_bytes(b"not a PyInstaller executable")

            with self.assertRaisesRegex(RuntimeError, "does not contain"):
                _read_pyinstaller_package(launcher)

    def test_signed_launcher_can_be_verified_under_selected_program_name(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            launcher = root / "usb_protected_launcher.exe"
            launcher.write_bytes(b"signed launcher")
            manifest = create_integrity_manifest(launcher, private_key)
            selected_program = root / "USBDeview.exe"
            selected_program.write_bytes(launcher.read_bytes())

            verify_executable_integrity(
                selected_program,
                private_key.public_key(),
                manifest_path=manifest,
                expected_file_name=launcher.name,
            )

    def test_custom_manifest_name_is_signed_and_verified(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            staged_launcher = root / "USBDeview.exe"
            staged_launcher.write_bytes(b"customized launcher")
            manifest = root / "Security" / "distribution.integrity.json"
            manifest.parent.mkdir()

            create_integrity_manifest(
                staged_launcher,
                private_key,
                manifest_path=manifest,
                file_name="usb_protected_launcher.exe",
            )
            verify_executable_integrity(
                staged_launcher,
                private_key.public_key(),
                manifest_path=manifest,
                expected_file_name="usb_protected_launcher.exe",
            )

    def test_manifest_authenticates_files_and_entry_point(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            distribution = root / "ProtectedDistribution"
            distribution.mkdir()
            entry = distribution / "selected.exe"
            entry.write_bytes(b"demo")
            create_distribution_manifest(
                root,
                "ProtectedDistribution",
                "selected.exe",
                "COURSE_DEMO",
                private_key,
            )

            self.assertEqual(
                verify_distribution(
                    root, private_key.public_key(), "COURSE_DEMO"
                ),
                entry,
            )
            entry.write_bytes(b"modified")
            with self.assertRaisesRegex(RuntimeError, "modified"):
                verify_distribution(root, private_key.public_key(), "COURSE_DEMO")

    def test_manifest_rejects_tampered_entrypoint_config(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            distribution = root / "ProtectedDistribution"
            distribution.mkdir()
            (distribution / "selected.exe").write_bytes(b"selected executable")
            create_distribution_manifest(
                root,
                "ProtectedDistribution",
                "selected.exe",
                "COURSE_DEMO",
                private_key,
            )
            config_path = root / "protected_distribution.json"
            config = config_path.read_text(encoding="utf-8").replace(
                "selected.exe", "other.exe"
            )
            config_path.write_text(config, encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "configuration"):
                verify_distribution(root, private_key.public_key())

    def test_encrypted_distribution_rejects_a_different_license(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            distribution = root / "ProtectedDistribution"
            distribution.mkdir()
            (distribution / "program.exe").write_bytes(b"program")
            create_encrypted_distribution(
                root,
                "ProtectedDistribution",
                "program.exe",
                "COURSE_DEMO",
                "license-for-authorized-usb",
                private_key,
            )

            with self.assertRaisesRegex(PermissionError, "USB-ліцензія"):
                with open_encrypted_distribution(
                    root,
                    private_key.public_key(),
                    "COURSE_DEMO",
                    "license-for-another-usb",
                ):
                    self.fail("A mismatched license must not decrypt the payload.")


class StudioProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.device = {
            "Model": "Test USB",
            "SerialNumber": "SERIAL-1",
            "PNPDeviceID": r"USB\VID_1234&PID_5678\SERIAL-1",
            "Size": 16_000_000,
            "BytesPerSector": 512,
            "TotalSectors": 31_250,
            "VolumeSerialNumbers": ["ABCD-1234"],
            "LogicalDrives": ["E:"],
        }

    def test_resolve_source_requires_executable_inside_selected_folder(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            folder = root / "distribution"
            folder.mkdir()
            executable = folder / "game.exe"
            executable.write_bytes(b"game")
            outside = root / "other.exe"
            outside.write_bytes(b"other")
            self.assertEqual(_resolve_source(folder, executable)[1], "game.exe")
            with self.assertRaises(ValueError):
                _resolve_source(folder, outside)
            with self.assertRaisesRegex(ValueError, "папку"):
                _resolve_source(executable, None)

    def test_provisioning_creates_usb_bundle_and_license(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source"
            source.mkdir()
            entry = source / "program.exe"
            entry.write_bytes(b"protected program")
            source_manifest = source / "program.exe.integrity.json"
            source_manifest.write_text("signed manifest", encoding="utf-8")
            (source / "readme.txt").write_text(
                "side-by-side data", encoding="utf-8"
            )
            (source / "helper.exe").write_bytes(b"unselected executable")
            launcher = root / "usb_protected_launcher.exe"
            launcher.write_bytes(b"trusted launcher")
            launcher_manifest = root / "usb_protected_launcher.exe.integrity.json"
            launcher_manifest.write_text("signed manifest", encoding="utf-8")
            usb = root / "usb"
            usb.mkdir()
            with (
                patch(
                    "src.ui.protection_studio_gui.verify_executable_integrity"
                ),
                patch(
                    "src.ui.protection_studio_gui.copy_executable_icon"
                ) as copy_icon,
                patch(
                    "src.ui.protection_studio_gui.notify_executable_icon_changed"
                ) as notify_icon,
                patch(
                    "src.ui.protection_studio_gui.load_studio_private_key",
                    return_value=private_key,
                ),
            ):
                launcher_path = provision_usb_distribution(
                    self.device,
                    usb,
                    source,
                    entry,
                    30,
                    "COURSE_DEMO",
                    launcher,
                    launcher_manifest,
                )

            self.assertEqual(launcher_path, usb / "program.exe")
            notify_icon.assert_called_once_with(launcher_path)
            security = usb / "Security"
            self.assertTrue((security / "license.key").is_file())
            self.assertTrue((security / "license.pub").is_file())
            self.assertTrue((security / "distribution.integrity.json").is_file())
            self.assertTrue((security / "distribution.payload").is_file())
            self.assertFalse((security / "ProtectedDistribution").exists())
            self.assertEqual(
                (usb / "readme.txt").read_text(encoding="utf-8"),
                "side-by-side data",
            )
            self.assertEqual(
                {
                    path.name
                    for path in usb.glob("*.exe")
                },
                {"program.exe"},
            )
            self.assertFalse((usb / "helper.exe").exists())
            self.assertEqual(
                (usb / "program.exe").read_bytes(),
                launcher.read_bytes(),
            )
            copy_icon.assert_called_once()
            icon_source, staged_launcher = copy_icon.call_args.args
            self.assertEqual(icon_source, entry)
            self.assertEqual(staged_launcher.name, "program.exe")
            self.assertTrue(
                staged_launcher.parent.name.startswith(".usbdrm-studio-stage-")
            )
            self.assertNotEqual(
                (usb / "program.exe").read_bytes(),
                entry.read_bytes(),
            )
            self.assertNotIn(
                b"protected program",
                (security / "distribution.payload").read_bytes(),
            )
            public = private_key.public_key()
            hwid = device_hwid(self.device)
            license_data = (security / "license.key").read_text(encoding="ascii")
            valid, reason = CryptoVault.verify_license(
                license_data,
                hwid,
                public,
                expected_product_id="COURSE_DEMO",
            )
            self.assertTrue(valid, reason)
            with open_encrypted_distribution(
                security, public, "COURSE_DEMO", license_data
            ) as executable:
                self.assertEqual(executable.name, "program.exe")
                self.assertEqual(executable.read_bytes(), b"protected program")
                self.assertEqual(
                    executable.with_name("helper.exe").read_bytes(),
                    b"unselected executable",
                )
                self.assertEqual(
                    executable.with_name("program.exe.integrity.json").read_text(
                        encoding="utf-8"
                    ),
                    "signed manifest",
                )
            self.assertFalse(executable.exists())

    def test_provisioning_rejects_source_containing_usb_destination(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            usb = root / "usb"
            usb.mkdir()
            entry = usb / "app.exe"
            entry.write_bytes(b"program")
            launcher = root / "usb_protected_launcher.exe"
            launcher.write_bytes(b"launcher")
            launcher_manifest = root / "usb_protected_launcher.exe.integrity.json"
            launcher_manifest.write_text("manifest", encoding="utf-8")

            with (
                patch(
                    "src.ui.protection_studio_gui.verify_executable_integrity"
                ) as verify,
                patch(
                    "src.ui.protection_studio_gui.load_studio_private_key",
                    return_value=private_key,
                ),
            ):
                with self.assertRaisesRegex(ValueError, "не може збігатися"):
                    provision_usb_distribution(
                        self.device,
                        usb,
                        usb,
                        entry,
                        30,
                        "COURSE_DEMO",
                        launcher,
                        launcher_manifest,
                    )

            verify.assert_not_called()
            self.assertEqual(sorted(path.name for path in usb.iterdir()), ["app.exe"])

    def test_validation_reports_clone_on_invalid_license(self):
        with patch(
            "src.ui.protection_studio_gui.find_authorized_usb_license",
            return_value=None,
        ):
            valid, message = validate_protected_usb()
        self.assertFalse(valid)
        self.assertIn("Підробка/Клон", message)

    def test_protected_launcher_validates_bundle_then_starts_entry_point(self):
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            launcher = root / "game.exe"
            launcher.write_bytes(b"launcher")
            security = root / "Security"
            security.mkdir()
            distribution = security / "ProtectedDistribution"
            distribution.mkdir()
            entry = distribution / "game.exe"
            entry.write_bytes(b"game")
            license_path = security / "license.key"
            license_data = "signed-course-license"
            license_path.write_text(license_data, encoding="ascii")
            create_encrypted_distribution(
                security,
                "ProtectedDistribution",
                "game.exe",
                "COURSE_DEMO",
                license_data,
                private_key,
            )
            match = USBLicenseMatch(
                license_path,
                "Test USB",
                private_key.public_key(),
                "COURSE_DEMO",
            )
            with (
                patch("src.usb_protected_launcher.sys.frozen", True, create=True),
                patch("src.usb_protected_launcher.sys.executable", str(launcher)),
                patch("src.usb_protected_launcher._ACTIVE_LICENSE_MATCH", match),
                patch(
                    "src.usb_protected_launcher.verify_executable_integrity"
                ) as verify_integrity,
                patch("src.usb_protected_launcher.subprocess.Popen") as popen,
                patch("src.usb_protected_launcher.register_protected_child_process") as register,
            ):
                process = popen.return_value
                process.wait.return_value = 0
                gui_main_callback("session-token")

        self.assertEqual(popen.call_count, 1)
        launched_executable = Path(popen.call_args.args[0][0])
        self.assertEqual(launched_executable.name, "game.exe")
        self.assertFalse(launched_executable.exists())
        self.assertEqual(register.call_args_list[0].args, (process,))
        self.assertEqual(register.call_args_list[1].args, (None,))
        verify_integrity.assert_called_once_with(
            launcher,
            private_key.public_key(),
            manifest_path=security / "usb_protected_launcher.exe.integrity.json",
            expected_file_name="usb_protected_launcher.exe",
        )

    def test_protected_launcher_rejects_bundle_copied_off_license_volume(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            usb = root / "usb"
            copied = root / "copied"
            usb.mkdir()
            copied.mkdir()
            launcher = copied / "program.exe"
            launcher.write_bytes(b"launcher")
            copied_security = copied / "Security"
            copied_security.mkdir()
            distribution = copied_security / "ProtectedDistribution"
            distribution.mkdir()
            entry = distribution / "program.exe"
            entry.write_bytes(b"program")
            private_key = Ed25519PrivateKey.generate()
            usb_license = "license-bound-to-original-usb"
            create_encrypted_distribution(
                copied_security,
                "ProtectedDistribution",
                "program.exe",
                "COURSE_DEMO",
                usb_license,
                private_key,
            )
            usb_security = usb / "Security"
            usb_security.mkdir()
            (usb_security / "license.key").write_text(
                usb_license, encoding="ascii"
            )
            match = USBLicenseMatch(
                usb_security / "license.key",
                "Test USB",
                private_key.public_key(),
                "COURSE_DEMO",
            )

            with (
                patch("src.usb_protected_launcher.sys.frozen", True, create=True),
                patch("src.usb_protected_launcher.sys.executable", str(launcher)),
                patch("src.usb_protected_launcher._ACTIVE_LICENSE_MATCH", match),
                patch("src.usb_protected_launcher.subprocess.Popen") as popen,
            ):
                with self.assertRaisesRegex(PermissionError, "скопійовано"):
                    gui_main_callback("session-token")

            popen.assert_not_called()

    def test_launcher_location_must_match_license_volume_root(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            usb = root / "usb"
            copied = root / "copied"
            usb.mkdir()
            copied.mkdir()
            security = usb / "Security"
            security.mkdir()
            license_path = security / "license.key"
            license_path.write_text("license", encoding="ascii")

            _require_launcher_on_license_volume(usb / "program.exe", license_path)
            with self.assertRaises(PermissionError):
                _require_launcher_on_license_volume(
                    copied / "program.exe", license_path
                )

    def test_selected_program_launcher_uses_canonical_signed_manifest(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            executable = Path(temp_dir) / "USBDeview.exe"
            manifest = Path(temp_dir) / "usb_protected_launcher.exe.integrity.json"
            with patch(
                "src.usb_protected_launcher.verify_executable_integrity"
            ) as verify:
                _verify_startup_executable(executable)

        verify.assert_called_once_with(
            executable,
            manifest_path=manifest,
            expected_file_name="usb_protected_launcher.exe",
        )

    def test_protection_engine_initializes_com_before_initial_usb_scan(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            license_path = Path(temp_dir) / "license.key"
            license_path.write_text("v2.payload.signature", encoding="ascii")
            engine = ProtectionEngine(license_filename=str(license_path))
            device = {
                "SerialNumber": "SERIAL-1",
                "PNPDeviceID": r"USB\VID_1234&PID_5678\SERIAL-1",
                "Size": 16_000_000,
                "BytesPerSector": 512,
                "TotalSectors": 31_250,
                "VolumeSerialNumbers": ["ABCD-1234"],
            }
            extractor = Mock()
            extractor._wmi_conn = object()
            extractor.get_usb_devices.return_value = [device]
            with (
                patch.object(engine, "_anti_debug_check"),
                patch(
                    "src.protection.protection_engine.pythoncom.CoInitialize"
                ) as co_initialize,
                patch(
                    "src.protection.protection_engine.pythoncom.CoUninitialize"
                ) as co_uninitialize,
                patch(
                    "src.protection.protection_engine.USBDeviceExtractor",
                    return_value=extractor,
                ),
                patch.object(
                    CryptoVault,
                    "generate_hwid_fingerprint",
                    return_value="test-hwid",
                ),
                patch.object(
                    CryptoVault,
                    "verify_license",
                    return_value=(True, "OK"),
                ),
                patch.object(engine, "_start_background_monitor") as monitor,
            ):
                self.assertEqual(engine.initialize_session(), "signature")

        co_initialize.assert_called_once()
        co_uninitialize.assert_called_once()
        monitor.assert_called_once()

    def test_startup_error_is_shown_in_a_visible_taskbar_window(self):
        root = Mock()
        details = "Немає доступу до USB"
        with (
            patch("src.usb_protected_launcher.tk.Tk", return_value=root),
            patch("src.usb_protected_launcher.tk.PhotoImage") as photo_image,
            patch("src.usb_protected_launcher.tk.Frame"),
            patch("src.usb_protected_launcher.tk.Canvas") as canvas,
            patch("src.usb_protected_launcher.tk.Label") as label,
            patch("src.usb_protected_launcher.tk.Button"),
        ):
            _show_startup_error(details)

        root.title.assert_called_once_with("Помилка запуску")
        root.geometry.assert_called_once_with("580x360")
        root.attributes.assert_called_once_with("-topmost", True)
        root.deiconify.assert_called_once_with()
        root.lift.assert_called_once_with()
        root.iconphoto.assert_called_once_with(True, photo_image.return_value)
        self.assertEqual(label.call_args_list[0].kwargs["text"], "Запуск заблоковано!")
        self.assertEqual(label.call_args_list[0].kwargs["fg"], "#d00000")
        self.assertEqual(label.call_args_list[1].kwargs["text"], STARTUP_BLOCKED_MESSAGE)
        self.assertEqual(label.call_args_list[1].kwargs["fg"], "black")
        self.assertEqual(
            label.call_args_list[2].kwargs["text"],
            f"Технічна причина: {details}",
        )
        self.assertEqual(canvas.return_value.create_text.call_args.kwargs["text"], "!")
        root.overrideredirect.assert_not_called()
        root.mainloop.assert_called_once()

    def test_watchdog_kills_launched_program_if_it_does_not_terminate(self):
        engine = ProtectionEngine.__new__(ProtectionEngine)
        engine._child_process_lock = threading.Lock()
        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = [
            subprocess.TimeoutExpired("protected-app", 2),
            0,
        ]
        engine._child_process = process

        engine._terminate_protected_child_process()

        process.terminate.assert_called_once()
        process.kill.assert_called_once()


if __name__ == "__main__":
    unittest.main()
