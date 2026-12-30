import os
import time
import ctypes
import threading
import subprocess
from pathlib import Path
import pythoncom
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from src.core.hardware_extractor import USBDeviceExtractor
from src.core.crypto_vault import CryptoVault
from src.protection.integrity import verify_executable_integrity

_active_engine: "ProtectionEngine | None" = None
_active_engine_lock = threading.Lock()


def register_protected_child_process(
    process: subprocess.Popen[bytes] | None,
) -> None:
    with _active_engine_lock:
        engine = _active_engine
    if engine is None:
        raise RuntimeError("No active protected session is available.")
    engine._set_protected_child_process(process)


class ProtectionEngine:
    """
    Ядро захисту: перевірка середовища, анти-відладка та валідація ліцензії.
    """

    def __init__(
        self,
        license_filename="license.key",
        integrity_filename=None,
        integrity_manifest_filename=None,
        integrity_expected_file_name=None,
        license_public_key: Ed25519PublicKey | None = None,
        product_id: str | None = "SECURE_APP_V1",
    ):
        self.license_filename = license_filename
        self.integrity_filename = integrity_filename
        self.integrity_manifest_filename = integrity_manifest_filename
        self.integrity_expected_file_name = integrity_expected_file_name
        self.license_public_key = license_public_key
        self.product_id = product_id
        self.extractor: USBDeviceExtractor | None = None
        self._is_running = False
        self._target_usb_hwid = None
        self._session_key = None
        self._child_process: subprocess.Popen[bytes] | None = None
        self._child_process_lock = threading.Lock()

    def _set_protected_child_process(
        self,
        process: subprocess.Popen[bytes] | None,
    ) -> None:
        with self._child_process_lock:
            self._child_process = process

    def _terminate_protected_child_process(self) -> None:
        with self._child_process_lock:
            process = self._child_process
        if process is None or process.poll() is not None:
            return
        try:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(
                f"[ЗАХИСТ] Не вдалося завершити захищену програму: {exc}",
                flush=True,
            )

    def _anti_debug_check(self):
        """Перевірка на наявність відладчика."""
        if ctypes.windll.kernel32.IsDebuggerPresent():
            os._exit(0)
        is_dbg = ctypes.c_bool(False)
        ctypes.windll.kernel32.CheckRemoteDebuggerPresent(
            ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(is_dbg))
        if is_dbg.value:
            os._exit(0)

    def initialize_session(self):
        """Повна перевірка ліцензії та заліза."""
        self._anti_debug_check()
        
        if not os.path.exists(self.license_filename):
            raise FileNotFoundError(
                f"Файл ліцензії {self.license_filename} не знайдено."
            )
            
        with open(self.license_filename, "r") as f:
            signed_license = f.read().strip()
            
        com_initialized = False
        try:
            pythoncom.CoInitialize()
            com_initialized = True
            self.extractor = USBDeviceExtractor()
            if self.extractor._wmi_conn is None:
                raise RuntimeError("WMI could not be initialized.")
            devices = self.extractor.get_usb_devices()
        finally:
            if com_initialized:
                pythoncom.CoUninitialize()
        
        if not devices:
            raise RuntimeError("Жодного USB-носія з потрібними HWID не знайдено.")

        for dev in devices:
            hwid = self._get_device_hwid(dev)
            is_valid, message = CryptoVault.verify_license(
                signed_license,
                hwid,
                self.license_public_key,
                expected_product_id=self.product_id,
            )
            
            if is_valid:
                self._target_usb_hwid = hwid
                self._session_key = signed_license.split(".")[2][:16]
                self._start_background_monitor()
                return self._session_key
            print(f"[ЗАХИСТ] Перевірка USB-носія не пройдена: {message}")
        
        raise PermissionError("Ліцензія не відповідає жодному підключеному USB-носію.")

    def _start_background_monitor(self):
        """Запуск фонового моніторингу."""
        self._is_running = True
        threading.Thread(target=self._monitor_loop, daemon=True).start()

    def _monitor_loop(self):
        """Агресивний моніторинг носія."""
        try:
            pythoncom.CoInitialize()
        except Exception as exc:
            print(f"\n[ЗАХИСТ] Не вдалося ініціалізувати COM у потоці моніторингу: {exc}", flush=True)
            os._exit(1)

        try:
            thread_ext = USBDeviceExtractor()
            integrity_check_counter = 0
            while self._is_running:
                try:
                    time.sleep(1)
                    integrity_check_counter += 1
                    if self.integrity_filename and integrity_check_counter % 10 == 0:
                        verify_executable_integrity(
                            Path(self.integrity_filename),
                            self.license_public_key,
                            manifest_path=(
                                Path(self.integrity_manifest_filename)
                                if self.integrity_manifest_filename
                                else None
                            ),
                            expected_file_name=self.integrity_expected_file_name,
                        )

                    # Оновлюємо список пристроїв
                    current_devs = thread_ext.get_usb_devices()
                    current_hwids = {
                        self._get_device_hwid(device) for device in current_devs
                    }

                    if self._target_usb_hwid not in current_hwids:
                        self._terminate_protected_child_process()
                        print("\n[ЗАХИСТ] USB-носій вилучено! Екстрене завершення.")
                        os._exit(1)

                    # Повторна перевірка на дебагер під час роботи
                    if ctypes.windll.kernel32.IsDebuggerPresent():
                        self._terminate_protected_child_process()
                        os._exit(1)
                except Exception:
                    self._terminate_protected_child_process()
                    print(
                        "\n[ЗАХИСТ] Помилка повторної перевірки цілісності або USB.",
                        flush=True,
                    )
                    os._exit(1)
        finally:
            pythoncom.CoUninitialize()

    @staticmethod
    def _get_device_hwid(device):
        return CryptoVault.generate_hwid_fingerprint(
            device["SerialNumber"],
            device["PNPDeviceID"],
            device["Size"],
            device["BytesPerSector"],
            device["TotalSectors"],
            device["VolumeSerialNumbers"],
        )

def secure_run(
    payload_func,
    license_filename="license.key",
    integrity_filename=None,
    integrity_manifest_filename=None,
    integrity_expected_file_name=None,
    license_public_key: Ed25519PublicKey | None = None,
    product_id: str | None = "SECURE_APP_V1",
):
    """
    Main protection boundary used by the protected USB launcher.
    """
    engine = ProtectionEngine(
        license_filename=license_filename,
        integrity_filename=integrity_filename,
        integrity_manifest_filename=integrity_manifest_filename,
        integrity_expected_file_name=integrity_expected_file_name,
        license_public_key=license_public_key,
        product_id=product_id,
    )
    global _active_engine
    with _active_engine_lock:
        _active_engine = engine
    try:
        token = engine.initialize_session()
        if token:
            payload_func(token)
        else:
            raise RuntimeError("Захищену сесію не ініціалізовано.")
    finally:
        with _active_engine_lock:
            if _active_engine is engine:
                _active_engine = None