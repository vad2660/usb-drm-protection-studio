import ctypes
import logging
from ctypes import wintypes

import wmi

# Налаштування логування для відстеження спроб доступу до заліза
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

class USBDeviceExtractor:
    """
    Клас для отримання низькорівневих ідентифікаторів USB-носіїв через WMI.
    """

    def __init__(self):
        try:
            self._wmi_conn = wmi.WMI()
        except Exception as e:
            logging.error(f"Не вдалося ініціалізувати WMI інтерфейс: {e}")
            self._wmi_conn = None

    def get_usb_devices(self, include_ineligible: bool = False) -> list:
        """
        Шукає всі фізичні USB пристрої та збирає їх апаратні дані та букви дисків.
        """
        usb_devices = []
        
        if not self._wmi_conn:
            return usb_devices

        try:
            # Фільтруємо фізичні диски за типом інтерфейсу
            # Це відсікає внутрішні SATA/NVMe диски
            query = "SELECT * FROM Win32_DiskDrive WHERE InterfaceType = 'USB'"
            
            for disk in self._wmi_conn.query(query):
                serial_number = self._sanitize_serial(
                    getattr(disk, "SerialNumber", None)
                )
                pnp_device_id = str(getattr(disk, "PNPDeviceID", "") or "").strip()
                size_bytes = int(getattr(disk, "Size", 0) or 0)
                bytes_per_sector = int(getattr(disk, "BytesPerSector", 0) or 0)
                total_sectors = int(getattr(disk, "TotalSectors", 0) or 0)

                if not serial_number or not pnp_device_id:
                    logging.warning(
                        "USB-пристрій не має апаратного серійного номера або PNP ID; "
                        "його пропущено."
                    )
                    continue
                if size_bytes <= 0 or bytes_per_sector <= 0:
                    logging.warning(
                        "USB-пристрій не повернув коректні розмір або розмір сектора; "
                        "його пропущено."
                    )
                    continue
                if total_sectors <= 0:
                    total_sectors = size_bytes // bytes_per_sector
                volumes = self._get_volumes(disk)
                volume_serial_numbers = sorted(
                    {
                        volume["VolumeSerialNumber"].upper()
                        for volume in volumes
                        if volume["VolumeSerialNumber"]
                    }
                )
                if not volume_serial_numbers:
                    logging.warning(
                        "USB-пристрій не має змонтованого тому з Volume Serial Number."
                    )
                    if not include_ineligible:
                        continue

                device_info = {
                    "Model": str(getattr(disk, "Model", "") or "Unknown").strip(),
                    "SerialNumber": serial_number,
                    "DeviceID": getattr(disk, "DeviceID", None),
                    "PNPDeviceID": pnp_device_id,
                    "Size": size_bytes,
                    "BytesPerSector": bytes_per_sector,
                    "TotalSectors": total_sectors,
                    "LogicalDrives": [volume["DeviceID"] for volume in volumes],
                    "VolumeSerialNumbers": volume_serial_numbers,
                }
                usb_devices.append(device_info)
                
        except Exception as e:
            logging.error(f"Помилка при запиті до Win32_DiskDrive: {e}")

        return usb_devices

    def _sanitize_serial(self, serial: str) -> str:
        """
        Очищає серійний номер від зайвих пробілів та можливих артефактів прошивки.
        """
        if not serial:
            return ""
        # Деякі контролери повертають серійник у шістнадцятковому вигляді або з пробілами
        return serial.strip().rstrip("\x00")

    def _get_logical_drives(self, disk) -> list:
        return [volume["DeviceID"] for volume in self._get_volumes(disk)]

    def _get_volumes(self, disk) -> list:
        """
        Зіставляє фізичний диск із томами та їхніми Volume Serial Number.
        Ланцюжок: Win32_DiskDrive -> Win32_DiskPartition -> Win32_LogicalDisk
        """
        volumes = []
        try:
            for partition in disk.associators("Win32_DiskDriveToDiskPartition"):
                for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                    device_id = str(getattr(logical_disk, "DeviceID", "") or "").strip()
                    serial = str(
                        getattr(logical_disk, "VolumeSerialNumber", "") or ""
                    ).strip()
                    if device_id:
                        if not serial:
                            serial = self._get_windows_volume_serial_number(device_id)
                        volumes.append(
                            {
                                "DeviceID": device_id,
                                "VolumeSerialNumber": serial,
                            }
                        )
        except Exception as e:
            logging.debug(
                "Не вдалося отримати томи для %s: %s",
                getattr(disk, "DeviceID", "unknown"),
                e,
            )
        return volumes

    @staticmethod
    def _get_windows_volume_serial_number(device_id: str) -> str:
        serial_number = wintypes.DWORD()
        max_component_length = wintypes.DWORD()
        file_system_flags = wintypes.DWORD()
        get_volume_information = ctypes.windll.kernel32.GetVolumeInformationW
        get_volume_information.argtypes = (
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            wintypes.DWORD,
        )
        get_volume_information.restype = wintypes.BOOL
        if not get_volume_information(
            f"{device_id}\\",
            None,
            0,
            ctypes.byref(serial_number),
            ctypes.byref(max_component_length),
            ctypes.byref(file_system_flags),
            None,
            0,
        ):
            return ""
        return (
            f"{serial_number.value >> 16:04X}-"
            f"{serial_number.value & 0xFFFF:04X}"
        )

def get_current_drive_hwid(current_path: str):
    """
    Допоміжна функція: знаходить HWID саме того USB-носія, 
    на якому зараз знаходиться файл (current_path).
    """
    extractor = USBDeviceExtractor()
    all_usb = extractor.get_usb_devices()
    
    current_drive_letter = current_path.split(":")[0].upper() + ":" if ":" in current_path else ""
    
    for device in all_usb:
        if current_drive_letter in device["LogicalDrives"]:
            return device
    return None

if __name__ == "__main__":
    from src.core.crypto_vault import CryptoVault

    print("--- Пошук підключених USB-носіїв ---")
    extractor = USBDeviceExtractor()
    devices = extractor.get_usb_devices()
    
    if not devices:
        print("USB-пристроїв не знайдено.")
    else:
        for dev in devices:
            print(f"\nМодель: {dev['Model']}")
            print(f"  Фізичний ID: {dev['DeviceID']}")
            print(f"  Серійний №:  {dev['SerialNumber']}")
            print(f"  PNP ID:      {dev['PNPDeviceID']}")
            print(f"  Розмір:      {dev['Size'] // (1024**3)} GB")
            print(f"  Букви диска: {', '.join(dev['LogicalDrives'])}")
            
            # Приклад HWID для хешування
            fingerprint = CryptoVault.generate_hwid_fingerprint(
                dev["SerialNumber"],
                dev["PNPDeviceID"],
                dev["Size"],
                dev["BytesPerSector"],
                dev["TotalSectors"],
                dev["VolumeSerialNumbers"],
            )
            print(f"  [HWID для ліцензії]: {fingerprint}")