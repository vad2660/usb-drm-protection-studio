ПРАКТИЧНИЙ РОЗДІЛ ТА ДОДАТКИ
Лістинги програмного коду для курсової роботи
Тема: «Захист програмного забезпечення від несанкціонованого копіювання
шляхом прив'язки до дистрибутивного носія»

Примітка щодо відповідності вихідному коду
Наведені нижче пояснення та фрагменти відображають фактичну реалізацію
проєкту. У коді HWID формується SHA-256 із доменним префіксом, але без
pepper або випадкової солі. AES-GCM реалізовано у
src/protection/distribution_manifest.py, а не в src/core/crypto_vault.py.
У лаунчері немає виклику GetDriveTypeW або функції main(): точкою входу є
блок if __name__ == "__main__". Перевірка розташування лаунчера виконується
зіставленням шляху з томом ліцензії, а пошук авторизованої USB-ліцензії
делегований модулю license_locator. Розшифровані файли тимчасово
розгортаються в ізольованому каталозі, а не виконуються безпосередньо з
пам'яті.


ЛІСТИНГ 1. АПАРАТНА ІДЕНТИФІКАЦІЯ USB-НОСІЯ
Файл-джерело: src/core/hardware_extractor.py

Призначення модуля
USBDeviceExtractor одержує від Windows WMI параметри фізичних дисків,
визначених як USB, і пов'язує їх із логічними томами. Це формує вихідні
дані для подальшого розрахунку ідентифікатора HWID, за яким перевіряється
відповідність ліцензії конкретному носію.

Алгоритм роботи
1. Ініціалізується WMI-з'єднання та виконується запит до Win32_DiskDrive
   з фільтром InterfaceType = 'USB'.
2. Для кожного фізичного пристрою зчитуються SerialNumber, PNPDeviceID,
   розмір, розмір сектора та кількість секторів. Некоректні чи відсутні
   обов'язкові параметри є підставою пропустити пристрій.
3. Через асоціації Win32_DiskDriveToDiskPartition і
   Win32_LogicalDiskToPartition визначаються томи; для кожного збирається
   VolumeSerialNumber. За відсутності значення WMI використовується
   Windows API GetVolumeInformationW.
4. У HWID передаються апаратний серійний номер, PNP ID, геометричні
   характеристики та серійники томів. Літера диска DeviceID повертається
   лише як допоміжна інформація і не входить у функцію формування HWID.

Поєднання серійного номера пристрою та серійного номера тому дає змогу
врахувати і фізичну складову USB-носія, і логічну файлову систему.
Геометричні параметри додатково звужують можливість випадкового збігу
ідентифікаторів. Літера диска ігнорується як нестабільна характеристика:
Windows може призначити тому іншу літеру після перепідключення або на
іншому комп'ютері, хоча сам носій не змінився.

Фрагмент вихідного коду:

```python
import ctypes
import logging
from ctypes import wintypes

import wmi


class USBDeviceExtractor:
    def __init__(self):
        self._wmi_conn = wmi.WMI()

    def get_usb_devices(self, include_ineligible: bool = False) -> list:
        usb_devices = []
        if not self._wmi_conn:
            return usb_devices

        query = "SELECT * FROM Win32_DiskDrive WHERE InterfaceType = 'USB'"
        for disk in self._wmi_conn.query(query):
            serial_number = self._sanitize_serial(
                getattr(disk, "SerialNumber", None)
            )
            pnp_device_id = str(
                getattr(disk, "PNPDeviceID", "") or ""
            ).strip()
            size_bytes = int(getattr(disk, "Size", 0) or 0)
            bytes_per_sector = int(
                getattr(disk, "BytesPerSector", 0) or 0
            )
            total_sectors = int(getattr(disk, "TotalSectors", 0) or 0)

            if not serial_number or not pnp_device_id:
                continue
            if size_bytes <= 0 or bytes_per_sector <= 0:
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
            if not volume_serial_numbers and not include_ineligible:
                continue

            usb_devices.append(
                {
                    "SerialNumber": serial_number,
                    "PNPDeviceID": pnp_device_id,
                    "Size": size_bytes,
                    "BytesPerSector": bytes_per_sector,
                    "TotalSectors": total_sectors,
                    "LogicalDrives": [
                        volume["DeviceID"] for volume in volumes
                    ],
                    "VolumeSerialNumbers": volume_serial_numbers,
                }
            )
        return usb_devices

    def _sanitize_serial(self, serial: str) -> str:
        if not serial:
            return ""
        return serial.strip().rstrip("\x00")

    def _get_volumes(self, disk) -> list:
        volumes = []
        for partition in disk.associators(
            "Win32_DiskDriveToDiskPartition"
        ):
            for logical_disk in partition.associators(
                "Win32_LogicalDiskToPartition"
            ):
                device_id = str(
                    getattr(logical_disk, "DeviceID", "") or ""
                ).strip()
                serial = str(
                    getattr(logical_disk, "VolumeSerialNumber", "") or ""
                ).strip()
                if device_id:
                    if not serial:
                        serial = self._get_windows_volume_serial_number(
                            device_id
                        )
                    volumes.append(
                        {
                            "DeviceID": device_id,
                            "VolumeSerialNumber": serial,
                        }
                    )
        return volumes

    @staticmethod
    def _get_windows_volume_serial_number(device_id: str) -> str:
        serial_number = wintypes.DWORD()
        max_component_length = wintypes.DWORD()
        file_system_flags = wintypes.DWORD()
        get_volume_information = (
            ctypes.windll.kernel32.GetVolumeInformationW
        )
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
```


ЛІСТИНГ 2. РОЗРАХУНОК HWID ТА КРИПТОГРАФІЧНА ПЕРЕВІРКА ЛІЦЕНЗІЇ
Файл-джерело: src/core/crypto_vault.py

Призначення модуля
CryptoVault перетворює набір параметрів USB-носія на детермінований
криптографічний відбиток і створює/перевіряє ліцензію, підписану
Ed25519. Перевірка підпису дає змогу відрізнити ліцензію, видану
власником закритого ключа, від самостійно зміненого JSON-навантаження.
Додатково перевіряються HWID, ідентифікатор продукту та строк дії.

Алгоритм роботи
1. Поля ідентичності нормалізуються: текстові ідентифікатори переводяться
   у верхній регістр, серійні номери томів сортуються та дедуплікуються.
2. Поля серіалізуються у канонічний JSON з упорядкованими ключами.
   SHA-256 обчислюється від байтів JSON із доменним префіксом
   USB-SHIELD-HWID-V2. Префікс відокремлює цей тип хешу від інших
   протоколів проєкту. Це не сіль і не секретний pepper.
3. Для ліцензії JSON також канонізується. Закритий ключ Ed25519 підписує
   доменний префікс і байти payload; результат разом із payload
   кодується Base64 URL-safe.
4. Перевіряльник декодує рядок, перевіряє Ed25519-підпис відкритим
   ключем, а потім контролює версію, продукт, HWID та дати.

Ed25519 забезпечує перевірку автентичності та цілісності ліцензії без
передавання закритого ключа до лаунчера: для перевірки достатньо
відкритого ключа. Конфіденційність файлів дистрибутива забезпечує інший
модуль; він використовує AES-GCM із ключем, похідним від ліцензійного
рядка через HKDF-SHA-256, випадкову сіль і nonce. Таким чином функції
підпису ліцензії та шифрування payload розділені за призначенням.

Фрагмент вихідного коду:

```python
import base64
import hashlib
import json
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

LICENSE_DOMAIN = b"USB-SHIELD-LICENSE-V1\x00"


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
            value.strip().upper()
            for value in volume_serial_numbers
            if value and value.strip()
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
    return hashlib.sha256(
        b"USB-SHIELD-HWID-V2\x00" + canonical_identity
    ).hexdigest()


def sign_license(
    payload: dict[str, str],
    private_key: Ed25519PrivateKey,
) -> str:
    payload_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    signature = private_key.sign(LICENSE_DOMAIN + payload_bytes)
    return ".".join(
        (
            "v2",
            base64.urlsafe_b64encode(payload_bytes).decode("ascii"),
            base64.urlsafe_b64encode(signature).decode("ascii"),
        )
    )


def verify_license(
    license_string: str,
    current_hwid: str,
    public_key: Ed25519PublicKey,
    expected_product_id: str | None = "SECURE_APP_V1",
) -> tuple[bool, str]:
    try:
        version, encoded_payload, encoded_signature = license_string.split(".")
        if version != "v2":
            return False, "Непідтримуваний формат ліцензії"

        payload_bytes = base64.b64decode(
            encoded_payload, altchars=b"-_", validate=True
        )
        signature = base64.b64decode(
            encoded_signature, altchars=b"-_", validate=True
        )
        public_key.verify(signature, LICENSE_DOMAIN + payload_bytes)

        payload = json.loads(payload_bytes)
        if not isinstance(payload, dict) or payload.get("version") != "2":
            return False, "Некоректний формат даних ліцензії"
        if (
            expected_product_id is not None
            and payload.get("product_id") != expected_product_id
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
```

Окремий криптографічний контур захисту файлів дистрибутива реалізовано в
src/protection/distribution_manifest.py. Нижче наведено функцію
формування похідного ключа та метод створення зашифрованого архіву.
HKDF із SHA-256 перетворює ліцензійний рядок і випадкову сіль на
256-бітний ключ; AES-GCM шифрує архів і додає тег автентичності.
Випадковий 96-бітний nonce зберігається разом із payload для наступного
розшифрування.

```python
import os
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

ENCRYPTED_DISTRIBUTION_DOMAIN = (
    b"USB-DRM-ENCRYPTED-DISTRIBUTION-V1\x00"
)
ENCRYPTED_DISTRIBUTION_MAGIC = b"USBDRM1\x00"
ENCRYPTED_DISTRIBUTION_NAME = "distribution.payload"
CONFIG_NAME = "protected_distribution.json"


def _license_encryption_key(license_data: str, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=ENCRYPTED_DISTRIBUTION_DOMAIN,
    ).derive(license_data.encode("utf-8"))


def create_encrypted_distribution(
    bundle_root: Path,
    relative_root: str,
    entry_point: str,
    product_id: str,
    license_data: str,
    private_key: Ed25519PrivateKey,
) -> Path:
    bundle_root = bundle_root.resolve()
    distribution_root = (bundle_root / relative_root).resolve()
    entry = PurePosixPath(entry_point)
    if entry.is_absolute() or ".." in entry.parts or not entry.parts:
        raise ValueError("Entry point must be a safe relative path.")
    entry_file = (distribution_root / Path(*entry.parts)).resolve()
    if not entry_file.is_file() or not entry_file.is_relative_to(
        distribution_root
    ):
        raise FileNotFoundError(
            "Distribution entry-point executable was not found."
        )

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
                    raise ValueError(
                        f"Symbolic links are not supported: {path}"
                    )
                if path.is_file():
                    archive.write(
                        path,
                        path.relative_to(distribution_root).as_posix(),
                    )

        with archive_path.open("rb") as source, payload_path.open("wb") as target:
            target.write(
                ENCRYPTED_DISTRIBUTION_MAGIC + salt + nonce
            )
            for chunk in iter(
                lambda: source.read(1024 * 1024), b""
            ):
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
```


ЛІСТИНГ 3. ЗАХИЩЕНЕ ЗБЕРІГАННЯ ЗАКРИТОГО КЛЮЧА ЧЕРЕЗ WINDOWS DPAPI
Файл-джерело: src/core/studio_keys.py

Призначення модуля
Модуль зберігає локальний закритий Ed25519-ключ Protection Studio у
файлі studio_signing_key.dpapi. Закритий ключ потрібен студії для
підписання ліцензій і маніфестів. DPAPI зменшує ризик використання
скопійованого файлу ключа на іншому обліковому записі Windows, оскільки
захист/розшифрування виконується засобами операційної системи з
контекстом користувача.

Алгоритм роботи
1. Шлях до ключа формується в профілі користувача через LOCALAPPDATA.
2. Якщо файл відсутній, генерується Ed25519-ключ і серіалізується у
   форматі PEM/PKCS8.
3. win32crypt.CryptProtectData захищає байти приватного ключа; маркер
   KEY_MAGIC додається для розпізнавання формату файлу.
4. Під час завантаження перевіряється маркер, win32crypt.CryptUnprotectData
   відновлює PEM, після чого ключ десеріалізується та перевіряється його
   тип.

Застосовується DPAPI без прапорця CRYPTPROTECT_LOCAL_MACHINE, тобто
використовується захист у контексті користувача за замовчуванням.
Це не є апаратним HSM і не захищає ключ від шкідливого коду, що вже
виконується з правами цього користувача. Файл у коді описано як
локальний демонстраційний ключ студії.

Фрагмент вихідного коду:

```python
import os
from pathlib import Path
from pathlib import PurePosixPath

import win32crypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

KEY_MAGIC = b"USB-DRM-STUDIO-KEY-V1\x00"


def _key_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise RuntimeError(
            "LOCALAPPDATA is not set; cannot store Studio signing key."
        )
    return Path(local_app_data) / "USB DRM Studio" / "studio_signing_key.dpapi"


def load_studio_private_key() -> Ed25519PrivateKey:
    path = _key_path()
    try:
        protected = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        private_key = Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        protected = KEY_MAGIC + win32crypt.CryptProtectData(
            private_pem,
            "USB DRM Studio local demonstration signing key",
            None,
            None,
            None,
            0,
        )
        try:
            with path.open("xb") as key_file:
                key_file.write(protected)
        except FileExistsError:
            protected = path.read_bytes()

    if not protected.startswith(KEY_MAGIC):
        raise ValueError(f"Invalid Studio signing key file: {path}")
    _, private_pem = win32crypt.CryptUnprotectData(
        protected[len(KEY_MAGIC):], None, None, None, 0
    )
    key = serialization.load_pem_private_key(
        private_pem, password=None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Studio signing key is not an Ed25519 private key.")
    return key
```


ЛІСТИНГ 4. МАНІФЕСТ ЦІЛІСНОСТІ ДИСТРИБУТИВА
Файли-джерела: src/protection/distribution_manifest.py;
src/protection/integrity.py

Призначення модуля
Маніфест пов'язує перелік файлів або зашифрований payload із їхніми
SHA-256-хешами, версією, продуктом і точкою входу. Ed25519-підпис
дозволяє перевірити, що записи маніфесту створено власником довіреного
закритого ключа. Перевірка хешів виявляє пошкодження чи модифікацію
файлів, а перевірка підпису — спробу замінити хеші в самому маніфесті.

Алгоритм роботи
1. Для звичайного маніфесту кожен файл під деревом дистрибутива
   хешується SHA-256 блоками по 1 MiB. У JSON записуються відносний шлях
   і digest.
2. Маніфест канонізується: ключі JSON упорядковуються, пробіли
   нормалізуються. Закритий Ed25519-ключ підписує канонічне тіло разом
   із доменним префіксом.
3. Перевіряльник звіряє версію/продукт/точку входу, перевіряє підпис,
   безпечно розбирає відносні шляхи, повторно обчислює SHA-256 та
   відхиляє відсутні або змінені файли.
4. Для зашифрованого дистрибутива версії 2 маніфест містить хеш
   distribution.payload; окремий лаунчерний integrity-manifest містить
   хеш EXE. Лаунчер перевіряє свій маніфест у каталозі Security до
   запуску дочірньої програми.

Отже, контроль охоплює як компонентний склад відкритого bundle, так і
зашифрований файл та виконуваний файл лаунчера. Підпис не шифрує дані:
він забезпечує автентичність записів цілісності.

Фрагмент вихідного коду:

```python
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

DISTRIBUTION_DOMAIN = b"USB-DRM-DISTRIBUTION-V1\x00"
MANIFEST_NAME = "distribution.integrity.json"
CONFIG_NAME = "protected_distribution.json"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _sign_distribution_body(
    bundle_root: Path,
    body: dict,
    private_key: Ed25519PrivateKey,
) -> None:
    signature = private_key.sign(
        DISTRIBUTION_DOMAIN + _canonical(body)
    )
    (bundle_root / "distribution.integrity.json").write_text(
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
    if not entry_file.is_file() or not entry_file.is_relative_to(
        distribution_root
    ):
        raise FileNotFoundError(
            "Distribution entry-point executable was not found."
        )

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
```


ЛІСТИНГ 5. ФОНОВИЙ WMI-МОНІТОРИНГ ПРИСУТНОСТІ НОСІЯ
Файл-джерело: src/protection/protection_engine.py

Призначення модуля
ProtectionEngine підтримує прив'язку не лише на момент запуску, а й
під час роботи захищеної програми. Фоновий потік із власною ініціалізацією
COM періодично повторно опитує WMI, порівнює набір доступних HWID з
ідентифікатором носія, який пройшов перевірку ліцензії, та припиняє
дочірній процес у разі вилучення пристрою.

Алгоритм роботи
1. Потік викликає pythoncom.CoInitialize(), оскільки WMI/COM має бути
   ініціалізовано окремо в кожному потоці, що його використовує.
2. Кожну секунду отримується актуальний список USB-пристроїв та їхніх
   HWID. Раз на десять циклів додатково перевіряється цілісність
   контрольованого виконуваного файлу, якщо заданий шлях до нього.
3. Якщо цільовий HWID відсутній, спочатку викликається завершення
   дочірнього процесу (terminate із резервним kill після тайм-ауту),
   після чого os._exit(1) аварійно завершує процес захисту.
4. Помилка повторної перевірки також призводить до припинення дочірнього
   процесу та аварійного виходу. У штатному завершенні потоку COM
   звільняється викликом CoUninitialize().

Фрагмент вихідного коду:

```python
import ctypes
import os
import time
from pathlib import Path

import pythoncom


def _monitor_loop(self):
    try:
        pythoncom.CoInitialize()
    except Exception as exc:
        print(
            f"[ЗАХИСТ] Не вдалося ініціалізувати COM: {exc}",
            flush=True,
        )
        os._exit(1)

    try:
        thread_ext = USBDeviceExtractor()
        integrity_check_counter = 0
        while self._is_running:
            try:
                time.sleep(1)
                integrity_check_counter += 1
                if (
                    self.integrity_filename
                    and integrity_check_counter % 10 == 0
                ):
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

                current_devs = thread_ext.get_usb_devices()
                current_hwids = {
                    self._get_device_hwid(device)
                    for device in current_devs
                }
                if self._target_usb_hwid not in current_hwids:
                    self._terminate_protected_child_process()
                    print(
                        "[ЗАХИСТ] USB-носій вилучено! "
                        "Екстрене завершення.",
                        flush=True,
                    )
                    os._exit(1)
            except Exception:
                self._terminate_protected_child_process()
                print(
                    "[ЗАХИСТ] Помилка повторної перевірки цілісності "
                    "або USB.",
                    flush=True,
                )
                os._exit(1)
    finally:
        pythoncom.CoUninitialize()
```


ЛІСТИНГ 6. ЗАХИСНИЙ ЗАВАНТАЖУВАЧ І ЗАПУСК ДОЧІРНЬОГО EXE
Файл-джерело: src/usb_protected_launcher.py
Пов'язаний модуль: src/protection/distribution_manifest.py

Призначення модуля
Лаунчер координує пошук авторизованої USB-ліцензії, первинну перевірку
цілісності, запуск механізму захищеної сесії та старт цільової програми.
Це дає змогу захищати сторонній EXE як незмінений бінарний файл:
контроль і підготовка середовища виконуються окремою оболонкою, а не
модифікацією вихідного EXE.

Алгоритм роботи
1. Блок запуску модуля викликає find_authorized_usb_license(), яка
   повертає шлях до ліцензії та довірений відкритий ключ або повідомляє,
   що носій не знайдений.
2. Для зібраного лаунчера перевіряється підписаний маніфест виконуваного
   файла; у сценарії безпосереднього запуску також перевіряється, що
   шлях лаунчера лежить на тому самому томі, що й ліцензія.
3. secure_run() виконує перевірку ліцензії та запускає моніторинг
   присутності USB. Його callback далі перевіряє підписаний маніфест
   лаунчера в Security.
4. open_encrypted_distribution() перевіряє підпис маніфесту й SHA-256
   payload, виводить ключ через HKDF, автентифіковано розшифровує
   AES-GCM та розпаковує файли до TemporaryDirectory.
5. subprocess.Popen запускає дочірній EXE з тимчасового каталогу.
   Після завершення процесу контекст тимчасового каталогу закривається,
   а тимчасові файли очищаються.

У поточному коді перевірка на знімний тип тому через GetDriveTypeW не
реалізована. Наявна перевірка шляху підтверджує розміщення лаунчера на
томі з ліцензією, але сама по собі не доводить, що тип тому — removable.
Також файли не виконуються «в пам'яті»: вони розшифровуються на диск у
тимчасовий ізольований каталог, звідки запускається дочірній процес.

Фрагмент вихідного коду:

```python
import subprocess
import sys
from pathlib import Path


def _require_launcher_on_license_volume(
    launcher_path: Path,
    license_path: Path,
) -> None:
    volume_root = license_path.resolve().parent
    if volume_root.name.casefold() == "security":
        volume_root = volume_root.parent
    if not launcher_path.resolve().is_relative_to(volume_root):
        raise PermissionError(
            "Запускайте комплект із авторизованого USB-носія."
        )


def gui_main_callback(_session_token: str) -> None:
    launcher_path = (
        Path(sys.executable).resolve()
        if getattr(sys, "frozen", False)
        else Path(__file__).resolve()
    )
    if _ACTIVE_LICENSE_MATCH is None:
        raise RuntimeError("No authorized USB license is available.")

    security_directory = _ACTIVE_LICENSE_MATCH.path.resolve().parent
    if launcher_path.name.casefold() != LAUNCHER_NAME.casefold():
        _require_launcher_on_license_volume(
            launcher_path,
            _ACTIVE_LICENSE_MATCH.path,
        )

    distribution_payload = (
        security_directory / ENCRYPTED_DISTRIBUTION_NAME
    )
    if not distribution_payload.is_file():
        raise FileNotFoundError(
            "Захищений комплект у папці Security не знайдено."
        )

    public_key = _ACTIVE_LICENSE_MATCH.public_key
    if public_key is None:
        raise RuntimeError(
            "Protected distribution has no trusted local public key."
        )
    _require_launcher_on_license_volume(
        launcher_path,
        _ACTIVE_LICENSE_MATCH.path,
    )
    verify_executable_integrity(
        launcher_path,
        public_key,
        manifest_path=security_directory / LAUNCHER_MANIFEST_NAME,
        expected_file_name=LAUNCHER_NAME,
    )

    license_data = _ACTIVE_LICENSE_MATCH.path.read_text(
        encoding="ascii"
    ).strip()
    with open_encrypted_distribution(
        security_directory,
        public_key,
        _ACTIVE_LICENSE_MATCH.product_id,
        license_data,
    ) as executable:
        process = subprocess.Popen(
            [str(executable)],
            cwd=executable.parent,
        )
        register_protected_child_process(process)
        try:
            return_code = process.wait()
        finally:
            register_protected_child_process(None)
    if return_code:
        raise RuntimeError(
            f"Protected program exited with status {return_code}."
        )
```

Зауваження: наведено основний callback запуску. У повному модулі перед
ним оголошуються імпортовані залежності, константи та стан
_ACTIVE_LICENSE_MATCH; фактична точка входу — блок
if __name__ == "__main__", який знаходить ліцензію, перевіряє стартовий
EXE та передає callback у secure_run().


ВИСНОВОК
Розглянуті модулі реалізують багаторівневу модель захисту: ідентифікацію
носія за набором апаратних і логічних ознак, перевірку ліцензії за
асиметричним підписом, локальне зберігання ключа через DPAPI, контроль
цілісності маніфестами, шифрування дистрибутива AES-GCM та постійний
контроль наявності USB-носія під час виконання. Зазначені механізми
працюють у межах поточної реалізації та не повинні трактуватися як
перевірки, яких у коді немає (зокрема перевірка типу тома через
GetDriveTypeW або виконання payload без запису тимчасових файлів).
