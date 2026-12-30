import base64
import json
import logging
import queue
import re
import shutil
import sys
import threading
import tempfile
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import pythoncom

from src.core.crypto_vault import CryptoVault
from src.core.hardware_extractor import USBDeviceExtractor
from src.core.studio_keys import load_studio_private_key, studio_public_key_bytes
from src.core.license_locator import find_authorized_usb_license
from src.protection.distribution_manifest import (
    CONFIG_NAME,
    ENCRYPTED_DISTRIBUTION_NAME,
    MANIFEST_NAME,
    create_encrypted_distribution,
    open_encrypted_distribution,
)
from src.protection.integrity import verify_executable_integrity
from src.protection.integrity import create_integrity_manifest
from src.protection.executable_icon import (
    copy_executable_icon,
    notify_executable_icon_changed,
)
from src.ui.window_icon import set_application_icon

APP_NAME = "USB DRM Protection Studio"
LAUNCHER_NAME = "usb_protected_launcher.exe"
LAUNCHER_MANIFEST_NAME = f"{LAUNCHER_NAME}.integrity.json"
LEGACY_LAUNCHER_NAMES = ("app_demo_gui.exe",)
DISTRIBUTION_DIRECTORY = "ProtectedDistribution"
BACKGROUND = "#061226"
PANEL = "#10203a"
TEXT = "#edf2f7"
MUTED = "#a9c2e8"
GREEN = "#00e0ad"
RED = "#ff5364"
CYAN = "#48a8ff"
CARD_BORDER = "#1d5ca8"
TOPBAR = "#081529"
DEFAULT_PRODUCT_ID = "SECURE_APP_V1"


def scan_usb_devices() -> list[dict]:
    com_initialized = False
    try:
        pythoncom.CoInitialize()
        com_initialized = True
        extractor = USBDeviceExtractor()
        if extractor._wmi_conn is None:
            raise RuntimeError("WMI could not be initialized.")
        return extractor.get_usb_devices(include_ineligible=True)
    finally:
        if com_initialized:
            pythoncom.CoUninitialize()


def device_hwid(device: dict) -> str:
    return CryptoVault.generate_hwid_fingerprint(
        device["SerialNumber"],
        device["PNPDeviceID"],
        device["Size"],
        device["BytesPerSector"],
        device["TotalSectors"],
        device["VolumeSerialNumbers"],
    )


def _validate_product_id(product_id: str) -> str:
    product_id = product_id.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", product_id):
        raise ValueError(
            "Product ID має містити 1–64 символи: латиницю, цифри, '.', '_' або '-'."
        )
    return product_id


def _resolve_source(source: Path, entry_executable: Path | None) -> tuple[Path, str]:
    source = source.expanduser().resolve()
    if source.is_file():
        raise ValueError("Виберіть папку з дистрибутивом, а не окремий файл.")
    if not source.is_dir():
        raise FileNotFoundError(f"Вибраний дистрибутив не знайдено: {source}")
    if entry_executable is None:
        raise ValueError("Для папки виберіть EXE-файл, який слід запускати.")
    entry_executable = entry_executable.expanduser().resolve()
    if (
        not entry_executable.is_file()
        or entry_executable.suffix.lower() != ".exe"
        or not entry_executable.is_relative_to(source)
    ):
        raise ValueError("EXE точки входу має бути всередині вибраної папки.")
    return source, entry_executable.relative_to(source).as_posix()


def _validate_source_destination(source: Path, destination: Path) -> None:
    source = source.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if source.is_relative_to(destination) or destination.is_relative_to(source):
        raise ValueError(
            "Папка дистрибутива не може збігатися з USB-носієм або бути "
            "всередині/над ним. Виберіть вихідну папку поза цільовим USB."
        )


def _copy_distribution(
    source: Path,
    entry_executable: Path | None,
    destination: Path,
) -> str:
    resolved_source, entry_point = _resolve_source(source, entry_executable)
    source_root = resolved_source
    _validate_source_destination(source_root, destination)
    for path in source_root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Symbolic links are not supported: {path}")
        relative = path.relative_to(source_root)
        target = destination / relative
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    return entry_point


def _remove_path(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def provision_usb_distribution(
    device: dict,
    destination: Path,
    source: Path,
    entry_executable: Path | None,
    days_valid: int,
    product_id: str,
    launcher: Path,
    launcher_manifest: Path,
    *,
    overwrite: bool = False,
) -> Path:
    if days_valid < 1 or days_valid > 36500:
        raise ValueError("Термін дії має бути від 1 до 36500 днів.")
    product_id = _validate_product_id(product_id)
    if not destination.is_dir():
        raise FileNotFoundError(f"USB-том недоступний: {destination}")
    resolved_source, entry_point = _resolve_source(source, entry_executable)
    _validate_source_destination(resolved_source, destination)
    entry_relative = Path(*Path(entry_point).parts)
    if entry_relative.parts[0].casefold() == "security":
        raise ValueError("Вихідна програма не може зберігатися в папці Security.")
    verify_executable_integrity(launcher, manifest_path=launcher_manifest)
    hwid = device_hwid(device)
    private_key = load_studio_private_key()
    public_bytes = studio_public_key_bytes(private_key)

    security_files = (
        Path("Security") / "license.key",
        Path("Security") / "license.pub",
        Path("Security") / CONFIG_NAME,
        Path("Security") / MANIFEST_NAME,
        Path("Security") / ENCRYPTED_DISTRIBUTION_NAME,
        Path("Security") / LAUNCHER_MANIFEST_NAME,
    )
    stale_targets = [
        destination / LAUNCHER_NAME,
        destination / LAUNCHER_MANIFEST_NAME,
        *(destination / name for name in LEGACY_LAUNCHER_NAMES),
        *(
            destination / f"{name}.integrity.json"
            for name in LEGACY_LAUNCHER_NAMES
        ),
        destination / "license.key",
        destination / "license.pub",
        destination / CONFIG_NAME,
        destination / MANIFEST_NAME,
        destination / ENCRYPTED_DISTRIBUTION_NAME,
        destination / DISTRIBUTION_DIRECTORY,
    ]
    old_config_path = destination / "Security" / CONFIG_NAME
    if not old_config_path.is_file():
        old_config_path = destination / CONFIG_NAME
    if old_config_path.is_file():
        try:
            previous_config = json.loads(old_config_path.read_text(encoding="utf-8"))
            previous_entry = Path(previous_config["entry_point"])
            if previous_entry.parts and previous_entry.parts[0] == DISTRIBUTION_DIRECTORY:
                stale_targets.append(destination / previous_entry.name)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise RuntimeError(
                f"Existing protected distribution configuration is invalid: {exc}"
            ) from exc

    source_files: list[Path] = []
    for path in sorted(resolved_source.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Symbolic links are not supported: {path}")
        if not path.is_file():
            continue
        relative = path.relative_to(resolved_source)
        if relative.parts[0].casefold() == "security":
            raise ValueError(
                "Вибрана папка програми вже містить Security; перейменуйте цю папку."
            )
        source_files.append(relative)

    relative_outputs = [
        relative
        for relative in source_files
        if relative != entry_relative and relative.suffix.casefold() != ".exe"
    ]
    relative_outputs.extend(security_files)
    relative_outputs.append(entry_relative)
    relative_outputs = list(dict.fromkeys(relative_outputs))
    managed_targets = [destination / relative for relative in relative_outputs]
    cleanup_targets = [
        target for target in stale_targets
        if target not in managed_targets
        and target != destination / "Security"
    ]
    cleanup_targets.extend(
        destination / relative
        for relative in source_files
        if relative.suffix.casefold() == ".exe" and relative != entry_relative
    )
    targets = list(dict.fromkeys(managed_targets + cleanup_targets))
    existing = [
        str(target.relative_to(destination))
        for target in targets
        if target.exists()
    ]
    if existing and not overwrite:
        raise FileExistsError(
            "USB already contains protected distribution files: "
            + ", ".join(existing[:12])
        )

    with tempfile.TemporaryDirectory(
        prefix=".usbdrm-studio-stage-",
        dir=destination,
    ) as temp_name:
        stage = Path(temp_name)
        security_stage = stage / "Security"
        security_stage.mkdir()
        staged_distribution = security_stage / DISTRIBUTION_DIRECTORY
        staged_distribution.mkdir()
        entry_point = _copy_distribution(
            source, entry_executable, staged_distribution
        )
        payload = CryptoVault.create_license_payload(
            hwid, product_id, days_valid=days_valid
        )
        signed_license = CryptoVault.sign_license(payload, private_key)
        create_encrypted_distribution(
            security_stage,
            DISTRIBUTION_DIRECTORY,
            entry_point,
            product_id,
            signed_license,
            private_key,
        )
        shutil.rmtree(staged_distribution)
        (security_stage / "license.pub").write_text(
            base64.b64encode(public_bytes).decode("ascii") + "\n",
            encoding="ascii",
        )
        (security_stage / "license.key").write_text(
            signed_license, encoding="ascii"
        )
        staged_launcher = stage / entry_relative
        staged_launcher.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(launcher, staged_launcher)
        staged_launcher_manifest = security_stage / LAUNCHER_MANIFEST_NAME
        copy_executable_icon(resolved_source / entry_relative, staged_launcher)
        create_integrity_manifest(
            staged_launcher,
            private_key,
            manifest_path=staged_launcher_manifest,
            file_name=LAUNCHER_NAME,
        )
        verify_executable_integrity(
            staged_launcher,
            private_key.public_key(),
            manifest_path=staged_launcher_manifest,
            expected_file_name=LAUNCHER_NAME,
        )
        for relative in relative_outputs:
            if (
                relative == entry_relative
                or relative.parts[0].casefold() == "security"
                or relative.suffix.casefold() == ".exe"
            ):
                continue
            source_file = resolved_source / relative
            staged_file = stage / relative
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_file, staged_file)

        backup_directory = stage / "previous"
        backup_directory.mkdir()
        installed: list[Path] = []
        try:
            for target in targets:
                if target.exists():
                    backup_path = backup_directory / target.relative_to(destination)
                    backup_path.parent.mkdir(parents=True, exist_ok=True)
                    target.replace(backup_path)
            for relative in relative_outputs:
                staged_path = stage / relative
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                staged_path.replace(target)
                installed.append(target)
        except Exception:
            for target in reversed(installed):
                _remove_path(target)
            for backup in sorted(
                backup_directory.rglob("*"),
                key=lambda path: len(path.parts),
            ):
                if backup.is_file():
                    target = destination / backup.relative_to(backup_directory)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    backup.replace(target)
            raise

    launcher_path = destination / entry_relative
    launcher_path.touch()
    notify_executable_icon_changed(launcher_path)
    return launcher_path


def validate_protected_usb() -> tuple[bool, str]:
    match = find_authorized_usb_license(expected_product_id=None)
    if match is None:
        return False, "Підробка/Клон — чинну ліцензію на USB не знайдено."
    if match.public_key is None:
        return False, "Для локальної ліцензії відсутній файл license.pub."
    try:
        license_data = match.path.read_text(encoding="ascii").strip()
        with open_encrypted_distribution(
            match.path.parent,
            match.public_key,
            expected_product_id=match.product_id,
            license_data=license_data,
        ):
            pass
    except (OSError, RuntimeError, ValueError) as exc:
        return False, f"Підробка/Клон — перевірка файлів не пройдена: {exc}"
    return True, f"Автентичний: {match.device_model}, Product ID {match.product_id}."


class ProtectionStudio:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.payload_directory = self._payload_directory()
        self.launcher_path = self.payload_directory / LAUNCHER_NAME
        self.launcher_manifest_path = self.payload_directory / LAUNCHER_MANIFEST_NAME
        self.source_path = tk.StringVar()
        self.source_status = tk.StringVar(value="Дистрибутив ще не вибрано.")
        self.days_valid = tk.StringVar(value="365")
        self.product_id = tk.StringVar(value=DEFAULT_PRODUCT_ID)
        self.device_choice = tk.StringVar(value="")
        self.status = tk.StringVar(value="Готово. Оновіть список USB-носіїв.")
        self.devices: list[dict] = []
        self.ui_icons: list[tk.PhotoImage] = []
        self.provision_results: queue.Queue[tuple[Path | None, Exception | None]] = (
            queue.Queue()
        )
        self.root.title(APP_NAME)
        set_application_icon(self.root)
        self.root.geometry("1360x760")
        self.root.minsize(1120, 680)
        self.root.configure(bg=BACKGROUND)
        self._configure_styles()
        self._build()
        self.root.after(250, self.refresh_devices)

    @staticmethod
    def _payload_directory() -> Path:
        if getattr(sys, "frozen", False):
            return Path(sys._MEIPASS) / "payload"
        return Path(__file__).resolve().parents[2] / "dist"

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "TCombobox",
            fieldbackground="#0a172b",
            background="#152b4b",
            foreground=TEXT,
            arrowcolor=TEXT,
            bordercolor="#315c91",
            lightcolor="#315c91",
            darkcolor="#315c91",
            padding=(9, 7),
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", "#0a172b")],
            foreground=[("readonly", TEXT)],
            selectbackground=[("readonly", "#0a172b")],
            selectforeground=[("readonly", TEXT)],
        )
        style.configure(
            "TEntry",
            fieldbackground="#0a172b",
            foreground=TEXT,
            insertcolor=TEXT,
            bordercolor="#315c91",
            lightcolor="#315c91",
            darkcolor="#315c91",
            padding=(9, 7),
        )
        style.configure(
            "TButton",
            background="#162b4a",
            foreground=TEXT,
            bordercolor="#315c91",
            lightcolor="#315c91",
            darkcolor="#315c91",
            padding=(12, 8),
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TButton",
            background=[("active", "#204477"), ("pressed", "#17385f")],
            foreground=[("disabled", "#69809f")],
        )

    def _section(
        self,
        parent: tk.Widget,
        title: str,
        number: str,
        icon_name: str,
    ) -> tk.Frame:
        card = tk.Frame(
            parent,
            bg=CARD_BORDER,
            padx=1,
            pady=1,
            highlightthickness=1,
            highlightbackground=CARD_BORDER,
        )
        card.pack(fill="x", pady=(0, 14))
        frame = tk.Frame(card, bg=PANEL, padx=17, pady=15)
        frame.pack(fill="both", expand=True)
        heading = tk.Frame(frame, bg=PANEL)
        heading.pack(fill="x", pady=(0, 9))
        icon = self._load_ui_icon(icon_name, 48)
        self.ui_icons.append(icon)
        tk.Label(
            heading,
            image=icon,
            bg=PANEL,
        ).pack(side="left", padx=(0, 10))
        tk.Label(
            heading,
            text=f"{number}. {title}",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 14, "bold"),
            justify="left",
            wraplength=470,
        ).pack(side="left", fill="x", expand=True)
        return frame

    def _load_ui_icon(self, name: str, size: int) -> tk.PhotoImage:
        icon_path = (
            Path(sys._MEIPASS) / "icon" / "png" / f"{name}_{size}x{size}.png"
            if getattr(sys, "frozen", False)
            else Path(__file__).resolve().parents[2]
            / "icon"
            / "png"
            / f"{name}_{size}x{size}.png"
        )
        return tk.PhotoImage(file=str(icon_path))

    @staticmethod
    def _copy_selection(widget: tk.Entry | tk.Text) -> None:
        try:
            selected_text = widget.selection_get()
        except tk.TclError:
            return
        widget.clipboard_clear()
        widget.clipboard_append(selected_text)

    def _add_copy_menu(self, widget: tk.Entry | tk.Text) -> None:
        menu = tk.Menu(widget, tearoff=False)
        menu.add_command(
            label="Копіювати",
            command=lambda: self._copy_selection(widget),
        )
        menu.add_command(
            label="Виділити все",
            command=lambda: (
                widget.tag_add("sel", "1.0", "end-1c")
                if isinstance(widget, tk.Text)
                else (widget.selection_range(0, "end"), widget.icursor("end"))
            ),
        )
        widget.bind(
            "<Button-3>",
            lambda event: menu.tk_popup(event.x_root, event.y_root),
        )
        widget.bind(
            "<Control-c>",
            lambda _event: self._copy_selection(widget) or "break",
        )
        widget.bind(
            "<Control-C>",
            lambda _event: self._copy_selection(widget) or "break",
        )
        widget.bind(
            "<Control-Insert>",
            lambda _event: self._copy_selection(widget) or "break",
        )
        widget.bind(
            "<Control-a>",
            lambda _event: self._select_all(widget),
        )

    def _create_copyable_text(
        self,
        parent: tk.Widget,
        *,
        height: int,
        font: tuple[str, int],
        foreground: str = TEXT,
    ) -> tk.Text:
        text = tk.Text(
            parent,
            height=height,
            wrap="word",
            bg="#0a172b",
            fg=foreground,
            insertbackground=TEXT,
            selectbackground="#2678ff",
            selectforeground="white",
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            font=font,
            padx=10,
            pady=7,
            undo=False,
        )
        text.bind("<KeyPress>", lambda event: self._readonly_text_key(event))
        text.bind("<Button-2>", lambda _event: "break")
        self._add_copy_menu(text)
        return text

    @staticmethod
    def _readonly_text_key(event: tk.Event) -> str | None:
        if event.state & 0x4 and event.keysym.lower() in {"c", "a", "insert"}:
            if event.keysym.lower() == "a":
                event.widget.tag_add("sel", "1.0", "end-1c")
                return "break"
            ProtectionStudio._copy_selection(event.widget)
            return "break"
        if event.keysym in {"Left", "Right", "Up", "Down", "Home", "End"}:
            return None
        return "break"

    @staticmethod
    def _set_text(text_widget: tk.Text, value: str) -> None:
        text_widget.configure(state="normal")
        text_widget.delete("1.0", "end")
        text_widget.insert("1.0", value)

    def _build(self) -> None:
        topbar = tk.Frame(self.root, bg=TOPBAR, height=92)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)
        brand = tk.Frame(topbar, bg=TOPBAR)
        brand.pack(side="left", fill="y", padx=(28, 12), pady=12)
        brand_icon_path = (
            Path(sys._MEIPASS) / "icon" / "icon_256x256.png"
            if getattr(sys, "frozen", False)
            else Path(__file__).resolve().parents[2]
            / "icon"
            / "icon_256x256.png"
        )
        self.brand_icon = tk.PhotoImage(file=str(brand_icon_path)).subsample(4, 4)
        tk.Label(brand, image=self.brand_icon, bg=TOPBAR).pack(side="left")
        brand_text = tk.Frame(brand, bg=TOPBAR)
        brand_text.pack(side="left", padx=(14, 0))
        tk.Label(
            brand_text,
            text="Control Panel",
            bg=TOPBAR,
            fg=TEXT,
            font=("Segoe UI", 19, "bold"),
        ).pack(anchor="w")
        tk.Label(
            brand_text,
            text="USB Security & Diagnostics",
            bg=TOPBAR,
            fg=MUTED,
            font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(1, 0))

        ready = tk.Frame(
            topbar,
            bg="#0d2039",
            highlightthickness=1,
            highlightbackground="#17385f",
            padx=13,
            pady=7,
        )
        ready.pack(side="right", padx=28)
        ready_icon = self._load_ui_icon("icon_shield_check", 16)
        self.ui_icons.append(ready_icon)
        tk.Label(ready, image=ready_icon, bg="#0d2039").pack(side="left")
        tk.Label(
            ready,
            text="Система готова",
            bg="#0d2039",
            fg=MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(7, 0))

        content = tk.Frame(self.root, bg=BACKGROUND, padx=20, pady=12)
        content.pack(fill="both", expand=True)
        columns = tk.Frame(content, bg=BACKGROUND)
        columns.pack(fill="both", expand=True)
        columns.grid_columnconfigure(0, weight=1, uniform="dashboard")
        columns.grid_columnconfigure(1, weight=1, uniform="dashboard")
        left_column = tk.Frame(columns, bg=BACKGROUND)
        left_column.grid(row=0, column=0, sticky="nsew", padx=(0, 9))
        right_column = tk.Frame(columns, bg=BACKGROUND)
        right_column.grid(row=0, column=1, sticky="nsew", padx=(9, 0))

        source = self._section(
            left_column, "Стороння програма для захисту", "1", "icon_folder"
        )
        tk.Label(
            source,
            text="Виберіть папку програми та її стартовий .exe. Studio скопіює "
                 "вміст папки на USB; для роботи потрібен portable-дистрибутив.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=530,
            justify="left",
        ).pack(anchor="w")
        row = tk.Frame(source, bg=PANEL)
        row.pack(fill="x", pady=(8, 0))
        ttk.Entry(row, textvariable=self.source_path).pack(
            side="left", fill="x", expand=True, ipady=5
        )
        self.source_button = ttk.Button(row, text="Огляд", command=self._browse_source)
        self.source_button.pack(side="left", padx=(8, 0))
        tk.Label(
            source,
            textvariable=self.source_status,
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=530,
            justify="left",
        ).pack(anchor="w", pady=(7, 0))

        drive = self._section(
            right_column, "USB Drive Selector & Diagnostics", "2", "icon_usb_device"
        )
        drive_row = tk.Frame(drive, bg=PANEL)
        drive_row.pack(fill="x")
        self.device_combo = ttk.Combobox(
            drive_row,
            textvariable=self.device_choice,
            state="readonly",
        )
        self.device_combo.pack(side="left", fill="x", expand=True, ipady=4)
        self.device_combo.bind("<<ComboboxSelected>>", self._device_selected)
        ttk.Button(
            drive_row, text="Оновити список", command=self.refresh_devices
        ).pack(side="left", padx=(8, 0))
        self.device_details_text = self._create_copyable_text(
            drive,
            height=5,
            font=("Consolas", 9),
        )
        self.device_details_text.pack(anchor="w", fill="x", pady=(8, 7))
        self._set_text(self.device_details_text, "USB-носій не вибрано.")
        hwid_panel = tk.Frame(
            drive,
            bg="#082a38",
            highlightthickness=1,
            highlightbackground="#087c82",
            padx=10,
            pady=8,
        )
        hwid_panel.pack(fill="x")
        tk.Label(
            hwid_panel,
            text="✓  Hardware HWID",
            bg="#082a38",
            fg=GREEN,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        tk.Label(
            hwid_panel,
            text="HWID",
            bg="#082a38",
            fg="#4be5d2",
            font=("Consolas", 8),
        ).pack(anchor="w")
        self.hwid_text = self._create_copyable_text(
            hwid_panel,
            height=2,
            font=("Consolas", 8),
            foreground="#4be5d2",
        )
        self.hwid_text.configure(bg="#082a38")
        self.hwid_text.pack(anchor="w", fill="x", pady=(2, 0))
        self._set_text(self.hwid_text, "—")

        provision = self._section(
            left_column, "Захистити цей носій", "3", "icon_shield_guard"
        )
        license_row = tk.Frame(provision, bg=PANEL)
        license_row.pack(fill="x")
        tk.Label(
            license_row, text="Термін дії, днів", bg=PANEL, fg=MUTED
        ).pack(side="left")
        ttk.Entry(license_row, textvariable=self.days_valid, width=10).pack(
            side="left", padx=(8, 18), ipady=4
        )
        tk.Label(
            license_row, text="Product ID", bg=PANEL, fg=MUTED
        ).pack(side="left")
        self.product_id_entry = ttk.Entry(
            license_row, textvariable=self.product_id, width=25
        )
        self.product_id_entry.pack(side="left", padx=(8, 0), ipady=4)
        self._add_copy_menu(self.product_id_entry)
        self.provision_button = tk.Button(
            provision,
            text="Сформувати захищений дистрибутив",
            command=self.provision,
            bg="#009f82",
            fg="white",
            activebackground="#00bd9b",
            activeforeground=TEXT,
            relief="flat",
            padx=16,
            pady=12,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.provision_button.pack(fill="x", pady=(14, 0))
        tk.Label(
            provision,
            text="Буде створено копію дистрибутива, підписаний маніфест, "
                 "Ed25519-ліцензію та DRM-захищений лаунчер на USB.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=530,
            justify="left",
        ).pack(anchor="w", pady=(11, 0))

        validation = self._section(
            right_column, "Тест валідації", "4", "icon_shield_check"
        )
        self.validate_button = ttk.Button(
            validation,
            text="Перевірити захист вставленого носія",
            command=self.validate_usb,
        )
        self.validate_button.pack(fill="x", pady=(5, 2))

        status_panel = tk.Frame(
            content,
            bg=TOPBAR,
            highlightthickness=1,
            highlightbackground="#17385f",
            padx=13,
            pady=10,
        )
        status_panel.pack(fill="x", pady=(2, 12))
        self.status_label = tk.Label(
            status_panel,
            textvariable=self.status,
            bg=TOPBAR,
            fg=MUTED,
            font=("Segoe UI", 10, "bold"),
            wraplength=950,
            justify="left",
        )
        self.status_label.pack(anchor="w", fill="x")

    def _browse_source(self) -> None:
        self.entry_executable = None
        selected = filedialog.askdirectory(title="Виберіть папку дистрибутива")
        if not selected:
            return
        self.source_path.set(selected)
        path = Path(selected)
        if not path.is_dir():
            self.source_status.set("Шлях не існує.")
            return
        self.source_status.set("Папку вибрано. Виберіть EXE-файл точки входу.")
        entry = filedialog.askopenfilename(
            title="Виберіть EXE, який запускається після перевірки USB",
            initialdir=selected,
            filetypes=[("Windows executable", "*.exe")],
        )
        if entry:
            self.entry_executable = Path(entry)
            self.source_status.set(
                f"Папка: {path}  |  Точка входу: {self.entry_executable.name}"
            )
        else:
            self.entry_executable = None

    def refresh_devices(self) -> None:
        try:
            self.devices = scan_usb_devices()
        except Exception as exc:
            self.devices = []
            self.device_combo["values"] = ()
            self.device_choice.set("")
            self._set_text(
                self.device_details_text,
                "Помилка WMI: список пристроїв недоступний.",
            )
            self._set_text(self.hwid_text, "—")
            self.status.set(f"Не вдалося оновити USB: {exc}")
            self.status_label.configure(fg=RED)
            return
        choices = [
            f"{device['Model']} | {', '.join(device['LogicalDrives'])} | "
            f"{device['Size'] / (1024 ** 3):.1f} GB | S/N {device['SerialNumber']}"
            for device in self.devices
        ]
        self.device_combo["values"] = choices
        if choices:
            self.device_combo.current(0)
            self._show_device(self.devices[0])
            eligible = sum(
                bool(device["LogicalDrives"] and device["VolumeSerialNumbers"])
                for device in self.devices
            )
            self.status.set(
                f"Знайдено USB-пристроїв: {len(choices)}; "
                f"готових до захисту: {eligible}."
            )
            self.status_label.configure(fg=GREEN)
        else:
            self.device_choice.set("")
            self._set_text(
                self.device_details_text,
                "USB-носії з hardware ID та змонтованим томом не знайдено.",
            )
            self._set_text(self.hwid_text, "—")
            self.status.set("Підключіть USB-носій і оновіть список.")
            self.status_label.configure(fg=MUTED)

    def _device_selected(self, _event=None) -> None:
        index = self.device_combo.current()
        if 0 <= index < len(self.devices):
            self._show_device(self.devices[index])

    def _show_device(self, device: dict) -> None:
        volume_serials = device["VolumeSerialNumbers"]
        volume_status = (
            ", ".join(volume_serials)
            if volume_serials
            else "недоступний — перевірте файлову систему та підключення тому"
        )
        self._set_text(
            self.device_details_text,
            f"Модель: {device['Model']}\n"
            f"Томи: {', '.join(device['LogicalDrives'])}    "
            f"Об'єм: {device['Size'] / (1024 ** 3):.2f} GB\n"
            f"SerialNumber: {device['SerialNumber']}\n"
            f"PNPDeviceID: {device['PNPDeviceID']}\n"
            f"VolumeSerialNumber: {volume_status}",
        )
        self._set_text(
            self.hwid_text,
            device_hwid(device) if volume_serials else "Недоступний для прив'язки"
        )

    @staticmethod
    def _select_all(widget: tk.Entry | tk.Text) -> str:
        if isinstance(widget, tk.Text):
            widget.tag_add("sel", "1.0", "end-1c")
        else:
            widget.selection_range(0, "end")
            widget.icursor("end")
        return "break"

    def _selected_device(self) -> dict:
        index = self.device_combo.current()
        if not 0 <= index < len(self.devices):
            raise ValueError("Виберіть USB-пристрій зі списку.")
        device = self.devices[index]
        if not device["LogicalDrives"]:
            raise ValueError("Вибраний USB не має доступного змонтованого тому.")
        if not device["VolumeSerialNumbers"]:
            raise ValueError(
                "USB-пристрій знайдено, але Windows не надає серійний номер тому. "
                "Перевірте, чи том відформатований і доступний у Провіднику."
            )
        return device

    def provision(self) -> None:
        try:
            source = Path(self.source_path.get().strip())
            if not source.is_dir():
                raise FileNotFoundError("Виберіть наявну папку з дистрибутивом.")
            entry = getattr(self, "entry_executable", None)
            _resolve_source(source, entry)
            days = int(self.days_valid.get())
            product_id = _validate_product_id(self.product_id.get())
            device = self._selected_device()
            if not self.launcher_path.is_file() or not self.launcher_manifest_path.is_file():
                raise FileNotFoundError(
                    "Установлений DRM launcher або його маніфест відсутній. "
                    "Перевстановіть Studio з повним setup.exe."
                )
            verify_executable_integrity(self.launcher_path)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Неможливо сформувати дистрибутив", str(exc))
            return

        destination = Path(device["LogicalDrives"][0] + "\\")
        selected_entry_name = Path(entry).name if entry is not None else ""
        legacy_collisions = any(
            (destination / name).exists()
            for name in (
                LAUNCHER_NAME,
                LAUNCHER_MANIFEST_NAME,
                *LEGACY_LAUNCHER_NAMES,
                *(f"{name}.integrity.json" for name in LEGACY_LAUNCHER_NAMES),
                "license.key",
                "license.pub",
                CONFIG_NAME,
                MANIFEST_NAME,
                DISTRIBUTION_DIRECTORY,
                selected_entry_name,
                "Security",
            )
            if name
        )
        source_root = Path(self.source_path.get().strip()).resolve()
        source_collisions = any(
            (destination / path.relative_to(source_root)).exists()
            for path in source_root.rglob("*")
            if path.is_file()
        )
        collisions = legacy_collisions or source_collisions
        overwrite = False
        if collisions:
            overwrite = messagebox.askyesno(
                "Замінити комплект?",
                "На вибраному USB уже є захищений комплект. "
                "Підтвердьте його повну заміну.",
            )
            if not overwrite:
                return
        self.status.set("Копіювання та підпис дистрибутива… Не від'єднуйте USB.")
        self.status_label.configure(fg=CYAN)
        self.provision_button.configure(state="disabled")
        threading.Thread(
            target=self._provision_worker,
            args=(
                device,
                destination,
                source,
                entry,
                days,
                product_id,
            ),
            kwargs={"overwrite": overwrite},
            daemon=True,
        ).start()
        self.root.after(100, self._poll_provision_result)

    def _provision_worker(
        self,
        device: dict,
        destination: Path,
        source: Path,
        entry: Path | None,
        days: int,
        product_id: str,
        overwrite: bool,
    ) -> None:
        try:
            output = provision_usb_distribution(
                device,
                destination,
                source,
                entry,
                days,
                product_id,
                self.launcher_path,
                self.launcher_manifest_path,
                overwrite=overwrite,
            )
        except Exception as exc:
            self.provision_results.put((None, exc))
        else:
            self.provision_results.put((output, None))

    def _poll_provision_result(self) -> None:
        try:
            output, error = self.provision_results.get_nowait()
        except queue.Empty:
            self.root.after(100, self._poll_provision_result)
            return
        self.provision_button.configure(state="normal")
        if error is not None:
            self.status.set(f"Помилка підготовки USB: {error}")
            self.status_label.configure(fg=RED)
            messagebox.showerror("Помилка захисту носія", str(error))
            return
        if output is None:
            self.status.set("Інсталятор не повернув шлях до USB-лаунчера.")
            self.status_label.configure(fg=RED)
            messagebox.showerror(
                "Помилка захисту носія",
                "Носій не підтвердив завершення копіювання.",
            )
            return
        success = "Носій успішно захищено та підготовлено до використання!"
        self.status.set(success)
        self.status_label.configure(fg=GREEN)
        messagebox.showinfo(
            "USB підготовлено",
            f"{success}\n\nЗапускайте {output.name} з підготовленої флешки.",
        )

    def validate_usb(self) -> None:
        try:
            authentic, message = validate_protected_usb()
        except Exception as exc:
            authentic = False
            message = f"Підробка/Клон — перевірка завершилася помилкою: {exc}"
        self.status.set(message)
        self.status_label.configure(fg=GREEN if authentic else RED)
        if authentic:
            messagebox.showinfo("Перевірка USB", message)
        else:
            messagebox.showerror("Перевірка USB", message)

def main() -> int:
    if sys.platform != "win32":
        raise OSError("USB DRM Protection Studio is supported on Windows only.")
    root = tk.Tk()
    ProtectionStudio(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        logging.exception("Protection Studio failed to start")
        try:
            messagebox.showerror("Помилка запуску Studio", str(exc))
        except tk.TclError:
            if sys.stderr is not None:
                print(f"[USB DRM STUDIO] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
