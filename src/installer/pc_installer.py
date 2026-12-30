import base64
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import pythoncom

from src.core.license_locator import find_authorized_usb_license
from src.protection.integrity import verify_executable_integrity
from src.ui.window_icon import set_application_icon

PRODUCT_ID = "USB_DRM_PROTECTION_STUDIO"
DISPLAY_NAME = "USB DRM Protection Studio"
DEFAULT_INSTALL_PATH = (
    Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    / "Programs"
    / "USB DRM Protection Studio"
)
STUDIO_EXECUTABLE = "protection_studio_gui.exe"
APPLICATION_ICON = "app_icon.ico"
USER_GUIDE_FILENAME = "User Guide.txt"
USER_GUIDE_PAYLOAD_FILENAME = "user_guide.txt"
LEGACY_LAUNCHER_FILES = (
    "app_demo_gui.exe",
    "app_demo_gui.exe.integrity.json",
)
LEGACY_INSTALLER_FILES = ("uninstall.ps1", "User Guide.md")
MANIFEST_SUFFIX = ".integrity.json"
UNINSTALL_COMMAND_NAME = "uninstall.cmd"
INSTALL_MARKER_NAME = ".usbdrm-studio-install.json"
SHORTCUT_NAME = "USB DRM Protection Studio.lnk"
BACKGROUND = "#171a1f"
PANEL = "#222831"
TEXT = "#f2f4f7"
MUTED = "#a7b0bb"
ACCENT = "#00d084"


def get_payload_directory() -> Path:
    """Resolve bundled payload or the project's dist folder in source mode."""
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "payload"
    project_root = Path(__file__).resolve().parents[2]
    return project_root / "dist"


@dataclass(frozen=True)
class InstallPayload:
    studio: Path
    studio_manifest: Path
    icon: Path | None
    user_guide: Path


def _find_user_guide(payload_directory: Path) -> Path:
    bundled_guide = payload_directory / USER_GUIDE_PAYLOAD_FILENAME
    if bundled_guide.is_file():
        return bundled_guide

    if not getattr(sys, "frozen", False):
        source_guide = Path(__file__).resolve().parents[2] / "docs" / USER_GUIDE_PAYLOAD_FILENAME
        if source_guide.is_file():
            return source_guide

    raise FileNotFoundError(
        f"User guide was not found in setup payload: {payload_directory}"
    )


def find_install_payload(payload_directory: Path) -> InstallPayload:
    studio = payload_directory / STUDIO_EXECUTABLE
    studio_manifest = studio.with_name(studio.name + MANIFEST_SUFFIX)
    expected_files = (studio, studio_manifest)
    missing = [path.name for path in expected_files if not path.is_file()]
    if missing:
        raise FileNotFoundError(
            f"Studio setup payload is incomplete in {payload_directory}: "
            + ", ".join(missing)
        )
    verify_executable_integrity(studio)
    icon = payload_directory.parent / "icon" / APPLICATION_ICON
    return InstallPayload(
        studio,
        studio_manifest,
        icon if icon.is_file() else None,
        _find_user_guide(payload_directory),
    )


def _powershell_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _uninstaller_command() -> str:
    marker_name = _powershell_quote(INSTALL_MARKER_NAME)
    shortcut_name = _powershell_quote(SHORTCUT_NAME)
    product_id = _powershell_quote(PRODUCT_ID)
    powershell_script = f"""$ErrorActionPreference = 'Stop'
$install = [IO.Path]::GetFullPath($env:USB_DRM_INSTALL_DIR).TrimEnd('\\')
if ([string]::IsNullOrWhiteSpace($install) -or -not (Test-Path -LiteralPath $install -PathType Container)) {{
    throw 'Installation directory was not found.'
}}
$markerPath = Join-Path $install {marker_name}
if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) {{
    throw 'Install marker is missing; refusing to remove this folder.'
}}
$marker = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
if ($marker.product_id -ne {product_id}) {{
    throw 'Install marker does not identify USB DRM Protection Studio.'
}}
if ($marker.executable -ne 'protection_studio_gui.exe') {{
    throw 'Install marker contains an unexpected application filename.'
}}
$desktop = [Environment]::GetFolderPath('Desktop')
$shortcut = Join-Path $desktop {shortcut_name}
if (Test-Path -LiteralPath $shortcut -PathType Leaf) {{
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($shortcut)
    $expectedTarget = Join-Path $install $marker.executable
    if ($link.TargetPath -eq $expectedTarget) {{
        Remove-Item -LiteralPath $shortcut -Force
    }}
}}
$cleanupScript = @'
$ErrorActionPreference = 'Stop'
Start-Sleep -Seconds 2
$install = [IO.Path]::GetFullPath($env:USB_DRM_INSTALL_DIR).TrimEnd('\')
if (Test-Path -LiteralPath $install -PathType Container) {{
    Get-ChildItem -LiteralPath $install -Force |
        Remove-Item -Recurse -Force
    Remove-Item -LiteralPath $install -Force
}}
'@
$encodedCleanup = [Convert]::ToBase64String(
    [Text.Encoding]::Unicode.GetBytes($cleanupScript)
)
Start-Process -FilePath 'powershell.exe' -WorkingDirectory $env:TEMP `
    -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-EncodedCommand', $encodedCleanup
    )
Write-Output 'Uninstallation started.'
"""
    encoded_script = base64.b64encode(
        powershell_script.encode("utf-16le")
    ).decode("ascii")
    return f"""@echo off
setlocal
set "USB_DRM_INSTALL_DIR=%~dp0"
cd /d "%TEMP%"
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded_script}
if errorlevel 1 (
    echo Uninstallation failed. Review the PowerShell error above.
    pause
    exit /b 1
)
"""


def _check_writable(install_path: Path) -> None:
    install_path.mkdir(parents=True, exist_ok=True)
    if not install_path.is_dir():
        raise NotADirectoryError(f"Installation path is not a directory: {install_path}")
    probe_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=".secureusb-write-test-",
            dir=install_path,
            delete=False,
        ) as probe:
            probe_path = Path(probe.name)
    except OSError as exc:
        raise PermissionError(
            f"No write access to installation folder {install_path}: {exc}"
        ) from exc
    finally:
        if probe_path is not None:
            probe_path.unlink(missing_ok=True)


def _desktop_directory() -> Path:
    com_initialized = False
    try:
        pythoncom.CoInitialize()
        com_initialized = True
        import win32com.client

        desktop = win32com.client.Dispatch("WScript.Shell").SpecialFolders("Desktop")
        if desktop:
            return Path(desktop)
    except Exception as exc:
        logging.warning(
            "Could not resolve the Windows Desktop through COM; using fallback: %s",
            exc,
        )
    finally:
        if com_initialized:
            pythoncom.CoUninitialize()

    desktop = Path(os.path.expandvars(r"%USERPROFILE%\Desktop"))
    if not desktop.is_dir():
        desktop = Path.home() / "Desktop"
    return desktop


def _shortcut_icon_location(target: Path) -> str:
    icon_path = target.with_name(APPLICATION_ICON)
    return f"{icon_path if icon_path.is_file() else target},0"


def _create_desktop_shortcut(target: Path) -> Path:
    desktop = _desktop_directory()
    if not desktop.is_dir():
        raise FileNotFoundError(f"Desktop folder was not found: {desktop}")
    shortcut = desktop / SHORTCUT_NAME

    com_initialized = False
    try:
        pythoncom.CoInitialize()
        com_initialized = True
        import win32com.client

        shell = win32com.client.Dispatch("WScript.Shell")
        link = shell.CreateShortCut(str(shortcut))
        link.TargetPath = str(target)
        link.WorkingDirectory = str(target.parent)
        link.Description = DISPLAY_NAME
        link.IconLocation = _shortcut_icon_location(target)
        link.Save()
    except Exception as com_error:
        script = (
            "$shell = New-Object -ComObject WScript.Shell; "
            f"$link = $shell.CreateShortcut({_powershell_quote(str(shortcut))}); "
            f"$link.TargetPath = {_powershell_quote(str(target))}; "
            f"$link.WorkingDirectory = {_powershell_quote(str(target.parent))}; "
            f"$link.Description = {_powershell_quote(DISPLAY_NAME)}; "
            f"$link.IconLocation = {_powershell_quote(_shortcut_icon_location(target))}; "
            "$link.Save()"
        )
        try:
            subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    script,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as ps_error:
            raise RuntimeError(
                "Could not create the desktop shortcut through COM or PowerShell: "
                f"{com_error}; {ps_error}"
            ) from ps_error
    finally:
        if com_initialized:
            pythoncom.CoUninitialize()
    from src.protection.executable_icon import notify_executable_icon_changed

    notify_executable_icon_changed(shortcut)
    return shortcut


def install_application(
    payload_directory: Path,
    install_path: Path,
    *,
    overwrite: bool = False,
) -> Path:
    payload = find_install_payload(payload_directory)
    install_path = install_path.expanduser().resolve()
    previous_marker_path = install_path / INSTALL_MARKER_NAME
    previous_install_is_managed = False
    if previous_marker_path.is_file():
        try:
            previous_marker = json.loads(
                previous_marker_path.read_text(encoding="utf-8")
            )
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            previous_marker = None
        previous_install_is_managed = (
            isinstance(previous_marker, dict)
            and previous_marker.get("product_id") == PRODUCT_ID
            and previous_marker.get("executable") == STUDIO_EXECUTABLE
        )
    _check_writable(install_path)
    files_to_install = [
        (payload.studio, payload.studio.name),
        (payload.studio_manifest, payload.studio_manifest.name),
        (payload.user_guide, USER_GUIDE_FILENAME),
    ]
    if payload.icon is not None:
        files_to_install.append((payload.icon, payload.icon.name))
    collisions = [
        install_path / destination_name
        for _, destination_name in files_to_install
        if (install_path / destination_name).exists()
    ]
    if collisions and not overwrite:
        raise FileExistsError(
            "Installation would replace existing files: "
            + ", ".join(path.name for path in collisions)
        )

    try:
        with tempfile.TemporaryDirectory(
            prefix=".secureusb-install-",
            dir=install_path,
        ) as staging_directory:
            staging = Path(staging_directory)
            for source, destination_name in files_to_install:
                staged = staging / destination_name
                shutil.copy2(source, staged)
            for _, destination_name in files_to_install:
                staged = staging / destination_name
                if staged.suffix.lower() == ".exe":
                    verify_executable_integrity(staged)
            for _, destination_name in files_to_install:
                (staging / destination_name).replace(
                    install_path / destination_name
                )

        target_executable = install_path / STUDIO_EXECUTABLE
        marker = {
            "display_name": DISPLAY_NAME,
            "executable": target_executable.name,
            "product_id": PRODUCT_ID,
        }
        (install_path / INSTALL_MARKER_NAME).write_text(
            json.dumps(marker, indent=2) + "\n",
            encoding="utf-8",
        )
        (install_path / UNINSTALL_COMMAND_NAME).write_text(
            _uninstaller_command(),
            encoding="ascii",
        )
        verify_executable_integrity(target_executable)
        shortcut = _create_desktop_shortcut(target_executable)
        if overwrite and previous_install_is_managed:
            for legacy_filename in (
                *LEGACY_LAUNCHER_FILES,
                *LEGACY_INSTALLER_FILES,
            ):
                (install_path / legacy_filename).unlink(missing_ok=True)
        from src.protection.executable_icon import notify_executable_icon_changed

        for _, destination_name in files_to_install:
            installed_file = install_path / destination_name
            if installed_file.suffix.casefold() == ".exe":
                notify_executable_icon_changed(installed_file)
        notify_executable_icon_changed(shortcut)
    except OSError as exc:
        raise RuntimeError(
            f"Installation failed while writing to {install_path}: {exc}"
        ) from exc

    return target_executable


class PCInstallerWizard:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.payload_directory = get_payload_directory()
        self.install_path = tk.StringVar(value=str(DEFAULT_INSTALL_PATH))
        self.status_text = tk.StringVar(value="Готовий до встановлення.")
        root.title(f"{DISPLAY_NAME} — інсталятор")
        set_application_icon(root)
        root.geometry("650x410")
        root.resizable(False, False)
        root.configure(bg=BACKGROUND)

        self._build()

    def _build(self) -> None:
        content = tk.Frame(self.root, bg=BACKGROUND, padx=28, pady=24)
        content.pack(fill="both", expand=True)
        tk.Label(
            content,
            text="USB DRM PROTECTION STUDIO",
            bg=BACKGROUND,
            fg=ACCENT,
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w")
        tk.Label(
            content,
            text="Майстер встановлення",
            bg=BACKGROUND,
            fg=TEXT,
            font=("Segoe UI", 23, "bold"),
        ).pack(anchor="w", pady=(6, 3))
        tk.Label(
            content,
            text="Програма встановлюється на цей ПК. Для запуску та роботи "
                 "потрібен авторизований USB-ключ. Studio дозволяє готувати "
                 "власні навчальні USB-дистрибутиви.",
            bg=BACKGROUND,
            fg=MUTED,
            font=("Segoe UI", 10),
            wraplength=580,
            justify="left",
        ).pack(anchor="w", pady=(0, 20))

        path_panel = tk.Frame(content, bg=PANEL, padx=16, pady=14)
        path_panel.pack(fill="x")
        tk.Label(
            path_panel,
            text="Папка встановлення",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")
        path_row = tk.Frame(path_panel, bg=PANEL)
        path_row.pack(fill="x", pady=(9, 0))
        self.path_entry = ttk.Entry(path_row, textvariable=self.install_path)
        self.path_entry.pack(side="left", fill="x", expand=True, ipady=5)
        ttk.Button(path_row, text="Огляд…", command=self._browse).pack(
            side="left", padx=(8, 0)
        )
        tk.Label(
            content,
            text="Встановлення виконується для поточного облікового запису "
                 "Windows; права адміністратора зазвичай не потрібні.",
            bg=BACKGROUND,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=580,
            justify="left",
        ).pack(anchor="w", pady=(13, 0))

        self.status_label = tk.Label(
            content,
            textvariable=self.status_text,
            bg=BACKGROUND,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=580,
            justify="left",
        )
        self.status_label.pack(anchor="w", pady=(16, 0))

        actions = tk.Frame(content, bg=BACKGROUND)
        actions.pack(side="bottom", fill="x", pady=(18, 0))
        ttk.Button(actions, text="Скасувати", command=self.root.destroy).pack(
            side="right"
        )
        ttk.Button(actions, text="Встановити", command=self._install).pack(
            side="right",
            padx=(0, 9),
        )
        ttk.Button(
            actions,
            text="User Guide",
            command=self._open_user_guide,
        ).pack(side="left")

    def _open_user_guide(self) -> None:
        try:
            guide = _find_user_guide(self.payload_directory)
            os.startfile(str(guide))
        except OSError as exc:
            messagebox.showerror(
                "User Guide",
                f"Не вдалося відкрити інструкцію користування.\n\n{exc}",
            )

    def _browse(self) -> None:
        selected = filedialog.askdirectory(
            title="Виберіть папку встановлення",
            initialdir=self.install_path.get(),
            mustexist=False,
        )
        if selected:
            self.install_path.set(selected)

    def _install(self) -> None:
        raw_path = self.install_path.get().strip()
        if not raw_path:
            messagebox.showerror("Невірний шлях", "Вкажіть папку встановлення.")
            return
        target = Path(raw_path).expanduser()
        existing = [name for name in (
            STUDIO_EXECUTABLE,
            USER_GUIDE_FILENAME,
            *LEGACY_LAUNCHER_FILES,
            *LEGACY_INSTALLER_FILES,
            UNINSTALL_COMMAND_NAME,
        )
                    if (target / name).exists()]
        overwrite = False
        if existing:
            overwrite = messagebox.askyesno(
                "Оновлення встановлення",
                "У цій папці вже є файли програми. Замінити файли USB DRM Protection Studio?",
            )
            if not overwrite:
                return

        self.status_text.set("Перевіряю підписаний дистрибутив і доступ до папки…")
        self.status_label.configure(fg=ACCENT)
        self.root.update_idletasks()
        try:
            executable = install_application(
                self.payload_directory,
                target,
                overwrite=overwrite,
            )
        except Exception as exc:
            self.status_text.set(f"Помилка встановлення: {exc}")
            self.status_label.configure(fg="#ff5555")
            messagebox.showerror("Помилка встановлення", str(exc))
            return

        try:
            usb_license = find_authorized_usb_license(expected_product_id=None)
        except Exception as exc:
            self.status_text.set("Встановлення завершено; USB не вдалося перевірити.")
            self.status_label.configure(fg="#ffcc66")
            messagebox.showwarning(
                "Встановлення завершено",
                "Програму встановлено, але перевірка USB через WMI не вдалася.\n"
                "Переконайтеся, що WMI доступний, а потім підключіть "
                f"авторизований USB-накопичувач.\n\nДеталі: {exc}",
            )
            return

        if usb_license is not None:
            ready_message = "USB-ключ виявлено, система готова до запуску"
            self.status_text.set(ready_message)
            self.status_label.configure(fg=ACCENT)
            messagebox.showinfo(
                "Встановлення завершено",
                f"{ready_message}.\n\nЗапуск: {executable}",
            )
        else:
            insert_message = (
                "Встановлення завершено. Підключіть авторизований USB для "
                "перевірки або підготовки дистрибутива."
            )
            self.status_text.set(insert_message)
            self.status_label.configure(fg="#ffcc66")
            messagebox.showinfo(
                "Встановлення завершено",
                f"{insert_message}.\n\nЗапуск: {executable}",
            )


def main() -> int:
    if sys.platform != "win32":
        raise OSError("USB DRM Protection Studio setup is supported on Windows only.")
    root = tk.Tk()
    PCInstallerWizard(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        try:
            messagebox.showerror("Помилка інсталятора", str(exc))
        except tk.TclError:
            if sys.stderr is not None:
                print(f"[PC INSTALLER] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
