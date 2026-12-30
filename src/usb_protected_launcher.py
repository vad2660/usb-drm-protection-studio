import subprocess
import sys
import tkinter as tk
from pathlib import Path

from src.core.license_locator import find_authorized_usb_license
from src.protection.distribution_manifest import (
    ENCRYPTED_DISTRIBUTION_NAME,
    open_encrypted_distribution,
)
from src.protection.integrity import verify_executable_integrity
from src.protection.protection_engine import (
    register_protected_child_process,
    secure_run,
)

LAUNCHER_NAME = "usb_protected_launcher.exe"
LAUNCHER_MANIFEST_NAME = f"{LAUNCHER_NAME}.integrity.json"
_ACTIVE_LICENSE_MATCH = None
STARTUP_BLOCKED_MESSAGE = (
    "Дане програмне забезпечення прив'язане до оригінального "
    "дистрибутивного накопичувача та не може виконуватися з локального "
    "диска або стороннього носія.Будь ласка, вставте авторизований "
    "USB-накопичувач та запустіть програму безпосередньо з нього."
)


def _require_launcher_on_license_volume(
    launcher_path: Path,
    license_path: Path,
) -> None:
    volume_root = license_path.resolve().parent
    if volume_root.name.casefold() == "security":
        volume_root = volume_root.parent
    if not launcher_path.resolve().is_relative_to(volume_root):
        raise PermissionError(
            "Захищений комплект скопійовано з ліцензійного USB. "
            "Запускайте його з авторизованої флешки."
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
    distribution_payload = security_directory / ENCRYPTED_DISTRIBUTION_NAME
    if distribution_payload.is_file():
        license_public_key = _ACTIVE_LICENSE_MATCH.public_key
        if license_public_key is None:
            raise RuntimeError("Protected distribution has no trusted local public key.")
        _require_launcher_on_license_volume(
            launcher_path,
            _ACTIVE_LICENSE_MATCH.path,
        )
        verify_executable_integrity(
            launcher_path,
            license_public_key,
            manifest_path=security_directory / LAUNCHER_MANIFEST_NAME,
            expected_file_name=LAUNCHER_NAME,
        )
        license_data = _ACTIVE_LICENSE_MATCH.path.read_text(encoding="ascii").strip()
        with open_encrypted_distribution(
            security_directory,
            _ACTIVE_LICENSE_MATCH.public_key,
            _ACTIVE_LICENSE_MATCH.product_id,
            license_data,
        ) as executable:
            process = subprocess.Popen([str(executable)], cwd=executable.parent)
            register_protected_child_process(process)
            try:
                return_code = process.wait()
            finally:
                register_protected_child_process(None)
        if return_code:
            raise RuntimeError(
                f"Protected program exited with status {return_code}."
            )
        return

    raise FileNotFoundError(
        "Захищений комплект у папці Security не знайдено. "
        "Підготуйте програму через Protection Studio."
    )


def _startup_executable() -> Path | None:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    return None


def _verify_startup_executable(executable: Path) -> None:
    if executable.name.casefold() == LAUNCHER_NAME.casefold():
        verify_executable_integrity(executable)
        return
    verify_executable_integrity(
        executable,
        manifest_path=executable.with_name(LAUNCHER_MANIFEST_NAME),
        expected_file_name=LAUNCHER_NAME,
    )


def _show_startup_error(details: str) -> None:
    root = tk.Tk()
    root.title("Помилка запуску")
    root.geometry("580x360")
    root.resizable(False, False)
    root.configure(bg="white")
    root.attributes("-topmost", True)
    root.deiconify()
    root.lift()

    warning_icon = tk.PhotoImage(width=32, height=32)
    for y in range(32):
        row = []
        for x in range(32):
            half_width = (y - 2) // 2
            left = 16 - half_width
            right = 16 + half_width
            inside_triangle = 2 <= y <= 29 and left <= x <= right
            outline = (
                inside_triangle
                and (
                    y <= 4
                    or y >= 27
                    or x <= left + 1
                    or x >= right - 1
                )
            )
            is_exclamation = (
                14 <= x <= 17 and 9 <= y <= 19
            ) or (14 <= x <= 17 and 23 <= y <= 25)
            if is_exclamation and inside_triangle:
                color = "#111111"
            elif outline:
                color = "#111111"
            elif inside_triangle:
                color = "#ffd43b"
            else:
                color = "#ffffff"
            row.append(color)
        warning_icon.put("{" + " ".join(row) + "}", to=(0, y))
    root.iconphoto(True, warning_icon)

    header = tk.Frame(root, bg="white")
    header.pack(fill="x", padx=24, pady=(22, 12))
    warning = tk.Canvas(
        header,
        width=64,
        height=58,
        bg="white",
        highlightthickness=0,
    )
    warning.pack(side="left", padx=(0, 14))
    warning.create_polygon(
        32, 3, 61, 54, 3, 54,
        fill="#ffd43b",
        outline="#111111",
        width=3,
    )
    warning.create_text(
        32,
        36,
        text="!",
        fill="#111111",
        font=("Segoe UI", 30, "bold"),
    )
    tk.Label(
        header,
        text="Запуск заблоковано!",
        bg="white",
        fg="#d00000",
        font=("Segoe UI", 22, "bold"),
        justify="left",
        wraplength=420,
    ).pack(side="left", fill="x", expand=True)
    tk.Label(
        root,
        text=STARTUP_BLOCKED_MESSAGE,
        bg="white",
        fg="black",
        font=("Segoe UI", 11),
        padx=26,
        pady=8,
        wraplength=520,
        justify="left",
    ).pack(anchor="w", fill="both", expand=True)
    tk.Label(
        root,
        text=f"Технічна причина: {details}",
        bg="white",
        fg="#555555",
        font=("Segoe UI", 9),
        padx=26,
        pady=4,
        wraplength=520,
        justify="left",
    ).pack(anchor="w", fill="x")
    tk.Button(root, text="Закрити", command=root.destroy).pack(
        anchor="e",
        padx=26,
        pady=18,
    )
    root.after(1200, lambda: root.attributes("-topmost", False))
    root.after(100, root.focus_force)
    root.mainloop()


if __name__ == "__main__":
    try:
        usb_license = find_authorized_usb_license()
        if usb_license is None:
            raise FileNotFoundError(
                "Підключіть авторизований USB-носій із файлом license.key."
            )
        executable_path = _startup_executable()
        if executable_path is not None:
            if executable_path.name.casefold() == LAUNCHER_NAME.casefold():
                _verify_startup_executable(executable_path)
            else:
                verify_executable_integrity(
                    executable_path,
                    usb_license.public_key,
                    manifest_path=(
                        usb_license.path.resolve().parent
                        / LAUNCHER_MANIFEST_NAME
                    ),
                    expected_file_name=LAUNCHER_NAME,
                )
        _ACTIVE_LICENSE_MATCH = usb_license

        secure_run(
            gui_main_callback,
            license_filename=str(usb_license.path),
            integrity_filename=(
                str(executable_path)
                if executable_path is not None
                else None
            ),
            integrity_manifest_filename=(
                str(usb_license.path.resolve().parent / LAUNCHER_MANIFEST_NAME)
                if executable_path is not None
                else None
            ),
            integrity_expected_file_name=(
                LAUNCHER_NAME if executable_path is not None else None
            ),
            license_public_key=usb_license.public_key,
            product_id=usb_license.product_id,
        )
    except Exception as exc:
        if sys.stderr is not None:
            print(
                f"[ЗАХИСТ] Не вдалося запустити захищений GUI: {exc}",
                file=sys.stderr,
            )
        try:
            _show_startup_error(str(exc))
        except tk.TclError:
            pass
        raise SystemExit(1) from exc
