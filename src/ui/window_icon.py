import sys
from pathlib import Path
from tkinter import Tk

ICON_RELATIVE_PATH = Path("icon") / "app_icon.ico"


def application_icon_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / ICON_RELATIVE_PATH
    return Path(__file__).resolve().parents[2] / ICON_RELATIVE_PATH


def set_application_icon(window: Tk) -> None:
    window.iconbitmap(default=str(application_icon_path()))
