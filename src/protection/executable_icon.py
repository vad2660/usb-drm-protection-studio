import ctypes
import struct
from pathlib import Path

import pefile

RT_ICON = 3
RT_GROUP_ICON = 14
SHCNE_UPDATEITEM = 0x00002000
SHCNE_ASSOCCHANGED = 0x08000000
SHCNF_IDLIST = 0x0000
SHCNF_PATHW = 0x0005
SHCNF_FLUSH = 0x1000
_PYINSTALLER_COOKIE_MAGIC = b"MEI\x0c\x0b\n\x0b\x0e"
_PYINSTALLER_COOKIE_FORMAT = struct.Struct("!8sIIII64s")


def _resource_name(entry) -> int | str:
    if entry.name is not None:
        return str(entry.name)
    return int(entry.id)


def _icon_resources(executable: Path) -> list[tuple[int, int | str, int, bytes]]:
    pe = pefile.PE(str(executable), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        )
        resources = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if resources is None:
            return []

        icon_resources = []
        for type_entry in resources.entries:
            resource_type = int(type_entry.id or 0)
            if resource_type not in (RT_ICON, RT_GROUP_ICON):
                continue
            for name_entry in type_entry.directory.entries:
                for language_entry in name_entry.directory.entries:
                    data_entry = language_entry.data.struct
                    data = pe.get_data(
                        data_entry.OffsetToData,
                        data_entry.Size,
                    )
                    icon_resources.append(
                        (
                            resource_type,
                            _resource_name(name_entry),
                            int(language_entry.id or 0),
                            data,
                        )
                    )
        return icon_resources
    finally:
        pe.close()


def _resources_with_default_icon_group(
    resources: list[tuple[int, int | str, int, bytes]],
) -> list[tuple[int, int | str, int, bytes]]:
    group_icons = [
        resource for resource in resources if resource[0] == RT_GROUP_ICON
    ]
    if not group_icons:
        return resources

    primary_group = next(
        (
            resource
            for resource in group_icons
            if isinstance(resource[1], int)
        ),
        group_icons[0],
    )
    default_group = (
        RT_GROUP_ICON,
        1,
        0,
        primary_group[3],
    )
    return [
        resource
        for resource in resources
        if not (
            resource[0] == RT_GROUP_ICON
            and resource[1] == default_group[1]
            and resource[2] == default_group[2]
        )
    ] + [default_group]


def _read_pyinstaller_package(executable: Path) -> bytes:
    data = executable.read_bytes()
    cookie_offset = data.rfind(_PYINSTALLER_COOKIE_MAGIC)
    if cookie_offset < 0:
        raise RuntimeError(
            f"Launcher does not contain a PyInstaller PKG archive: {executable}"
        )

    cookie_end = cookie_offset + _PYINSTALLER_COOKIE_FORMAT.size
    if cookie_end != len(data):
        raise RuntimeError(
            f"PyInstaller PKG archive is not at the end of the launcher: {executable}"
        )
    magic, archive_length, *_ = _PYINSTALLER_COOKIE_FORMAT.unpack_from(
        data, cookie_offset
    )
    archive_start = cookie_end - archive_length
    if (
        magic != _PYINSTALLER_COOKIE_MAGIC
        or archive_length < _PYINSTALLER_COOKIE_FORMAT.size
        or archive_start < 0
    ):
        raise RuntimeError(f"PyInstaller PKG archive is invalid: {executable}")
    return data[archive_start:]


def copy_executable_icon(source: Path, destination: Path) -> None:
    """Replace the launcher's embedded Windows icons with the source program's icons."""
    source = source.resolve()
    destination = destination.resolve()
    resources = _icon_resources(source)
    if not any(resource[0] == RT_GROUP_ICON for resource in resources):
        return
    resources = _resources_with_default_icon_group(resources)
    pyinstaller_package = _read_pyinstaller_package(destination)
    destination_resources = _icon_resources(destination)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    begin_update = kernel32.BeginUpdateResourceW
    begin_update.argtypes = (ctypes.c_wchar_p, ctypes.c_bool)
    begin_update.restype = ctypes.c_void_p
    update_resource = kernel32.UpdateResourceW
    update_resource.argtypes = (
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ushort,
        ctypes.c_void_p,
        ctypes.c_uint32,
    )
    update_resource.restype = ctypes.c_bool
    end_update = kernel32.EndUpdateResourceW
    end_update.argtypes = (ctypes.c_void_p, ctypes.c_bool)
    end_update.restype = ctypes.c_bool

    update_handle = begin_update(str(destination), False)
    if not update_handle:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        for resource_type, name, language, _ in destination_resources:
            name_pointer = (
                ctypes.c_void_p(name)
                if isinstance(name, int)
                else ctypes.cast(ctypes.c_wchar_p(name), ctypes.c_void_p)
            )
            if not update_resource(
                update_handle,
                ctypes.c_void_p(resource_type),
                name_pointer,
                language,
                None,
                0,
            ):
                raise ctypes.WinError(ctypes.get_last_error())

        for resource_type, name, language, data in resources:
            name_pointer = (
                ctypes.c_void_p(name)
                if isinstance(name, int)
                else ctypes.cast(ctypes.c_wchar_p(name), ctypes.c_void_p)
            )
            data_buffer = ctypes.create_string_buffer(data)
            if not update_resource(
                update_handle,
                ctypes.c_void_p(resource_type),
                name_pointer,
                language,
                ctypes.cast(data_buffer, ctypes.c_void_p),
                len(data),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
        if not end_update(update_handle, False):
            update_handle = None
            raise ctypes.WinError(ctypes.get_last_error())
        update_handle = None
    finally:
        if update_handle:
            end_update(update_handle, True)

    with destination.open("ab") as launcher:
        launcher.write(pyinstaller_package)

    if _read_pyinstaller_package(destination) != pyinstaller_package:
        raise RuntimeError(
            f"Failed to restore the PyInstaller PKG archive: {destination}"
        )


def notify_executable_icon_changed(executable: Path) -> None:
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    notify = shell32.SHChangeNotify
    notify.argtypes = (
        ctypes.c_long,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    notify.restype = None
    path_buffer = ctypes.create_unicode_buffer(str(executable.resolve()))
    notify(
        SHCNE_UPDATEITEM,
        SHCNF_PATHW | SHCNF_FLUSH,
        ctypes.cast(path_buffer, ctypes.c_void_p),
        None,
    )
    notify(
        SHCNE_ASSOCCHANGED,
        SHCNF_IDLIST | SHCNF_FLUSH,
        None,
        None,
    )
