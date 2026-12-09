"""Cross-platform device auto-discovery strategies for Anchuan / AisinoChip USB Keys.

Supports:
- `LinuxSysfsDiscovery`: Linux `/sys/class/scsi_device` multi-LUN topology scan (all PIDs under VID `0xABCD`).
- `WindowsDriveDiscovery`: Windows removable/CD-ROM drive enumeration (`GetLogicalDriveStringsW` + `GetDriveTypeW`)
  with concurrent Farm-parallel `INQUIRY` / `GetFirmwareVer` SPTD probing.
- `PyUsbDiscovery`: Optional cross-platform `pyusb` / `libusb` discovery (`usb://<vid>:<pid>[:<lun>]`) for macOS,
  Linux, and Windows.
"""

from __future__ import annotations

import platform
from pathlib import Path

from anchuan_sccii.discovery.linux import (
    LinuxSysfsDiscovery,
    _find_usb_ancestor,
    _first_child_name,
    _parse_scsi_id,
    _read_text,
)
from anchuan_sccii.discovery.models import (
    ANCHUAN_PID,
    ANCHUAN_VID,
    DRIVE_CDROM,
    DRIVE_REMOVABLE,
    AnchuanDeviceInfo,
    DiscoveryStrategy,
    ScsiLunInfo,
    _normalize_hex_id,
)
from anchuan_sccii.discovery.pyusb import PyUsbDiscovery
from anchuan_sccii.discovery.windows import WindowsDriveDiscovery, _enumerate_windows_removable_drives
from anchuan_sccii.exceptions import TransportError


def discover_linux_devices(
    sysfs_root: Path = Path("/sys"),
    *,
    vid: str = ANCHUAN_VID,
    pid: str | None = None,
) -> list[AnchuanDeviceInfo]:
    """Backward-compatible helper delegating to `LinuxSysfsDiscovery`."""
    return LinuxSysfsDiscovery(sysfs_root=sysfs_root).discover(vid=vid, pid=pid)


def discover_devices(
    *,
    vid: str = ANCHUAN_VID,
    pid: str | None = None,
    sysfs_root: Path = Path("/sys"),
    transport_mode: str = "auto",
) -> list[AnchuanDeviceInfo]:
    """Discover attached Anchuan / AisinoChip keys using the active OS & transport strategy."""
    if transport_mode == "usb":
        return PyUsbDiscovery().discover(vid=vid, pid=pid)

    system = platform.system()
    if sysfs_root != Path("/sys") or system == "Linux":
        native = LinuxSysfsDiscovery(sysfs_root=sysfs_root).discover(vid=vid, pid=pid)
    elif system == "Windows":
        native = WindowsDriveDiscovery().discover(vid=vid, pid=pid)
    else:
        native = []

    if native or transport_mode == "native" or sysfs_root != Path("/sys"):
        return native

    try:
        return PyUsbDiscovery().discover(vid=vid, pid=pid)
    except TransportError:
        return []


def resolve_control_device(
    device: str,
    *,
    sysfs_root: Path = Path("/sys"),
    vid: str = ANCHUAN_VID,
    pid: str | None = None,
    transport_mode: str = "auto",
) -> str:
    """Resolve `'auto'` to the discovered Anchuan control device path, or return `device` unchanged."""
    if device != "auto":
        return device

    found = discover_devices(vid=vid, pid=pid, sysfs_root=sysfs_root, transport_mode=transport_mode)
    if not found or found[0].control_device is None:
        vid_hex = f"0x{_normalize_hex_id(vid).upper()}"
        pid_desc = f"PID 0x{_normalize_hex_id(pid).upper()}" if pid is not None else "any PID"
        if sysfs_root == Path("/sys") and platform.system() not in ("Linux", "Windows") and transport_mode != "usb":
            raise TransportError(
                f"No Anchuan SCCII USB Key (VID {vid_hex}, {pid_desc}) found on {platform.system()}. "
                "Install optional `pyusb` (`uv sync --extra usb`) or pass a `usb://<vid>:<pid>[:<lun>]` URI."
            )
        raise TransportError(
            f"No Anchuan SCCII USB Key (VID {vid_hex}, {pid_desc}) found via {transport_mode} discovery. "
            "Plug in the device or pass an explicit device path (e.g. /dev/sg2, \\\\.\\E:, or usb://abcd:1000:2)."
        )
    return found[0].control_device


__all__ = [
    "ANCHUAN_PID",
    "ANCHUAN_VID",
    "DRIVE_CDROM",
    "DRIVE_REMOVABLE",
    "AnchuanDeviceInfo",
    "DiscoveryStrategy",
    "LinuxSysfsDiscovery",
    "PyUsbDiscovery",
    "ScsiLunInfo",
    "WindowsDriveDiscovery",
    "_enumerate_windows_removable_drives",
    "_find_usb_ancestor",
    "_first_child_name",
    "_normalize_hex_id",
    "_parse_scsi_id",
    "_read_text",
    "discover_devices",
    "discover_linux_devices",
    "resolve_control_device",
]
