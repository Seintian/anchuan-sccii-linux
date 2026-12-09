"""Linux `/sys/class/scsi_device` multi-LUN discovery strategy."""

from __future__ import annotations

import platform
from pathlib import Path

from anchuan_sccii.discovery.models import (
    _LUN_ROLES,
    ANCHUAN_VID,
    AnchuanDeviceInfo,
    ScsiLunInfo,
    _normalize_hex_id,
)


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _first_child_name(directory: Path) -> str | None:
    try:
        if not directory.is_dir():
            return None
        children = sorted(p.name for p in directory.iterdir())
    except OSError:
        return None
    return children[0] if children else None


def _find_usb_ancestor(device_dir: Path, *, vid: str, pid: str | None) -> tuple[Path, str] | None:
    """Walk parent directories from a resolved SCSI sysfs path to find a matching USB device."""
    target_vid = _normalize_hex_id(vid)
    target_pid = _normalize_hex_id(pid) if pid is not None else None
    current = device_dir
    for _ in range(12):
        v = _read_text(current / "idVendor").lower()
        p = _read_text(current / "idProduct").lower()
        if v == target_vid and p and (target_pid is None or p == target_pid):
            return (current, p)
        parent = current.parent
        if parent == current:
            break
        current = parent
    return None


def _parse_scsi_id(scsi_id: str) -> tuple[str, int] | None:
    parts = scsi_id.split(":")
    if len(parts) != 4:
        return None
    try:
        host_num = int(parts[0])
        lun_num = int(parts[3])
    except ValueError:
        return None
    return (f"host{host_num}", lun_num)


class LinuxSysfsDiscovery:
    """Discover Anchuan / AisinoChip USB Keys via Linux `/sys/class/scsi_device`."""

    def __init__(self, sysfs_root: Path = Path("/sys")) -> None:
        self._sysfs_root = sysfs_root

    @property
    def name(self) -> str:
        return "linux-sysfs"

    def discover(self, *, vid: str = ANCHUAN_VID, pid: str | None = None) -> list[AnchuanDeviceInfo]:
        if self._sysfs_root == Path("/sys") and platform.system() != "Linux":
            return []
        scsi_class = self._sysfs_root / "class" / "scsi_device"
        if not scsi_class.is_dir():
            return []

        sg_module_loaded = (self._sysfs_root / "module" / "sg").is_dir() or (
            self._sysfs_root / "class" / "scsi_generic"
        ).is_dir()
        grouped: dict[str, tuple[str, str, list[ScsiLunInfo]]] = {}

        try:
            entries = sorted(scsi_class.iterdir(), key=lambda p: p.name)
        except OSError:
            return []

        target_vid = _normalize_hex_id(vid)
        for entry in entries:
            parsed = _parse_scsi_id(entry.name)
            if parsed is None:
                continue
            host_name, lun_num = parsed
            dev_link = entry / "device"
            try:
                if not dev_link.exists():
                    continue
                resolved = dev_link.resolve()
            except OSError:
                continue
            match = _find_usb_ancestor(resolved, vid=target_vid, pid=pid)
            if match is None:
                continue
            usb_dir, actual_pid = match

            block_name = _first_child_name(resolved / "block")
            sg_name = _first_child_name(resolved / "scsi_generic")
            raw_type = _read_text(resolved / "type")
            try:
                scsi_type = int(raw_type)
            except ValueError:
                scsi_type = -1

            role = _LUN_ROLES.get(lun_num, "cdrom-control" if scsi_type == 5 else "unknown")
            lun_info = ScsiLunInfo(
                scsi_id=entry.name,
                host=host_name,
                lun=lun_num,
                scsi_type=scsi_type,
                role=role,
                vendor=_read_text(resolved / "vendor"),
                model=_read_text(resolved / "model"),
                block_device=f"/dev/{block_name}" if block_name else None,
                sg_device=f"/dev/{sg_name}" if sg_name else None,
            )
            bus_id = usb_dir.name
            if bus_id not in grouped:
                grouped[bus_id] = (host_name, actual_pid, [])
            grouped[bus_id][2].append(lun_info)

        devices: list[AnchuanDeviceInfo] = []
        for bus_id, (host_name, actual_pid, luns) in sorted(grouped.items()):
            luns.sort(key=lambda item: item.lun)
            devices.append(
                AnchuanDeviceInfo(
                    usb_bus_id=bus_id,
                    vid=target_vid,
                    pid=actual_pid,
                    scsi_host=host_name,
                    luns=tuple(luns),
                    sg_module_loaded=sg_module_loaded,
                )
            )
        return devices
