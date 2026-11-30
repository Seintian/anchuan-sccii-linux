"""Linux sysfs auto-discovery for Anchuan SCCII USB Fingerprint Key LUNs."""

from __future__ import annotations

import platform
from dataclasses import dataclass
from pathlib import Path

from anchuan_sccii.exceptions import TransportError

ANCHUAN_VID = "abcd"
ANCHUAN_PID = "1000"

_LUN_ROLES: dict[int, str] = {
    0: "public-disk",
    1: "privdisk",
    2: "cdrom-control",
}


@dataclass(frozen=True, slots=True)
class ScsiLunInfo:
    """Discovered SCSI LUN belonging to an Anchuan SCCII USB Key."""

    scsi_id: str
    host: str
    lun: int
    scsi_type: int
    role: str
    vendor: str
    model: str
    block_device: str | None
    sg_device: str | None

    def to_dict(self) -> dict[str, object]:
        return {
            "scsi_id": self.scsi_id,
            "host": self.host,
            "lun": self.lun,
            "scsi_type": self.scsi_type,
            "role": self.role,
            "vendor": self.vendor,
            "model": self.model,
            "block_device": self.block_device,
            "sg_device": self.sg_device,
        }


@dataclass(frozen=True, slots=True)
class AnchuanDeviceInfo:
    """Aggregated USB + multi-LUN SCSI topology for an attached Anchuan SCCII key."""

    usb_bus_id: str
    vid: str
    pid: str
    scsi_host: str
    luns: tuple[ScsiLunInfo, ...]
    sg_module_loaded: bool

    @property
    def control_lun(self) -> ScsiLunInfo | None:
        """Return LUN 2 (CD-ROM control LUN) if present, else the first available LUN."""
        for entry in self.luns:
            if entry.lun == 2 or entry.scsi_type == 5:
                return entry
        return self.luns[0] if self.luns else None

    @property
    def control_device(self) -> str | None:
        """Preferred device path for SCSI pass-through (prefers `/dev/sg*` on LUN 2)."""
        lun = self.control_lun
        if lun is None:
            return None
        return lun.sg_device or lun.block_device

    @property
    def needs_sg_module(self) -> bool:
        """True if no `/dev/sg*` node is exposed on the control LUN."""
        lun = self.control_lun
        return lun is not None and lun.sg_device is None

    @property
    def rescan_path(self) -> str:
        """Sysfs SCSI host scan trigger path for post-unlock LUN 1 discovery."""
        return f"/sys/class/scsi_host/{self.scsi_host}/scan"

    def to_dict(self) -> dict[str, object]:
        return {
            "usb_bus_id": self.usb_bus_id,
            "vid": f"0x{self.vid.upper()}",
            "pid": f"0x{self.pid.upper()}",
            "scsi_host": self.scsi_host,
            "sg_module_loaded": self.sg_module_loaded,
            "control_device": self.control_device,
            "needs_sg_module": self.needs_sg_module,
            "rescan_path": self.rescan_path,
            "luns": [entry.to_dict() for entry in self.luns],
        }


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


def _find_usb_ancestor(device_dir: Path, *, vid: str, pid: str) -> Path | None:
    """Walk parent directories from a resolved SCSI sysfs path to find matching USB device."""
    target_vid = vid.lower()
    target_pid = pid.lower()
    current = device_dir
    for _ in range(12):
        v = _read_text(current / "idVendor").lower()
        p = _read_text(current / "idProduct").lower()
        if v == target_vid and p == target_pid:
            return current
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


def discover_linux_devices(
    sysfs_root: Path = Path("/sys"),
    *,
    vid: str = ANCHUAN_VID,
    pid: str = ANCHUAN_PID,
) -> list[AnchuanDeviceInfo]:
    """Scan Linux sysfs for attached Anchuan SCCII USB Keys and their SCSI LUNs."""
    if sysfs_root == Path("/sys") and platform.system() != "Linux":
        return []
    scsi_class = sysfs_root / "class" / "scsi_device"
    if not scsi_class.is_dir():
        return []

    sg_module_loaded = (sysfs_root / "module" / "sg").is_dir() or (sysfs_root / "class" / "scsi_generic").is_dir()
    grouped: dict[str, tuple[str, list[ScsiLunInfo]]] = {}

    try:
        entries = sorted(scsi_class.iterdir(), key=lambda p: p.name)
    except OSError:
        return []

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
        usb_dir = _find_usb_ancestor(resolved, vid=vid, pid=pid)
        if usb_dir is None:
            continue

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
            grouped[bus_id] = (host_name, [])
        grouped[bus_id][1].append(lun_info)

    devices: list[AnchuanDeviceInfo] = []
    for bus_id, (host_name, luns) in sorted(grouped.items()):
        luns.sort(key=lambda item: item.lun)
        devices.append(
            AnchuanDeviceInfo(
                usb_bus_id=bus_id,
                vid=vid.lower(),
                pid=pid.lower(),
                scsi_host=host_name,
                luns=tuple(luns),
                sg_module_loaded=sg_module_loaded,
            )
        )
    return devices


def resolve_control_device(device: str, *, sysfs_root: Path = Path("/sys")) -> str:
    """Resolve `'auto'` to the discovered Anchuan control device path, or return `device` unchanged."""
    if device != "auto":
        return device
    if sysfs_root == Path("/sys") and platform.system() != "Linux":
        raise TransportError(
            f"Auto-discovery ('auto') is only supported on Linux sysfs (current OS: {platform.system()}). "
            r"Pass an explicit device path (e.g. \\.\E: on Windows)."
        )
    found = discover_linux_devices(sysfs_root=sysfs_root)
    if not found or found[0].control_device is None:
        raise TransportError(
            "No Anchuan SCCII USB Key (VID 0xABCD, PID 0x1000) found in Linux sysfs. "
            "Plug in the device or pass an explicit device path (e.g. /dev/sg2)."
        )
    return found[0].control_device
