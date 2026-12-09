"""Data models and strategy protocol for Anchuan / AisinoChip USB Key discovery."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

ANCHUAN_VID = "abcd"
ANCHUAN_PID = "1000"

DRIVE_REMOVABLE = 2
DRIVE_CDROM = 5

_LUN_ROLES: dict[int, str] = {
    0: "public-disk",
    1: "privdisk",
    2: "cdrom-control",
}

_KNOWN_VENDOR_TOKENS = ("aisino", "anchuan", "sccii")


def _normalize_hex_id(value: str) -> str:
    return value.strip().lower().removeprefix("0x").zfill(4)


@dataclass(frozen=True, slots=True)
class ScsiLunInfo:
    """Discovered SCSI LUN belonging to an Anchuan / AisinoChip USB Key."""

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
    """Aggregated USB + multi-LUN SCSI topology for an attached Anchuan / AisinoChip key."""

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
        """Preferred device path for SCSI pass-through (prefers `/dev/sg*` or `usb://` on LUN 2)."""
        lun = self.control_lun
        if lun is None:
            return None
        return lun.sg_device or lun.block_device

    @property
    def needs_sg_module(self) -> bool:
        """True if no `/dev/sg*` (or `usb://`) node is exposed on the control LUN (Linux native only)."""
        if self.scsi_host.startswith(("win-", "libusb")):
            return False
        lun = self.control_lun
        return lun is not None and lun.sg_device is None

    @property
    def rescan_path(self) -> str | None:
        """Sysfs SCSI host scan trigger path for post-unlock LUN 1 discovery (Linux only)."""
        if self.scsi_host.startswith("host"):
            return f"/sys/class/scsi_host/{self.scsi_host}/scan"
        return None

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


@runtime_checkable
class DiscoveryStrategy(Protocol):
    """Strategy interface for OS/transport-specific Anchuan device discovery."""

    @property
    def name(self) -> str:
        """Human-readable discovery backend identifier."""
        ...

    def discover(self, *, vid: str = ANCHUAN_VID, pid: str | None = None) -> list[AnchuanDeviceInfo]:
        """Return discovered devices matching `vid` and optional `pid` (`None` matches any PID)."""
        ...
