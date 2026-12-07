"""Cross-platform device auto-discovery strategies for Anchuan / AisinoChip USB Keys.

Supports:
- `LinuxSysfsDiscovery`: Linux `/sys/class/scsi_device` multi-LUN topology scan (all PIDs under VID `0xABCD`).
- `WindowsDriveDiscovery`: Windows removable/CD-ROM drive enumeration (`GetLogicalDriveStringsW` + `GetDriveTypeW`)
  with fast `INQUIRY` / `GetFirmwareVer` SPTD probing.
- `PyUsbDiscovery`: Optional cross-platform `pyusb` / `libusb` discovery (`usb://<vid>:<pid>[:<lun>]`) for macOS,
  Linux, and Windows.
"""

from __future__ import annotations

import ctypes
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from anchuan_sccii.exceptions import AnchuanError, TransportError
from anchuan_sccii.protocol.cdb import build_get_firmware_ver, build_inquiry, parse_firmware_ver, parse_inquiry
from anchuan_sccii.transport.windows_sptd import WindowsSptdTransport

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


def _normalize_hex_id(value: str) -> str:
    return value.strip().lower().removeprefix("0x").zfill(4)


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
    """Walk parent directories from a resolved SCSI sysfs path to find a matching USB device.

    Returns `(usb_dir, actual_pid_hex)` or `None`.
    """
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


def _enumerate_windows_removable_drives() -> list[tuple[str, int]]:
    """Return `(drive_letter, drive_type)` for Windows DRIVE_REMOVABLE and DRIVE_CDROM volumes."""
    if platform.system() != "Windows" or not hasattr(ctypes, "WinDLL"):
        return []
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetLogicalDriveStringsW.argtypes = [ctypes.c_uint32, ctypes.c_wchar_p]
    kernel32.GetLogicalDriveStringsW.restype = ctypes.c_uint32
    kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetDriveTypeW.restype = ctypes.c_uint32

    buf = ctypes.create_unicode_buffer(512)
    length = kernel32.GetLogicalDriveStringsW(len(buf), buf)
    if length == 0:
        return []

    raw = ctypes.wstring_at(buf, length)
    drives: list[tuple[str, int]] = []
    for root in raw.split("\x00"):
        if not root:
            continue
        dtype = int(kernel32.GetDriveTypeW(root))
        if dtype in (DRIVE_REMOVABLE, DRIVE_CDROM):
            drives.append((root[0].upper(), dtype))
    return drives


class WindowsDriveDiscovery:
    """Discover Anchuan / AisinoChip devices on Windows by probing removable/CD-ROM drive letters."""

    def __init__(self, *, probe_timeout_ms: int = 2_000) -> None:
        self._probe_timeout_ms = probe_timeout_ms

    @property
    def name(self) -> str:
        return "windows-drive"

    def discover(self, *, vid: str = ANCHUAN_VID, pid: str | None = None) -> list[AnchuanDeviceInfo]:
        if platform.system() != "Windows":
            return []

        target_vid = _normalize_hex_id(vid)
        target_pid = _normalize_hex_id(pid) if pid is not None else ANCHUAN_PID
        devices: list[AnchuanDeviceInfo] = []

        for letter, dtype in _enumerate_windows_removable_drives():
            dev_path = rf"\\.\{letter}:"
            transport = WindowsSptdTransport(dev_path, default_timeout_ms=self._probe_timeout_ms)
            try:
                with transport:
                    inq_cmd = build_inquiry()
                    inq_resp = transport.execute(
                        inq_cmd.cdb,
                        direction=inq_cmd.direction,
                        data_in_len=inq_cmd.data_in_len,
                        timeout_ms=self._probe_timeout_ms,
                    )
                    if not inq_resp.ok:
                        continue
                    inq = parse_inquiry(inq_resp.data)

                    fw_str = ""
                    fw_cmd = build_get_firmware_ver()
                    fw_resp = transport.execute(
                        fw_cmd.cdb,
                        direction=fw_cmd.direction,
                        data_in_len=fw_cmd.data_in_len,
                        timeout_ms=self._probe_timeout_ms,
                    )
                    if fw_resp.ok and fw_resp.data:
                        try:
                            fw_str = parse_firmware_ver(fw_resp.data).version
                        except AnchuanError:
                            fw_str = ""

                    haystack = f"{inq.vendor} {inq.product} {fw_str}".lower()
                    if not any(tok in haystack for tok in _KNOWN_VENDOR_TOKENS):
                        continue

                    scsi_type = 5 if dtype == DRIVE_CDROM else inq.peripheral_device_type
                    lun_num = 2 if scsi_type == 5 else 0
                    role = _LUN_ROLES.get(lun_num, "cdrom-control" if scsi_type == 5 else "unknown")
                    lun_info = ScsiLunInfo(
                        scsi_id=f"win:{letter}:0:{lun_num}",
                        host=f"win-{letter}",
                        lun=lun_num,
                        scsi_type=scsi_type,
                        role=role,
                        vendor=inq.vendor,
                        model=inq.product,
                        block_device=dev_path,
                        sg_device=None,
                    )
                    devices.append(
                        AnchuanDeviceInfo(
                            usb_bus_id=f"win-{letter}",
                            vid=target_vid,
                            pid=target_pid,
                            scsi_host=f"win-{letter}",
                            luns=(lun_info,),
                            sg_module_loaded=True,
                        )
                    )
            except (AnchuanError, OSError):
                continue

        # Prioritize CD-ROM control LUN (scsi_type == 5 / lun == 2) first for auto-selection
        devices.sort(key=lambda d: (0 if (d.control_lun and d.control_lun.lun == 2) else 1, d.usb_bus_id))
        return devices


class PyUsbDiscovery:
    """Cross-platform discovery using optional `pyusb` (`usb.core.find`)."""

    def __init__(self, *, default_lun: int = 2) -> None:
        self._default_lun = default_lun

    @property
    def name(self) -> str:
        return "pyusb"

    def discover(self, *, vid: str = ANCHUAN_VID, pid: str | None = None) -> list[AnchuanDeviceInfo]:
        try:
            import usb.core
        except ImportError:
            return []

        vid_int = int(_normalize_hex_id(vid), 16)
        find_kwargs: dict[str, object] = {"find_all": True, "idVendor": vid_int}
        if pid is not None:
            find_kwargs["idProduct"] = int(_normalize_hex_id(pid), 16)

        try:
            found = list(usb.core.find(**find_kwargs) or [])
        except Exception as exc:
            raise TransportError(
                f"PyUSB device enumeration failed (check libusb installation and USB permissions): {exc}"
            ) from exc

        disambiguate = len(found) > 1
        devices: list[AnchuanDeviceInfo] = []
        for idx, dev in enumerate(found):
            actual_pid = int(getattr(dev, "idProduct", 0))
            bus = getattr(dev, "bus", 0)
            addr = getattr(dev, "address", idx)
            suffix = f"@{bus}-{addr}" if disambiguate else ""
            uri = f"usb://{vid_int:04x}:{actual_pid:04x}:{self._default_lun}{suffix}"
            lun_info = ScsiLunInfo(
                scsi_id=f"usb:{bus}:{addr}:{self._default_lun}",
                host="libusb",
                lun=self._default_lun,
                scsi_type=5,
                role=_LUN_ROLES.get(self._default_lun, "cdrom-control"),
                vendor=f"0x{vid_int:04X}",
                model=f"0x{actual_pid:04X}",
                block_device=None,
                sg_device=uri,
            )
            devices.append(
                AnchuanDeviceInfo(
                    usb_bus_id=f"{bus}-{addr}",
                    vid=f"{vid_int:04x}",
                    pid=f"{actual_pid:04x}",
                    scsi_host="libusb",
                    luns=(lun_info,),
                    sg_module_loaded=True,
                )
            )
        return devices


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
