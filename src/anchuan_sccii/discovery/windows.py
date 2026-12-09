"""Windows removable/CD-ROM drive discovery with bounded Farm task parallelism."""

from __future__ import annotations

import ctypes
import platform
from concurrent.futures import ThreadPoolExecutor

from anchuan_sccii.discovery.models import (
    _KNOWN_VENDOR_TOKENS,
    _LUN_ROLES,
    ANCHUAN_PID,
    ANCHUAN_VID,
    DRIVE_CDROM,
    DRIVE_REMOVABLE,
    AnchuanDeviceInfo,
    ScsiLunInfo,
    _normalize_hex_id,
)
from anchuan_sccii.exceptions import AnchuanError
from anchuan_sccii.protocol.cdb import build_get_firmware_ver, build_inquiry, parse_firmware_ver, parse_inquiry
from anchuan_sccii.transport.windows_sptd import WindowsSptdTransport

_MAX_PROBE_WORKERS = 8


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
    """Discover Anchuan / AisinoChip devices on Windows by probing removable/CD-ROM drive letters concurrently."""

    def __init__(self, *, probe_timeout_ms: int = 2_000, max_workers: int = _MAX_PROBE_WORKERS) -> None:
        self._probe_timeout_ms = probe_timeout_ms
        self._max_workers = max(1, max_workers)

    @property
    def name(self) -> str:
        return "windows-drive"

    def _probe_drive(
        self,
        letter: str,
        dtype: int,
        *,
        target_vid: str,
        target_pid: str,
    ) -> AnchuanDeviceInfo | None:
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
                    return None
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
                    return None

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
                return AnchuanDeviceInfo(
                    usb_bus_id=f"win-{letter}",
                    vid=target_vid,
                    pid=target_pid,
                    scsi_host=f"win-{letter}",
                    luns=(lun_info,),
                    sg_module_loaded=True,
                )
        except (AnchuanError, OSError):
            return None

    def discover(self, *, vid: str = ANCHUAN_VID, pid: str | None = None) -> list[AnchuanDeviceInfo]:
        if platform.system() != "Windows":
            return []

        target_vid = _normalize_hex_id(vid)
        target_pid = _normalize_hex_id(pid) if pid is not None else ANCHUAN_PID
        drives = _enumerate_windows_removable_drives()
        if not drives:
            return []

        devices: list[AnchuanDeviceInfo] = []
        if len(drives) == 1:
            letter, dtype = drives[0]
            probed = self._probe_drive(letter, dtype, target_vid=target_vid, target_pid=target_pid)
            if probed is not None:
                devices.append(probed)
        else:
            # Farm task parallelism: probe multiple removable/CD-ROM drive letters concurrently
            workers = min(self._max_workers, len(drives))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(
                        self._probe_drive,
                        letter,
                        dtype,
                        target_vid=target_vid,
                        target_pid=target_pid,
                    )
                    for letter, dtype in drives
                ]
                for fut in futures:
                    probed = fut.result()
                    if probed is not None:
                        devices.append(probed)

        # Prioritize CD-ROM control LUN (scsi_type == 5 / lun == 2) first for deterministic auto-selection
        devices.sort(key=lambda d: (0 if (d.control_lun and d.control_lun.lun == 2) else 1, d.usb_bus_id))
        return devices
