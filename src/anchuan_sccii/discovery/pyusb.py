"""Cross-platform `pyusb` / `libusb` USB device discovery strategy."""

from __future__ import annotations

from anchuan_sccii.discovery.models import (
    _LUN_ROLES,
    ANCHUAN_VID,
    AnchuanDeviceInfo,
    ScsiLunInfo,
    _normalize_hex_id,
)
from anchuan_sccii.exceptions import TransportError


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
