"""SCSI Pass-Through transport strategies (Linux SG_IO, Windows SPTD, PyUSB BOT, Mock)."""

from __future__ import annotations

import platform

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse, ScsiTransport
from anchuan_sccii.transport.linux_sgio import LinuxSgIoTransport
from anchuan_sccii.transport.mock import MockScsiTransport, RecordedCommand
from anchuan_sccii.transport.pyusb_bot import ParsedUsbUri, PyUsbBotTransport, parse_usb_uri
from anchuan_sccii.transport.windows_sptd import WindowsSptdTransport


def create_platform_transport(
    device_path: str,
    *,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    transport_mode: str = "auto",
) -> ScsiTransport:
    """Create the appropriate ScsiTransport for the device path and current platform."""
    if device_path.startswith("usb://"):
        return PyUsbBotTransport.from_uri(device_path, default_timeout_ms=timeout_ms)
    if transport_mode == "usb":
        raise TransportError(
            f"Transport mode 'usb' requires a 'usb://<vid>:<pid>[:<lun>]' URI or 'auto', got {device_path!r}."
        )
    system = platform.system()
    if system == "Linux":
        return LinuxSgIoTransport(device_path, default_timeout_ms=timeout_ms)
    if system == "Windows":
        return WindowsSptdTransport(device_path, default_timeout_ms=timeout_ms)
    raise TransportError(
        f"Unsupported OS for native SCSI pass-through: {system!r}. "
        "Use `--transport usb` or a `usb://<vid>:<pid>[:<lun>]` URI with `pyusb` installed."
    )


__all__ = [
    "DEFAULT_TIMEOUT_MS",
    "DataDirection",
    "LinuxSgIoTransport",
    "MockScsiTransport",
    "ParsedUsbUri",
    "PyUsbBotTransport",
    "RecordedCommand",
    "ScsiResponse",
    "ScsiTransport",
    "WindowsSptdTransport",
    "create_platform_transport",
    "parse_usb_uri",
]
