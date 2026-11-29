"""SCSI Pass-Through transport strategies (Linux SG_IO, Windows SPTD, Mock)."""

from __future__ import annotations

import platform

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse, ScsiTransport
from anchuan_sccii.transport.linux_sgio import LinuxSgIoTransport
from anchuan_sccii.transport.mock import MockScsiTransport, RecordedCommand
from anchuan_sccii.transport.windows_sptd import WindowsSptdTransport


def create_platform_transport(device_path: str) -> ScsiTransport:
    """Create the appropriate OS-native ScsiTransport for the current platform."""
    system = platform.system()
    if system == "Linux":
        return LinuxSgIoTransport(device_path)
    if system == "Windows":
        return WindowsSptdTransport(device_path)
    raise TransportError(f"Unsupported OS for native SCSI pass-through: {system!r}")


__all__ = [
    "DEFAULT_TIMEOUT_MS",
    "DataDirection",
    "LinuxSgIoTransport",
    "MockScsiTransport",
    "RecordedCommand",
    "ScsiResponse",
    "ScsiTransport",
    "WindowsSptdTransport",
    "create_platform_transport",
]
