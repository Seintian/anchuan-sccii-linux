"""Abstract SCSI transport strategy interface and response types."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Protocol, runtime_checkable

from anchuan_sccii.exceptions import TransportError

DEFAULT_TIMEOUT_MS = 45_000  # Matches DEVICEIO.dll::sub_1720 TimeOutValue = 0x2D (45s)


def validate_scsi_execute_args(
    cdb: bytes,
    data_in_len: int,
    timeout_ms: int | None,
    default_timeout_ms: int,
) -> int:
    """Validate common SCSI `execute()` arguments and return the effective timeout in ms."""
    if not (1 <= len(cdb) <= 16):
        raise TransportError(f"Invalid CDB length: {len(cdb)} (must be 1..16).")
    if data_in_len < 0:
        raise TransportError(f"Invalid data_in_len: {data_in_len} (must be >= 0).")
    effective_timeout = default_timeout_ms if timeout_ms is None else timeout_ms
    if effective_timeout < 0:
        raise TransportError(f"Invalid timeout_ms: {effective_timeout} (must be >= 0).")
    return effective_timeout


class DataDirection(IntEnum):
    """SCSI transfer direction matching DEVICEIO.dll::SendDeviceCmd DataIn values."""

    OUT = 0  # Host -> Device (SCSI_IOCTL_DATA_OUT / SG_DXFER_TO_DEV)
    IN = 1  # Device -> Host (SCSI_IOCTL_DATA_IN / SG_DXFER_FROM_DEV)
    NONE = 2  # No data transfer (SCSI_IOCTL_DATA_UNSPECIFIED / SG_DXFER_NONE)


@dataclass(frozen=True, slots=True)
class ScsiResponse:
    """Result of a single SCSI pass-through command execution."""

    status: int
    data: bytes = b""
    sense: bytes = b""
    residue: int = 0

    @property
    def sense_key(self) -> int:
        """SCSI Sense Key from fixed-format sense byte 2 (DEVICEIO.dll::sub_13a0)."""
        return (self.sense[2] & 0x0F) if len(self.sense) > 2 else 0

    @property
    def asc(self) -> int:
        """Additional Sense Code from sense byte 12 (DEVICEIO.dll::sub_13a0)."""
        return self.sense[12] if len(self.sense) > 12 else 0

    @property
    def ascq(self) -> int:
        """Additional Sense Code Qualifier from sense byte 13 (DEVICEIO.dll::sub_13a0)."""
        return self.sense[13] if len(self.sense) > 13 else 0

    @property
    def sense_code(self) -> int:
        """Packed 24-bit sense code `(SenseKey << 16) | (ASC << 8) | ASCQ`."""
        return (self.sense_key << 16) | (self.asc << 8) | self.ascq

    @property
    def ok(self) -> bool:
        """True when SCSI status is GOOD (0x00) and packed sense code is 0."""
        return self.status == 0 and self.sense_code == 0


@runtime_checkable
class ScsiTransport(Protocol):
    """Strategy interface for cross-platform SCSI Pass-Through transports."""

    @property
    def device_path(self) -> str:
        """OS device identifier (e.g. '/dev/sg2', r'\\\\.\\E:', or 'mock://anchuan')."""
        ...

    @property
    def is_open(self) -> bool:
        """Whether the underlying device handle is currently open."""
        ...

    def open(self) -> None:
        """Open the underlying device handle."""
        ...

    def close(self) -> None:
        """Close the underlying device handle (idempotent)."""
        ...

    def execute(
        self,
        cdb: bytes,
        direction: DataDirection = DataDirection.NONE,
        data_out: bytes = b"",
        data_in_len: int = 0,
        timeout_ms: int | None = None,
    ) -> ScsiResponse:
        """Execute a single SCSI CDB and return the ScsiResponse."""
        ...
