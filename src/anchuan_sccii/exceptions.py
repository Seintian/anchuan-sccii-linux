"""Custom exception hierarchy for anchuan-sccii."""

from __future__ import annotations


class AnchuanError(Exception):
    """Base exception for all Anchuan SCCII driver and protocol errors."""


class TransportError(AnchuanError):
    """Low-level OS / SCSI transport failure (open, ioctl, timeout, closed handle)."""


class ScsiCommandError(AnchuanError):
    """Non-zero SCSI status or sense error returned by the device."""

    def __init__(
        self,
        message: str,
        *,
        cdb: bytes = b"",
        status: int = 0,
        sense: bytes = b"",
        sense_key: int = 0,
        asc: int = 0,
        ascq: int = 0,
    ) -> None:
        super().__init__(message)
        self.cdb = cdb
        self.status = status
        self.sense = sense
        self.sense_key = sense_key
        self.asc = asc
        self.ascq = ascq

    @property
    def sense_code(self) -> int:
        """Return packed 24-bit `(sense_key << 16) | (asc << 8) | ascq`."""
        return ((self.sense_key & 0x0F) << 16) | ((self.asc & 0xFF) << 8) | (self.ascq & 0xFF)


class ProtocolError(AnchuanError):
    """Malformed CDB, response payload, COS frame, or protocol parameters."""


class InvalidDeviceStateError(AnchuanError):
    """Attempted a session transition that is invalid for the current device state."""


class AuthenticationError(AnchuanError):
    """Device rejected authentication credentials or verification mode."""


class SessionExpiredError(AnchuanError):
    """Hardware auto-locked the PrivDisk after idle timeout; re-authentication is required."""


class DeviceDisconnectedError(TransportError):
    """Underlying USB/SCSI device vanished or reset unexpectedly during an active session."""


__all__ = [
    "AnchuanError",
    "AuthenticationError",
    "DeviceDisconnectedError",
    "InvalidDeviceStateError",
    "ProtocolError",
    "ScsiCommandError",
    "SessionExpiredError",
    "TransportError",
]
