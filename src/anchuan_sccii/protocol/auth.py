"""Authentication strategies (Strategy Pattern) for Anchuan SCCII sessions.

Provides pluggable authentication strategies matching the recovered vendor flows:
- `CheckInSdAuthStrategy`: `UserTool.exe` challenge-response password flow
  (`SetVerifyMethod(0x5A)` -> `GetDataKey` -> `CalcTransKey` -> `3DES-EDE-ECB` -> `CheckInSD`).
- `DirectPasswordAuthStrategy`: Direct `VerifyPassword` (`0xFB 0x21`) / `VerifyAdminPassword` (`0xFB 0x40`).
- `BiometricAuthStrategy`: Match-on-Chip fingerprint verification (`SetVerifyMethod_ex(0xA5)` + `0xF8 0x03`).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from anchuan_sccii.exceptions import (
    AuthenticationError,
    DeviceDisconnectedError,
    ScsiCommandError,
    TransportError,
)
from anchuan_sccii.protocol.biometric import detect_finger, verify_finger
from anchuan_sccii.protocol.cdb import (
    VERIFY_MODE_FINGERPRINT,
    VERIFY_MODE_PASSWORD,
    ScsiCommand,
    build_check_in_sd,
    build_get_data_key,
    build_set_verify_method,
    build_verify_password,
)
from anchuan_sccii.protocol.crypto import build_checkin_proof
from anchuan_sccii.transport.base import ScsiResponse, ScsiTransport


def _exec_cmd(transport: ScsiTransport, cmd: ScsiCommand) -> ScsiResponse:
    try:
        resp = transport.execute(
            cmd.cdb,
            direction=cmd.direction,
            data_out=cmd.data_out,
            data_in_len=cmd.data_in_len,
        )
    except TransportError as exc:
        raise DeviceDisconnectedError(f"Device transport lost during {cmd.name}: {exc}") from exc
    if not resp.ok:
        raise ScsiCommandError(
            f"{cmd.name} failed (status=0x{resp.status:02x}, sense=0x{resp.sense_code:06x})",
            cdb=cmd.cdb,
            status=resp.status,
            sense=resp.sense,
            sense_key=resp.sense_key,
            asc=resp.asc,
            ascq=resp.ascq,
        )
    return resp


@runtime_checkable
class AuthStrategy(Protocol):
    """Strategy interface for authenticating an Anchuan SCCII device session."""

    @property
    def name(self) -> str:
        """Human-readable strategy identifier."""
        ...

    @property
    def is_admin(self) -> bool:
        """Whether this strategy authenticates with administrator privileges."""
        ...

    def authenticate(self, transport: ScsiTransport) -> None:
        """Execute the authentication sequence against an open `ScsiTransport`."""
        ...


@dataclass(frozen=True, slots=True)
class CheckInSdAuthStrategy:
    """`UserTool.exe` challenge-response password authentication (`CheckInSD`).

    Sequence:
    1. `SetVerifyMethod(0x5A)` (`0xFB 0x13 00 ... 5A`)
    2. `GetDataKey(sectors=1)` (`0xFB 0x26`, 512 B IN)
    3. `proof = build_checkin_proof(password, seed_512)` (`CalcTransKey` + 3DES-EDE-ECB)
    4. `CheckInSD(proof, flag=1)` (`0xFB 0x22`, 512 B OUT)
    """

    password: bytes
    is_admin: bool = False
    max_len: int = 0x80

    @property
    def name(self) -> str:
        return "checkin-sd"

    def authenticate(self, transport: ScsiTransport) -> None:
        try:
            _exec_cmd(transport, build_set_verify_method(VERIFY_MODE_PASSWORD, extended=False))
            seed_resp = _exec_cmd(transport, build_get_data_key(sectors=1))
            proof = build_checkin_proof(self.password, seed_resp.data, max_len=self.max_len)
            _exec_cmd(transport, build_check_in_sd(proof, flag=1))
        except ScsiCommandError as exc:
            raise AuthenticationError(f"Device rejected CheckInSD credentials: {exc}") from exc


@dataclass(frozen=True, slots=True)
class DirectPasswordAuthStrategy:
    """Direct sector-padded password verification (`0xFB 0x21` / `0xFB 0x40`)."""

    password: bytes
    is_admin: bool = False
    verify_method: int | None = None

    @property
    def name(self) -> str:
        return "verify-admin-password" if self.is_admin else "verify-password"

    def authenticate(self, transport: ScsiTransport) -> None:
        try:
            if self.verify_method is not None:
                _exec_cmd(transport, build_set_verify_method(self.verify_method, extended=True))
            _exec_cmd(transport, build_verify_password(self.password, admin=self.is_admin))
        except ScsiCommandError as exc:
            raise AuthenticationError(f"Device rejected credentials: {exc}") from exc


@dataclass(frozen=True, slots=True)
class BiometricAuthStrategy:
    """Match-on-Chip fingerprint authentication (`SetVerifyMethod_ex(0xA5)` + `VerifyFinger`)."""

    poll: bool = False
    max_polls: int = 20
    interval_s: float = 0.25
    set_mode: bool = True
    is_admin: bool = False

    @property
    def name(self) -> str:
        return "biometric"

    def authenticate(self, transport: ScsiTransport) -> None:
        try:
            if self.set_mode:
                _exec_cmd(transport, build_set_verify_method(VERIFY_MODE_FINGERPRINT, extended=True))
            if self.poll:
                detected = False
                for attempt in range(max(1, self.max_polls)):
                    fp = detect_finger(transport)
                    if fp.finger_present:
                        detected = True
                        break
                    if attempt + 1 < self.max_polls:
                        time.sleep(self.interval_s)
                if not detected:
                    raise AuthenticationError("Timed out waiting for finger placement on sensor.")
            res = verify_finger(transport)
            if not res.matched:
                raise AuthenticationError(f"Fingerprint verification failed (status=0x{res.status:02x}).")
        except ScsiCommandError as exc:
            raise AuthenticationError(f"Biometric authentication failed: {exc}") from exc
