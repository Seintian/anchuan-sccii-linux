"""Authentication strategies (Strategy Pattern) for Anchuan SCCII sessions.

Provides pluggable authentication strategies matching the recovered vendor flows:
- `CheckInSdAuthStrategy`: `UserTool.exe` challenge-response password flow
  (`SetVerifyMethod(0x5A)` -> `GetDataKey` -> `CalcTransKey` -> `3DES-EDE-ECB` -> `CheckInSD`).
- `DirectPasswordAuthStrategy`: Direct `VerifyPassword` (`0xFB 0x21`) / `VerifyAdminPassword` (`0xFB 0x40`).
- `BiometricAuthStrategy`: Match-on-Chip fingerprint verification (`SetVerifyMethod_ex(0xA5)` + `0xF8 0x03`).
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

from anchuan_sccii.exceptions import (
    AuthenticationError,
    DeviceDisconnectedError,
    ProtocolError,
    ScsiCommandError,
    TransportError,
)
from anchuan_sccii.profiles import DeviceProfile
from anchuan_sccii.protocol.biometric import detect_finger, verify_finger
from anchuan_sccii.protocol.cdb import (
    VERIFY_MODE_FINGERPRINT,
    VERIFY_MODE_PASSWORD,
    build_check_in_sd,
    build_get_data_key,
    build_set_verify_method,
    build_verify_password,
    execute_scsi_command,
)
from anchuan_sccii.protocol.crypto import build_checkin_proof
from anchuan_sccii.transport.base import ScsiTransport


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
    3. `proof = build_checkin_proof(password, seed_512, des_word_endian=...)` (`CalcTransKey` + 3DES-EDE-ECB)
    4. `CheckInSD(proof, flag=...)` (`0xFB 0x22`, 512 B OUT)
    """

    password: bytes = field(repr=False)
    max_len: int = 0x80
    flag: int | None = None
    des_word_endian: Literal["little", "big"] | None = None
    profile: DeviceProfile | None = None

    def __post_init__(self) -> None:
        endian = self.effective_des_word_endian
        if endian not in ("little", "big"):
            raise ProtocolError(f"des_word_endian must be 'little' or 'big', got {endian!r}")

    @property
    def effective_flag(self) -> int:
        if self.flag is not None:
            return self.flag
        if self.profile is not None:
            return self.profile.capabilities.checkin_flag
        return 0

    @property
    def effective_des_word_endian(self) -> Literal["little", "big"]:
        if self.des_word_endian is not None:
            return self.des_word_endian
        if self.profile is not None:
            return self.profile.capabilities.des_word_endian
        return "little"

    @property
    def name(self) -> str:
        return "checkin-sd"

    @property
    def is_admin(self) -> bool:
        return False

    def authenticate(self, transport: ScsiTransport) -> None:
        try:
            execute_scsi_command(transport, build_set_verify_method(VERIFY_MODE_PASSWORD, extended=False))
            seed_resp = execute_scsi_command(transport, build_get_data_key(sectors=1))
            proof = build_checkin_proof(
                self.password,
                seed_resp.data,
                max_len=self.max_len,
                des_word_endian=self.effective_des_word_endian,
            )
            execute_scsi_command(transport, build_check_in_sd(proof, flag=self.effective_flag))
        except ScsiCommandError as exc:
            raise AuthenticationError(f"Device rejected CheckInSD credentials: {exc}") from exc


@dataclass(frozen=True, slots=True)
class DirectPasswordAuthStrategy:
    """Direct sector-padded password verification (`0xFB 0x21` / `0xFB 0x40`)."""

    password: bytes = field(repr=False)
    is_admin: bool = False
    verify_method: int | None = None

    @property
    def name(self) -> str:
        return "verify-admin-password" if self.is_admin else "verify-password"

    def authenticate(self, transport: ScsiTransport) -> None:
        try:
            if self.verify_method is not None:
                execute_scsi_command(
                    transport,
                    build_set_verify_method(
                        self.verify_method,
                        extended=(self.verify_method == VERIFY_MODE_FINGERPRINT),
                    ),
                )
            execute_scsi_command(transport, build_verify_password(self.password, admin=self.is_admin))
        except ScsiCommandError as exc:
            raise AuthenticationError(f"Device rejected credentials: {exc}") from exc


@dataclass(frozen=True, slots=True)
class BiometricAuthStrategy:
    """Match-on-Chip fingerprint authentication (`SetVerifyMethod_ex(0xA5)` + `VerifyFinger`)."""

    poll: bool = False
    max_polls: int = 20
    interval_s: float = 0.25
    set_mode: bool = True

    def __post_init__(self) -> None:
        if not math.isfinite(self.interval_s) or self.interval_s < 0:
            raise ProtocolError(f"Biometric poll interval must be a finite number >= 0, got {self.interval_s}")

    @property
    def name(self) -> str:
        return "biometric"

    @property
    def is_admin(self) -> bool:
        return False

    def authenticate(self, transport: ScsiTransport) -> None:
        try:
            if self.set_mode:
                execute_scsi_command(transport, build_set_verify_method(VERIFY_MODE_FINGERPRINT, extended=True))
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
        except DeviceDisconnectedError:
            raise
        except TransportError as exc:
            raise DeviceDisconnectedError(f"Device transport lost during biometric authentication: {exc}") from exc
        except ScsiCommandError as exc:
            raise AuthenticationError(f"Biometric authentication failed: {exc}") from exc
