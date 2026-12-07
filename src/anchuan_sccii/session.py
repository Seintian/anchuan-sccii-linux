"""Type-state device session pipeline enforcing valid Anchuan SCCII hardware transitions.

State machine:
    DisconnectedDevice
      --connect(transport)--> ConnectedDevice
      --authenticate(...)---> AuthenticatedDevice
      --unlock_privdisk()---> UnlockedPrivDisk
      --logout()------------> ConnectedDevice
      --disconnect()--------> DisconnectedDevice

Each state object is frozen (immutable) and bound to a linear session token so
stale state references cannot be reused after a transition.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import TracebackType
from typing import ClassVar

from anchuan_sccii.exceptions import (
    AnchuanError,
    DeviceDisconnectedError,
    InvalidDeviceStateError,
    ProtocolError,
    ScsiCommandError,
    SessionExpiredError,
    TransportError,
)
from anchuan_sccii.profiles import DEFAULT_REGISTRY, DeviceProfile, DeviceProfileRegistry
from anchuan_sccii.protocol.auth import AuthStrategy, CheckInSdAuthStrategy, DirectPasswordAuthStrategy
from anchuan_sccii.protocol.biometric import verify_auth_status
from anchuan_sccii.protocol.cdb import (
    FirmwareInfo,
    InquiryResponse,
    ScsiCommand,
    SecureDiskState,
    build_enable_hidden_disk,
    build_get_disk_info_table,
    build_get_disk_lun,
    build_get_firmware_ver,
    build_get_sd_state,
    build_get_sn,
    build_inquiry,
    build_logout_sd,
    build_test_ready,
    build_unlock_disk,
    execute_scsi_command,
    parse_firmware_ver,
    parse_inquiry,
    parse_sd_state,
)
from anchuan_sccii.protocol.cos import CosApdu, CosResponse, execute_vendor_cmd, send_cos_cmd
from anchuan_sccii.transport.base import ScsiResponse, ScsiTransport

DEFAULT_HANDSHAKE_TIMEOUT_MS = 5_000


class _SessionToken:
    """Linear ownership token invalidating superseded state handles."""

    def __init__(self) -> None:
        self.active: bool = True

    def ensure_active(self, state_name: str) -> None:
        if not self.active:
            raise InvalidDeviceStateError(
                f"{state_name} handle is no longer active because the session transitioned to another state."
            )

    def consume(self, state_name: str) -> _SessionToken:
        self.ensure_active(state_name)
        self.active = False
        return _SessionToken()


_run_cmd = execute_scsi_command


def _run_handshake_cmd(transport: ScsiTransport, cmd: ScsiCommand, *, timeout_ms: int) -> ScsiResponse:
    try:
        resp = transport.execute(
            cmd.cdb,
            direction=cmd.direction,
            data_out=cmd.data_out,
            data_in_len=cmd.data_in_len,
            timeout_ms=timeout_ms,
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


def _run_cos(transport: ScsiTransport, cmd: bytes | CosApdu, *, resp_len: int = 256) -> CosResponse:
    try:
        return send_cos_cmd(transport, cmd, resp_len=resp_len)
    except TransportError as exc:
        raise DeviceDisconnectedError(f"Device transport lost during SendCosCmd: {exc}") from exc


def _run_vendor(transport: ScsiTransport, payload: bytes, *, flag: int = 0) -> bytes:
    try:
        return execute_vendor_cmd(transport, payload, flag=flag)
    except TransportError as exc:
        raise DeviceDisconnectedError(f"Device transport lost during ExecuteCmd: {exc}") from exc


class _ActiveSessionMixin:
    """Shared read-only and tunneling operations for active (connected) session states."""

    __slots__ = ()

    _state_name: ClassVar[str]
    transport: ScsiTransport
    _token: _SessionToken

    def get_firmware_version(self) -> FirmwareInfo:
        self._token.ensure_active(self._state_name)
        resp = _run_cmd(self.transport, build_get_firmware_ver())
        return parse_firmware_ver(resp.data)

    def get_disk_lun(self) -> int:
        self._token.ensure_active(self._state_name)
        resp = _run_cmd(self.transport, build_get_disk_lun())
        if not resp.data:
            raise ProtocolError("Empty GetDiskLun response.")
        return resp.data[0]

    def get_disk_info_table(self) -> bytes:
        self._token.ensure_active(self._state_name)
        resp = _run_cmd(self.transport, build_get_disk_info_table())
        return resp.data

    def get_serial_number(self) -> bytes:
        self._token.ensure_active(self._state_name)
        resp = _run_cmd(self.transport, build_get_sn())
        return resp.data

    def get_sd_state(self) -> SecureDiskState:
        self._token.ensure_active(self._state_name)
        resp = _run_cmd(self.transport, build_get_sd_state())
        return parse_sd_state(resp.data)

    def send_cos(self, cmd: bytes | CosApdu, *, resp_len: int = 256) -> CosResponse:
        self._token.ensure_active(self._state_name)
        return _run_cos(self.transport, cmd, resp_len=resp_len)

    def execute_vendor(self, payload: bytes, *, flag: int = 0) -> bytes:
        self._token.ensure_active(self._state_name)
        return _run_vendor(self.transport, payload, flag=flag)


@dataclass(frozen=True, slots=True)
class DisconnectedDevice:
    """Initial (or post-disconnect) state with no open hardware transport."""

    device_path: str = ""

    def connect(
        self,
        transport: ScsiTransport,
        *,
        expected_vendor: str | None = None,
        handshake_timeout_ms: int = DEFAULT_HANDSHAKE_TIMEOUT_MS,
        vid: int | None = None,
        pid: int | None = None,
        profile: DeviceProfile | None = None,
        registry: DeviceProfileRegistry = DEFAULT_REGISTRY,
    ) -> ConnectedDevice:
        """Open transport, run fast TestReady + INQUIRY handshake, and return ConnectedDevice."""
        transport.open()
        try:
            _run_handshake_cmd(transport, build_test_ready(), timeout_ms=handshake_timeout_ms)
            inq_resp = _run_handshake_cmd(transport, build_inquiry(), timeout_ms=handshake_timeout_ms)
            inquiry = parse_inquiry(inq_resp.data)
            if expected_vendor is not None and expected_vendor.lower() not in inquiry.vendor.lower():
                raise ProtocolError(
                    f"Unexpected SCSI vendor {inquiry.vendor!r}; expected substring {expected_vendor!r}."
                )
        except Exception:
            transport.close()
            raise

        resolved_profile = profile or registry.match(vid=vid, pid=pid, inquiry_vendor=inquiry.vendor)
        return ConnectedDevice(
            transport=transport,
            inquiry=inquiry,
            profile=resolved_profile,
            _token=_SessionToken(),
        )

    def authenticate(self, *_args: object, **_kwargs: object) -> AuthenticatedDevice:
        raise InvalidDeviceStateError("Cannot authenticate while disconnected; call connect() first.")

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        raise InvalidDeviceStateError("Cannot unlock PrivDisk while disconnected.")

    def logout(self) -> ConnectedDevice:
        raise InvalidDeviceStateError("Cannot logout while disconnected.")


@dataclass(frozen=True, slots=True)
class ConnectedDevice(_ActiveSessionMixin):
    """Connected device after successful TestReady + INQUIRY handshake (unauthenticated)."""

    _state_name: ClassVar[str] = "ConnectedDevice"

    transport: ScsiTransport
    inquiry: InquiryResponse
    profile: DeviceProfile
    _token: _SessionToken = field(repr=False)

    def __enter__(self) -> ConnectedDevice:
        self._token.ensure_active(self._state_name)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._token.active:
            self.disconnect()

    def authenticate(
        self,
        credential: bytes | AuthStrategy,
        *,
        admin: bool = False,
        verify_method: int | None = None,
    ) -> AuthenticatedDevice:
        """Authenticate using an `AuthStrategy` or raw password bytes (legacy direct verify)."""
        self._token.ensure_active(self._state_name)
        strategy: AuthStrategy = (
            credential
            if isinstance(credential, AuthStrategy)
            else DirectPasswordAuthStrategy(password=bytes(credential), is_admin=admin, verify_method=verify_method)
        )
        strategy.authenticate(self.transport)

        already_unlocked = (
            isinstance(strategy, CheckInSdAuthStrategy)
            and strategy.effective_flag == 0
            and self.profile.capabilities.checkin_unlocks_privdisk
        )
        next_token = self._token.consume(self._state_name)
        return AuthenticatedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            profile=self.profile,
            is_admin=strategy.is_admin,
            _privdisk_already_unlocked=already_unlocked,
            _token=next_token,
        )

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        self._token.ensure_active(self._state_name)
        raise InvalidDeviceStateError("Cannot unlock PrivDisk before authenticating; call authenticate() first.")

    def logout(self) -> ConnectedDevice:
        self._token.ensure_active(self._state_name)
        raise InvalidDeviceStateError("Device is not authenticated or unlocked.")

    def disconnect(self) -> DisconnectedDevice:
        self._token.consume(self._state_name)
        path = self.transport.device_path
        self.transport.close()
        return DisconnectedDevice(device_path=path)


@dataclass(frozen=True, slots=True)
class AuthenticatedDevice(_ActiveSessionMixin):
    """Authenticated device ready to unlock PrivDisk or issue privileged commands."""

    _state_name: ClassVar[str] = "AuthenticatedDevice"

    transport: ScsiTransport
    inquiry: InquiryResponse
    profile: DeviceProfile
    is_admin: bool
    _token: _SessionToken = field(repr=False)
    _privdisk_already_unlocked: bool = field(default=False, repr=False)

    def __enter__(self) -> AuthenticatedDevice:
        self._token.ensure_active(self._state_name)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._token.active:
            try:
                self.disconnect()
            except AnchuanError:
                if exc_type is None:
                    raise

    def enable_hidden_disk(self) -> None:
        self._token.ensure_active(self._state_name)
        _run_cmd(self.transport, build_enable_hidden_disk())

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        """Issue UnlockDisk (0xFB 0x42) unless CheckInSD(flag=0) already unlocked PrivDisk."""
        self._token.ensure_active(self._state_name)
        if not self._privdisk_already_unlocked:
            _run_cmd(self.transport, build_unlock_disk())
        next_token = self._token.consume(self._state_name)
        return UnlockedPrivDisk(
            transport=self.transport,
            inquiry=self.inquiry,
            profile=self.profile,
            is_admin=self.is_admin,
            _token=next_token,
        )

    def logout(self) -> ConnectedDevice:
        """Issue LogoutSD (0xFB 0x25) and return to ConnectedDevice."""
        self._token.ensure_active(self._state_name)
        _run_cmd(self.transport, build_logout_sd())
        next_token = self._token.consume(self._state_name)
        return ConnectedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            profile=self.profile,
            _token=next_token,
        )

    def force_disconnect(self) -> DisconnectedDevice:
        """Close transport and return DisconnectedDevice without sending LogoutSD."""
        self._token.consume(self._state_name)
        path = self.transport.device_path
        self.transport.close()
        return DisconnectedDevice(device_path=path)

    def disconnect(self) -> DisconnectedDevice:
        """Issue LogoutSD (0xFB 0x25) and always close the underlying transport."""
        self._token.ensure_active(self._state_name)
        path = self.transport.device_path
        try:
            _run_cmd(self.transport, build_logout_sd())
        finally:
            self._token.active = False
            self.transport.close()
        return DisconnectedDevice(device_path=path)


@dataclass(frozen=True, slots=True)
class UnlockedPrivDisk(_ActiveSessionMixin):
    """Active session with PrivDisk (LUN 1) unlocked."""

    _state_name: ClassVar[str] = "UnlockedPrivDisk"

    transport: ScsiTransport
    inquiry: InquiryResponse
    profile: DeviceProfile
    is_admin: bool
    _token: _SessionToken = field(repr=False)

    def __enter__(self) -> UnlockedPrivDisk:
        self._token.ensure_active(self._state_name)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._token.active:
            try:
                self.disconnect()
            except AnchuanError:
                if exc_type is None:
                    raise

    def ensure_unlocked(self) -> None:
        """Verify PrivDisk remains unlocked, detecting hardware idle auto-lock or USB disconnect.

        Probes `GetSDState` (`0xFB 0x44`) first; if the control LUN does not support `GetSDState`
        (e.g. LUN 2 returning sense `0x052000` / `0x090100`), falls back to `VrfAuth` (`0xF8 0xAA`).

        Raises:
            SessionExpiredError: Hardware auto-locked PrivDisk after idle timeout.
            DeviceDisconnectedError: USB stick reset or disconnected unexpectedly.
        """
        try:
            state = self.get_sd_state()
            unlocked = state.is_unlocked
        except ScsiCommandError as exc:
            if self.profile.capabilities.supports_get_sd_state_on_control_lun:
                raise
            try:
                vrf = verify_auth_status(self.transport)
            except TransportError as t_exc:
                raise DeviceDisconnectedError(f"Device transport lost during VrfAuth fallback: {t_exc}") from t_exc
            except ScsiCommandError:
                raise exc from None
            unlocked = vrf.ok

        if not unlocked:
            raise SessionExpiredError(
                "Hardware auto-locked PrivDisk after idle timeout; call downgrade_to_connected() "
                "and re-authenticate (fingerprint or password)."
            )

    def downgrade_to_connected(self) -> ConnectedDevice:
        """Transition back to ConnectedDevice after hardware auto-lock without sending LogoutSD."""
        next_token = self._token.consume(self._state_name)
        return ConnectedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            profile=self.profile,
            _token=next_token,
        )

    def force_disconnect(self) -> DisconnectedDevice:
        """Close transport and return DisconnectedDevice after an unexpected USB reset/disconnect."""
        self._token.consume(self._state_name)
        path = self.transport.device_path
        self.transport.close()
        return DisconnectedDevice(device_path=path)

    def enable_hidden_disk(self) -> None:
        self._token.ensure_active(self._state_name)
        _run_cmd(self.transport, build_enable_hidden_disk())

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        self._token.ensure_active(self._state_name)
        raise InvalidDeviceStateError("PrivDisk is already unlocked.")

    def logout(self) -> ConnectedDevice:
        """Issue LogoutSD (0xFB 0x25) to lock PrivDisk and return to ConnectedDevice."""
        self._token.ensure_active(self._state_name)
        _run_cmd(self.transport, build_logout_sd())
        next_token = self._token.consume(self._state_name)
        return ConnectedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            profile=self.profile,
            _token=next_token,
        )

    def disconnect(self) -> DisconnectedDevice:
        """Issue LogoutSD (0xFB 0x25) and always close the underlying transport."""
        self._token.ensure_active(self._state_name)
        path = self.transport.device_path
        try:
            _run_cmd(self.transport, build_logout_sd())
        finally:
            self._token.active = False
            self.transport.close()
        return DisconnectedDevice(device_path=path)
