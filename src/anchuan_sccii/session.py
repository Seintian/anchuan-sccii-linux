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

from anchuan_sccii.exceptions import (
    AnchuanError,
    DeviceDisconnectedError,
    InvalidDeviceStateError,
    ProtocolError,
    ScsiCommandError,
    SessionExpiredError,
    TransportError,
)
from anchuan_sccii.protocol.auth import AuthStrategy, DirectPasswordAuthStrategy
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

        return ConnectedDevice(
            transport=transport,
            inquiry=inquiry,
            _token=_SessionToken(),
        )

    def authenticate(self, *_args: object, **_kwargs: object) -> AuthenticatedDevice:
        raise InvalidDeviceStateError("Cannot authenticate while disconnected; call connect() first.")

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        raise InvalidDeviceStateError("Cannot unlock PrivDisk while disconnected.")

    def logout(self) -> ConnectedDevice:
        raise InvalidDeviceStateError("Cannot logout while disconnected.")


@dataclass(frozen=True, slots=True)
class ConnectedDevice:
    """Connected device after successful TestReady + INQUIRY handshake (unauthenticated)."""

    transport: ScsiTransport
    inquiry: InquiryResponse
    _token: _SessionToken = field(repr=False)

    def __enter__(self) -> ConnectedDevice:
        self._token.ensure_active("ConnectedDevice")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._token.active:
            self.disconnect()

    def get_firmware_version(self) -> FirmwareInfo:
        self._token.ensure_active("ConnectedDevice")
        resp = _run_cmd(self.transport, build_get_firmware_ver())
        return parse_firmware_ver(resp.data)

    def get_disk_lun(self) -> int:
        self._token.ensure_active("ConnectedDevice")
        resp = _run_cmd(self.transport, build_get_disk_lun())
        if not resp.data:
            raise ProtocolError("Empty GetDiskLun response.")
        return resp.data[0]

    def get_disk_info_table(self) -> bytes:
        self._token.ensure_active("ConnectedDevice")
        resp = _run_cmd(self.transport, build_get_disk_info_table())
        return resp.data

    def get_serial_number(self) -> bytes:
        self._token.ensure_active("ConnectedDevice")
        resp = _run_cmd(self.transport, build_get_sn())
        return resp.data

    def get_sd_state(self) -> SecureDiskState:
        self._token.ensure_active("ConnectedDevice")
        resp = _run_cmd(self.transport, build_get_sd_state())
        return parse_sd_state(resp.data)

    def send_cos(self, cmd: bytes | CosApdu, *, resp_len: int = 256) -> CosResponse:
        self._token.ensure_active("ConnectedDevice")
        return _run_cos(self.transport, cmd, resp_len=resp_len)

    def execute_vendor(self, payload: bytes, *, flag: int = 0) -> bytes:
        self._token.ensure_active("ConnectedDevice")
        return _run_vendor(self.transport, payload, flag=flag)

    def authenticate(
        self,
        credential: bytes | AuthStrategy,
        *,
        admin: bool = False,
        verify_method: int | None = None,
    ) -> AuthenticatedDevice:
        """Authenticate using an `AuthStrategy` or raw password bytes (legacy direct verify)."""
        self._token.ensure_active("ConnectedDevice")
        strategy: AuthStrategy = (
            credential
            if isinstance(credential, AuthStrategy)
            else DirectPasswordAuthStrategy(password=bytes(credential), is_admin=admin, verify_method=verify_method)
        )
        strategy.authenticate(self.transport)

        next_token = self._token.consume("ConnectedDevice")
        return AuthenticatedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            is_admin=strategy.is_admin,
            _token=next_token,
        )

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        self._token.ensure_active("ConnectedDevice")
        raise InvalidDeviceStateError("Cannot unlock PrivDisk before authenticating; call authenticate() first.")

    def logout(self) -> ConnectedDevice:
        self._token.ensure_active("ConnectedDevice")
        raise InvalidDeviceStateError("Device is not authenticated or unlocked.")

    def disconnect(self) -> DisconnectedDevice:
        self._token.consume("ConnectedDevice")
        path = self.transport.device_path
        self.transport.close()
        return DisconnectedDevice(device_path=path)


@dataclass(frozen=True, slots=True)
class AuthenticatedDevice:
    """Authenticated device ready to unlock PrivDisk or issue privileged commands."""

    transport: ScsiTransport
    inquiry: InquiryResponse
    is_admin: bool
    _token: _SessionToken = field(repr=False)

    def __enter__(self) -> AuthenticatedDevice:
        self._token.ensure_active("AuthenticatedDevice")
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

    def get_firmware_version(self) -> FirmwareInfo:
        self._token.ensure_active("AuthenticatedDevice")
        resp = _run_cmd(self.transport, build_get_firmware_ver())
        return parse_firmware_ver(resp.data)

    def get_disk_lun(self) -> int:
        self._token.ensure_active("AuthenticatedDevice")
        resp = _run_cmd(self.transport, build_get_disk_lun())
        if not resp.data:
            raise ProtocolError("Empty GetDiskLun response.")
        return resp.data[0]

    def get_disk_info_table(self) -> bytes:
        self._token.ensure_active("AuthenticatedDevice")
        resp = _run_cmd(self.transport, build_get_disk_info_table())
        return resp.data

    def get_serial_number(self) -> bytes:
        self._token.ensure_active("AuthenticatedDevice")
        resp = _run_cmd(self.transport, build_get_sn())
        return resp.data

    def get_sd_state(self) -> SecureDiskState:
        self._token.ensure_active("AuthenticatedDevice")
        resp = _run_cmd(self.transport, build_get_sd_state())
        return parse_sd_state(resp.data)

    def send_cos(self, cmd: bytes | CosApdu, *, resp_len: int = 256) -> CosResponse:
        self._token.ensure_active("AuthenticatedDevice")
        return _run_cos(self.transport, cmd, resp_len=resp_len)

    def execute_vendor(self, payload: bytes, *, flag: int = 0) -> bytes:
        self._token.ensure_active("AuthenticatedDevice")
        return _run_vendor(self.transport, payload, flag=flag)

    def enable_hidden_disk(self) -> None:
        self._token.ensure_active("AuthenticatedDevice")
        _run_cmd(self.transport, build_enable_hidden_disk())

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        """Issue UnlockDisk (0xFB 0x42) and transition to UnlockedPrivDisk."""
        self._token.ensure_active("AuthenticatedDevice")
        _run_cmd(self.transport, build_unlock_disk())
        next_token = self._token.consume("AuthenticatedDevice")
        return UnlockedPrivDisk(
            transport=self.transport,
            inquiry=self.inquiry,
            is_admin=self.is_admin,
            _token=next_token,
        )

    def logout(self) -> ConnectedDevice:
        """Issue LogoutSD (0xFB 0x25) and return to ConnectedDevice."""
        self._token.ensure_active("AuthenticatedDevice")
        _run_cmd(self.transport, build_logout_sd())
        next_token = self._token.consume("AuthenticatedDevice")
        return ConnectedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            _token=next_token,
        )

    def force_disconnect(self) -> DisconnectedDevice:
        """Close transport and return DisconnectedDevice without sending LogoutSD."""
        self._token.consume("AuthenticatedDevice")
        path = self.transport.device_path
        self.transport.close()
        return DisconnectedDevice(device_path=path)

    def disconnect(self) -> DisconnectedDevice:
        """Issue LogoutSD (0xFB 0x25) and always close the underlying transport."""
        self._token.ensure_active("AuthenticatedDevice")
        path = self.transport.device_path
        try:
            _run_cmd(self.transport, build_logout_sd())
        finally:
            self._token.active = False
            self.transport.close()
        return DisconnectedDevice(device_path=path)


@dataclass(frozen=True, slots=True)
class UnlockedPrivDisk:
    """Active session with PrivDisk (LUN 1) unlocked."""

    transport: ScsiTransport
    inquiry: InquiryResponse
    is_admin: bool
    _token: _SessionToken = field(repr=False)

    def __enter__(self) -> UnlockedPrivDisk:
        self._token.ensure_active("UnlockedPrivDisk")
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

    def get_firmware_version(self) -> FirmwareInfo:
        self._token.ensure_active("UnlockedPrivDisk")
        resp = _run_cmd(self.transport, build_get_firmware_ver())
        return parse_firmware_ver(resp.data)

    def get_disk_lun(self) -> int:
        self._token.ensure_active("UnlockedPrivDisk")
        resp = _run_cmd(self.transport, build_get_disk_lun())
        if not resp.data:
            raise ProtocolError("Empty GetDiskLun response.")
        return resp.data[0]

    def get_disk_info_table(self) -> bytes:
        self._token.ensure_active("UnlockedPrivDisk")
        resp = _run_cmd(self.transport, build_get_disk_info_table())
        return resp.data

    def get_serial_number(self) -> bytes:
        self._token.ensure_active("UnlockedPrivDisk")
        resp = _run_cmd(self.transport, build_get_sn())
        return resp.data

    def get_sd_state(self) -> SecureDiskState:
        self._token.ensure_active("UnlockedPrivDisk")
        resp = _run_cmd(self.transport, build_get_sd_state())
        return parse_sd_state(resp.data)

    def ensure_unlocked(self) -> None:
        """Poll GetSDState (0xFB 0x44) to detect hardware idle auto-lock or USB disconnect.

        Raises:
            SessionExpiredError: Hardware auto-locked PrivDisk after idle timeout.
            DeviceDisconnectedError: USB stick reset or disconnected unexpectedly.
        """
        state = self.get_sd_state()
        if not state.is_unlocked:
            raise SessionExpiredError(
                "Hardware auto-locked PrivDisk after idle timeout; call downgrade_to_connected() "
                "and re-authenticate (fingerprint or password)."
            )

    def downgrade_to_connected(self) -> ConnectedDevice:
        """Transition back to ConnectedDevice after hardware auto-lock without sending LogoutSD."""
        next_token = self._token.consume("UnlockedPrivDisk")
        return ConnectedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            _token=next_token,
        )

    def force_disconnect(self) -> DisconnectedDevice:
        """Close transport and return DisconnectedDevice after an unexpected USB reset/disconnect."""
        self._token.consume("UnlockedPrivDisk")
        path = self.transport.device_path
        self.transport.close()
        return DisconnectedDevice(device_path=path)

    def send_cos(self, cmd: bytes | CosApdu, *, resp_len: int = 256) -> CosResponse:
        self._token.ensure_active("UnlockedPrivDisk")
        return _run_cos(self.transport, cmd, resp_len=resp_len)

    def execute_vendor(self, payload: bytes, *, flag: int = 0) -> bytes:
        self._token.ensure_active("UnlockedPrivDisk")
        return _run_vendor(self.transport, payload, flag=flag)

    def enable_hidden_disk(self) -> None:
        self._token.ensure_active("UnlockedPrivDisk")
        _run_cmd(self.transport, build_enable_hidden_disk())

    def unlock_privdisk(self) -> UnlockedPrivDisk:
        self._token.ensure_active("UnlockedPrivDisk")
        raise InvalidDeviceStateError("PrivDisk is already unlocked.")

    def logout(self) -> ConnectedDevice:
        """Issue LogoutSD (0xFB 0x25) to lock PrivDisk and return to ConnectedDevice."""
        self._token.ensure_active("UnlockedPrivDisk")
        _run_cmd(self.transport, build_logout_sd())
        next_token = self._token.consume("UnlockedPrivDisk")
        return ConnectedDevice(
            transport=self.transport,
            inquiry=self.inquiry,
            _token=next_token,
        )

    def disconnect(self) -> DisconnectedDevice:
        """Issue LogoutSD (0xFB 0x25) and always close the underlying transport."""
        self._token.ensure_active("UnlockedPrivDisk")
        path = self.transport.device_path
        try:
            _run_cmd(self.transport, build_logout_sd())
        finally:
            self._token.active = False
            self.transport.close()
        return DisconnectedDevice(device_path=path)
