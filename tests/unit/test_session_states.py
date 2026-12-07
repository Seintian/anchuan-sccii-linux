"""Unit tests for Type-State session transitions, linear token safety, and auto-lock recovery."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import (
    DeviceDisconnectedError,
    InvalidDeviceStateError,
    ProtocolError,
    SessionExpiredError,
)
from anchuan_sccii.session import DisconnectedDevice
from anchuan_sccii.transport.mock import MockScsiTransport


def test_disconnected_rejects_invalid_transitions() -> None:
    dev = DisconnectedDevice()
    with pytest.raises(InvalidDeviceStateError):
        dev.authenticate(b"pw")
    with pytest.raises(InvalidDeviceStateError):
        dev.unlock_privdisk()
    with pytest.raises(InvalidDeviceStateError):
        dev.logout()


def test_connected_rejects_unlock_and_logout() -> None:
    mock = MockScsiTransport()
    connected = DisconnectedDevice().connect(mock, expected_vendor="ANCHUAN")
    try:
        with pytest.raises(InvalidDeviceStateError):
            connected.unlock_privdisk()
        with pytest.raises(InvalidDeviceStateError):
            connected.logout()
    finally:
        connected.disconnect()


def test_linear_token_prevents_stale_state_reuse() -> None:
    mock = MockScsiTransport(expected_password=b"pass")
    connected = DisconnectedDevice().connect(mock)
    authed = connected.authenticate(b"pass")

    # Stale ConnectedDevice handle must reject any further operations
    with pytest.raises(InvalidDeviceStateError):
        connected.get_sd_state()
    with pytest.raises(InvalidDeviceStateError):
        connected.disconnect()

    unlocked = authed.unlock_privdisk()
    with pytest.raises(InvalidDeviceStateError):
        authed.unlock_privdisk()
    with pytest.raises(InvalidDeviceStateError):
        unlocked.unlock_privdisk()

    unlocked.disconnect()


def test_vendor_mismatch_closes_transport() -> None:
    mock = MockScsiTransport(vendor="OTHER")
    with pytest.raises(ProtocolError):
        DisconnectedDevice().connect(mock, expected_vendor="ANCHUAN")
    assert mock.is_open is False


def test_hardware_idle_auto_lock_and_unexpected_disconnect() -> None:
    mock = MockScsiTransport(expected_password=b"pass")
    unlocked = DisconnectedDevice().connect(mock).authenticate(b"pass").unlock_privdisk()

    # Healthy unlocked state
    unlocked.ensure_unlocked()

    # Simulate firmware idle auto-lock
    mock.privdisk_unlocked = False
    mock.authenticated = False
    with pytest.raises(SessionExpiredError):
        unlocked.ensure_unlocked()

    # Clean downgrade back to ConnectedDevice for re-authentication
    connected = unlocked.downgrade_to_connected()
    re_unlocked = connected.authenticate(b"pass").unlock_privdisk()
    assert re_unlocked.get_sd_state().is_unlocked is True

    # Simulate sudden USB disconnect (transport closed underneath)
    mock.close()
    with pytest.raises(DeviceDisconnectedError):
        re_unlocked.ensure_unlocked()

    disconnected = re_unlocked.force_disconnect()
    assert isinstance(disconnected, DisconnectedDevice)
    assert mock.is_open is False


def test_session_disconnect_fd_leak_safety_and_context_managers() -> None:
    from anchuan_sccii.exceptions import ScsiCommandError
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse

    # connect() failing TestReady must raise ScsiCommandError and close transport
    not_ready = MockScsiTransport(ready=False)
    with pytest.raises(ScsiCommandError, match="TestReady"):
        DisconnectedDevice().connect(not_ready)
    assert not_ready.is_open is False

    # LogoutSD failing during AuthenticatedDevice.disconnect() and UnlockedPrivDisk.disconnect()
    # must still close the underlying transport (no FD leak)
    class _FailingLogoutTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[:2] == b"\xfb\x25":
                return ScsiResponse(status=0x02, sense=b"\x70\x00\x05" + b"\x00" * 15)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t1 = _FailingLogoutTransport(expected_password=b"pass")
    auth = DisconnectedDevice().connect(t1).authenticate(b"pass")
    with pytest.raises(ScsiCommandError, match="LogoutSD"):
        auth.disconnect()
    assert t1.is_open is False

    t2 = _FailingLogoutTransport(expected_password=b"pass")
    unlocked = DisconnectedDevice().connect(t2).authenticate(b"pass").unlock_privdisk()
    with pytest.raises(ScsiCommandError, match="LogoutSD"):
        unlocked.disconnect()
    assert t2.is_open is False

    # Context managers across ConnectedDevice, AuthenticatedDevice, UnlockedPrivDisk
    t_cm1 = MockScsiTransport()
    with DisconnectedDevice().connect(t_cm1) as conn:
        assert conn.get_serial_number() == b"4B7D0C4B0103B3F4"
    assert t_cm1.is_open is False

    t_cm2 = MockScsiTransport(expected_password=b"pass")
    with DisconnectedDevice().connect(t_cm2).authenticate(b"pass") as auth_cm:
        assert auth_cm.get_disk_lun() == 1
        assert auth_cm.get_firmware_version().version == "SCCII-FW-2.04"
        assert auth_cm.get_disk_info_table().startswith(b"SCC2")
        assert auth_cm.get_serial_number() == b"4B7D0C4B0103B3F4"
    assert t_cm2.is_open is False

    t_cm3 = MockScsiTransport(expected_password=b"pass")
    with DisconnectedDevice().connect(t_cm3).authenticate(b"pass").unlock_privdisk() as unl_cm:
        assert unl_cm.get_disk_lun() == 1
        assert unl_cm.get_disk_info_table().startswith(b"SCC2")
        assert unl_cm.get_serial_number() == b"4B7D0C4B0103B3F4"
        unl_cm.enable_hidden_disk()
        assert t_cm3.hidden_disk_enabled is True
    assert t_cm3.is_open is False


def test_session_fast_handshake_timeout() -> None:
    from anchuan_sccii.session import DEFAULT_HANDSHAKE_TIMEOUT_MS
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse

    seen_timeouts: list[int | None] = []

    class _TimeoutSpyTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            seen_timeouts.append(timeout_ms)
            return super().execute(
                cdb,
                direction=direction,
                data_out=data_out,
                data_in_len=data_in_len,
                timeout_ms=timeout_ms,
            )

    assert DEFAULT_HANDSHAKE_TIMEOUT_MS == 5_000
    t = _TimeoutSpyTransport()
    with DisconnectedDevice().connect(t) as conn:
        assert seen_timeouts == [5_000, 5_000]
        conn.get_firmware_version()
        assert seen_timeouts[-1] is None

    seen_timeouts.clear()
    t2 = _TimeoutSpyTransport()
    with DisconnectedDevice().connect(t2, handshake_timeout_ms=1_250):
        assert seen_timeouts == [1_250, 1_250]


def test_ensure_unlocked_falls_back_to_vrf_auth_on_lun2_and_mock_rejects_redundant_unlock() -> None:
    from anchuan_sccii.protocol.auth import CheckInSdAuthStrategy
    from anchuan_sccii.protocol.cdb import build_unlock_disk
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse

    class _NoSdStateMock(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[:2] == b"\xfb\x44":  # GetSDState unsupported on LUN 2
                return ScsiResponse(status=0x02, sense=b"\x70\x00\x09" + b"\x00" * 9 + b"\x01\x00" + b"\x00" * 4)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t = _NoSdStateMock(expected_password=b"pass")
    conn = DisconnectedDevice().connect(t)
    auth = conn.authenticate(CheckInSdAuthStrategy(password=b"pass", profile=conn.profile))
    unlocked = auth.unlock_privdisk()
    # CheckInSD(flag=0) must NOT send a redundant UnlockDisk (0xFB 0x42)
    assert not any(rec.cdb[:2] == b"\xfb\x42" for rec in t.history)
    # Direct redundant UnlockDisk on an already-unlocked mock must return vendor sense 0x090200
    dup = t.execute(build_unlock_disk().cdb, direction=DataDirection.NONE)
    assert dup.status == 0x02
    assert dup.sense_code == 0x090200

    # ensure_unlocked falls back to VrfAuth (0xF8 0xAA) when GetSDState returns 0x090100
    unlocked.ensure_unlocked()
    t.authenticated = False
    with pytest.raises(SessionExpiredError):
        unlocked.ensure_unlocked()
    unlocked.force_disconnect()
    assert not t.is_open
