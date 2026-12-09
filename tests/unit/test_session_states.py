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


def test_typestate_omits_illegal_transitions_statically() -> None:
    dev = DisconnectedDevice()
    assert not hasattr(dev, "authenticate")
    assert not hasattr(dev, "unlock_privdisk")
    assert not hasattr(dev, "logout")

    mock = MockScsiTransport()
    connected = dev.connect(mock, expected_vendor="ANCHUAN")
    try:
        assert not hasattr(connected, "unlock_privdisk")
        assert not hasattr(connected, "logout")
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
    assert not hasattr(unlocked, "unlock_privdisk")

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


def test_session_error_exit_and_mock_edge_branches() -> None:
    from anchuan_sccii.exceptions import DeviceDisconnectedError, ScsiCommandError, TransportError
    from anchuan_sccii.profiles import DeviceCapabilities, DeviceProfile
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse

    # 1. _run_cos / _run_vendor wrap TransportError into DeviceDisconnectedError
    class _FailingCosVendorMock(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[0] in (0xF7, 0xF8):
                raise TransportError("usb disconnected")
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t_fail = _FailingCosVendorMock()
    with DisconnectedDevice().connect(t_fail) as conn:
        with pytest.raises(DeviceDisconnectedError, match="SendCosCmd"):
            conn.send_cos(b"\x00\xa4\x04\x00")
        with pytest.raises(DeviceDisconnectedError, match="ExecuteCmd"):
            conn.execute_vendor(b"\x02")

    # 2. ConnectedDevice.__exit__ & _AuthenticatedSessionMixin.__exit__ when token already consumed
    t_consumed = MockScsiTransport(expected_password=b"pass")
    with DisconnectedDevice().connect(t_consumed) as conn2:
        auth2 = conn2.authenticate(b"pass")
    assert bool(t_consumed.is_open) is True  # conn2 was consumed, so __exit__ didn't close transport
    with auth2:
        auth2.force_disconnect()
    assert bool(t_consumed.is_open) is False

    # 3. _AuthenticatedSessionMixin.__exit__ when disconnect() raises AnchuanError
    class _FailLogoutMock(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[:2] == b"\xfb\x25":
                raise TransportError("logout failed")
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    # exc_type is None -> re-raises AnchuanError from disconnect()
    with (
        pytest.raises(TransportError, match="logout failed"),
        DisconnectedDevice().connect(_FailLogoutMock(expected_password=b"pass")).authenticate(b"pass"),
    ):
        pass

    # exc_type is not None -> suppresses AnchuanError so original exception propagates
    with (
        pytest.raises(RuntimeError, match="original"),
        DisconnectedDevice().connect(_FailLogoutMock(expected_password=b"pass")).authenticate(b"pass"),
    ):
        raise RuntimeError("original")

    # 4. ensure_unlocked: profile supports GetSDState -> re-raises ScsiCommandError directly
    strict_profile = DeviceProfile(
        profile_id="strict-v1",
        manufacturer="Anchuan",
        model_name="Strict",
        vid=0xABCD,
        pid=0x1000,
        capabilities=DeviceCapabilities(supports_get_sd_state_on_control_lun=True),
    )

    class _FailSdStateAndVrfMock(MockScsiTransport):
        def __init__(self, *, vrf_mode: str) -> None:
            super().__init__(expected_password=b"pass")
            self.vrf_mode = vrf_mode

        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[:2] == b"\xfb\x44":
                return ScsiResponse(status=0x02, sense=b"\x70\x00\x05" + b"\x00" * 9 + b"\x20\x00" + b"\x00" * 4)
            if cdb[0] == 0xF8:
                if self.vrf_mode == "transport":
                    raise TransportError("vrf usb drop")
                if self.vrf_mode == "scsi":
                    return ScsiResponse(status=0x02, sense=b"\x70\x00\x05" + b"\x00" * 9 + b"\x24\x00" + b"\x00" * 4)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t_strict = _FailSdStateAndVrfMock(vrf_mode="ok")
    unl_strict = DisconnectedDevice().connect(t_strict, profile=strict_profile).authenticate(b"pass").unlock_privdisk()
    with pytest.raises(ScsiCommandError):
        unl_strict.ensure_unlocked()
    unl_strict.force_disconnect()

    # VrfAuth fallback raising TransportError -> DeviceDisconnectedError
    t_vrf_tr = _FailSdStateAndVrfMock(vrf_mode="transport")
    unl_tr = DisconnectedDevice().connect(t_vrf_tr).authenticate(b"pass").unlock_privdisk()
    with pytest.raises(DeviceDisconnectedError, match="VrfAuth fallback"):
        unl_tr.ensure_unlocked()
    unl_tr.force_disconnect()

    # VrfAuth fallback raising ScsiCommandError -> re-raises original GetSDState ScsiCommandError
    t_vrf_sc = _FailSdStateAndVrfMock(vrf_mode="scsi")
    unl_sc = DisconnectedDevice().connect(t_vrf_sc).authenticate(b"pass").unlock_privdisk()
    with pytest.raises(ScsiCommandError):
        unl_sc.ensure_unlocked()
    unl_sc.force_disconnect()

    # 5. MockScsiTransport remaining validation / unknown opcode / short-payload branches
    m = MockScsiTransport()
    with m:
        with pytest.raises(TransportError, match="Invalid CDB length"):
            m.execute(b"")
        # Unknown SCSI opcode -> 0x052000
        assert m.execute(b"\x99\x00\x00\x00\x00\x00").sense_code == 0x052000
        # Unknown 0xFC subcmd -> 0x052400
        assert m.execute(b"\xfc\x99" + b"\x00" * 10).sense_code == 0x052400
        # 0xFB EnableHiddenDisk while unauthenticated -> 0x052001
        assert m.execute(b"\xfb\x10" + b"\x00" * 10).sense_code == 0x052001
        # 0xFB VerifyPassword / CheckInSD / SetPassword with bad payload -> 0x052600
        assert m.execute(b"\xfb\x21" + b"\x00" * 10, direction=DataDirection.NONE).sense_code == 0x052600
        assert (
            m.execute(b"\xfb\x22" + b"\x00" * 10, direction=DataDirection.OUT, data_out=b"short").sense_code == 0x052600
        )
        assert (
            m.execute(b"\xfb\x23" + b"\x00" * 10, direction=DataDirection.OUT, data_out=b"short").sense_code == 0x052600
        )
        # 0xFB UnlockDisk while unauthenticated -> 0x052002
        assert m.execute(b"\xfb\x42" + b"\x00" * 10).sense_code == 0x052002
        # 0xFB unknown subcmd -> 0x052400
        assert m.execute(b"\xfb\x99" + b"\x00" * 10).sense_code == 0x052400
        # 0xF7 / 0xF8 with DataDirection.NONE -> 0x052400
        assert m.execute(b"\xf7" + b"\x00" * 15, direction=DataDirection.NONE).sense_code == 0x052400
        assert m.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.NONE).sense_code == 0x052400
        # 0xF8 short payloads for 0x05, 0x06, 0x08, 0x0A
        for short_op in (b"\x05", b"\x06", b"\x08", b"\x0a"):
            assert m.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.OUT, data_out=short_op).ok
            assert m.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.IN, data_in_len=16).ok
        # 0xF8 0x05 UpdateFingerInfo with non-matching fid in enrolled_fingers
        m.enrolled_fingers = [(1, 0, b"Alice".ljust(16, b"\x00")), (2, 1, b"Bob".ljust(16, b"\x00"))]
        upd_payload = b"\x05\x00\x00\x00\x00\x02\x00" + b"Bobby".ljust(16, b"\x00")
        assert m.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.OUT, data_out=upd_payload).ok
        assert m.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.IN, data_in_len=16).ok
        assert m.enrolled_fingers[0][0] == 1
        assert m.enrolled_fingers[1][2].startswith(b"Bobby")
        # 0xFB CheckInSD with cdb[6] == 0x00 (does not auto-unlock)
        m.verify_checkin_proof = False
        assert m.execute(
            b"\xfb\x22\x00\x00\x00\x00\x00" + b"\x00" * 5, direction=DataDirection.OUT, data_out=b"\x00" * 512
        ).ok
        assert m.privdisk_unlocked is False
