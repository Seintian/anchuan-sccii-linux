"""Exhaustive unit tests for COS tunneling, USBPcap edge cases, session error paths, and transport factory."""

from __future__ import annotations

import platform
from unittest.mock import patch

import pytest

from anchuan_sccii.exceptions import (
    DeviceDisconnectedError,
    InvalidDeviceStateError,
    ProtocolError,
    ScsiCommandError,
    TransportError,
)
from anchuan_sccii.protocol.cos import (
    CosApdu,
    execute_vendor_cmd,
    parse_cos_response,
    send_cos_cmd,
)
from anchuan_sccii.protocol.pcap_parser import parse_usbpcap_bytes
from anchuan_sccii.session import DisconnectedDevice
from anchuan_sccii.transport import create_platform_transport
from anchuan_sccii.transport.base import DataDirection, ScsiResponse
from anchuan_sccii.transport.mock import MockScsiTransport


class _FailingPhaseTransport(MockScsiTransport):
    """Mock transport that fails on a specific call number (1-indexed)."""

    def __init__(self, fail_on_call: int, *, status: int = 0x02, raise_transport: bool = False) -> None:
        super().__init__()
        self._fail_on_call = fail_on_call
        self._call_count = 0
        self._fail_status = status
        self._raise_transport = raise_transport

    def execute(
        self,
        cdb: bytes,
        *,
        direction: DataDirection = DataDirection.NONE,
        data_out: bytes = b"",
        data_in_len: int = 0,
        timeout_ms: int = 45_000,
    ) -> ScsiResponse:
        self._call_count += 1
        if self._call_count == self._fail_on_call:
            if self._raise_transport:
                raise TransportError("Simulated USB reset")
            return ScsiResponse(status=self._fail_status, data=b"", sense=b"\x70\x00\x05" + b"\x00" * 9 + b"\x20\x00")
        return super().execute(
            cdb,
            direction=direction,
            data_out=data_out,
            data_in_len=data_in_len,
            timeout_ms=timeout_ms,
        )


def test_cos_validation_and_phase_errors() -> None:
    transport = MockScsiTransport()
    transport.open()

    with pytest.raises(ProtocolError, match="1..65535"):
        send_cos_cmd(transport, b"")

    with pytest.raises(ProtocolError, match="2..65535"):
        send_cos_cmd(transport, b"\x00\xa4\x04\x00", resp_len=1)

    with pytest.raises(ProtocolError, match="must not be empty"):
        execute_vendor_cmd(transport, b"")

    t_out_fail = _FailingPhaseTransport(fail_on_call=1)
    t_out_fail.open()
    with pytest.raises(ScsiCommandError, match="phase 1"):
        send_cos_cmd(t_out_fail, CosApdu(cla=0x00, ins=0x84, le=8))

    t_in_fail = _FailingPhaseTransport(fail_on_call=2)
    t_in_fail.open()
    with pytest.raises(ScsiCommandError, match="phase 2"):
        send_cos_cmd(t_in_fail, CosApdu(cla=0x00, ins=0x84, le=8))

    t_exec_out_fail = _FailingPhaseTransport(fail_on_call=1)
    t_exec_out_fail.open()
    with pytest.raises(ScsiCommandError, match="ExecuteCmd phase 1"):
        execute_vendor_cmd(t_exec_out_fail, b"PING")

    t_exec_in_fail = _FailingPhaseTransport(fail_on_call=2)
    t_exec_in_fail.open()
    with pytest.raises(ScsiCommandError, match="ExecuteCmd phase 2"):
        execute_vendor_cmd(t_exec_in_fail, b"PING")


def test_cos_parse_no_strip_and_error_sw() -> None:
    resp = parse_cos_response(b"\xaa\xbb\x6a\x82", strip_trailing_zeros=False)
    assert resp.data == b"\xaa\xbb"
    assert resp.sw == 0x6A82
    assert not resp.ok


def test_session_authenticated_and_unlocked_operations() -> None:
    transport = MockScsiTransport()
    conn = DisconnectedDevice().connect(transport, expected_vendor="ANCHUAN")

    # Connected-state COS & ExecuteCmd & DiskInfoTable
    assert len(conn.get_disk_info_table()) == 512
    cos_resp = conn.send_cos(CosApdu(cla=0x00, ins=0x84, le=8))
    assert cos_resp.ok
    assert len(conn.execute_vendor(b"HELLO", flag=1)) == 512

    # Transition to AuthenticatedDevice
    auth = conn.authenticate(b"secret123", verify_method=1)
    assert not auth.get_sd_state().is_unlocked
    assert auth.send_cos(b"\x00\x84\x00\x00\x08").ok
    assert len(auth.execute_vendor(b"AUTH_CMD")) == 512
    auth.enable_hidden_disk()

    # AuthenticatedDevice.logout -> ConnectedDevice -> re-authenticate -> disconnect
    conn2 = auth.logout()
    auth2 = conn2.authenticate(b"secret123", admin=True)
    disconn = auth2.disconnect()
    assert isinstance(disconn, DisconnectedDevice)
    assert not transport.is_open


def test_session_unlocked_firmware_and_invalid_transitions() -> None:
    transport = MockScsiTransport()
    conn = DisconnectedDevice().connect(transport)
    auth = conn.authenticate(b"secret123")
    unlocked = auth.unlock_privdisk()

    assert "SCCII" in unlocked.get_firmware_version().version
    assert unlocked.send_cos(b"\x00\x84\x00\x00\x04").ok
    assert len(unlocked.execute_vendor(b"UNLOCKED")) == 512

    with pytest.raises(InvalidDeviceStateError, match="already unlocked"):
        unlocked.unlock_privdisk()

    unlocked.disconnect()


def test_session_empty_lun_and_transport_loss() -> None:
    class _EmptyLunTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            *,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int = 45_000,
        ) -> ScsiResponse:
            if cdb[:2] == b"\xfc\x02":
                return ScsiResponse(status=0, data=b"", sense=b"")
            return super().execute(
                cdb,
                direction=direction,
                data_out=data_out,
                data_in_len=data_in_len,
                timeout_ms=timeout_ms,
            )

    conn = DisconnectedDevice().connect(_EmptyLunTransport())
    with pytest.raises(ProtocolError, match="Empty GetDiskLun"):
        conn.get_disk_lun()
    conn.disconnect()

    t_lost = _FailingPhaseTransport(fail_on_call=3, raise_transport=True)
    conn2 = DisconnectedDevice().connect(t_lost)
    with pytest.raises(DeviceDisconnectedError, match="transport lost"):
        conn2.get_sd_state()
    conn2.disconnect()


def test_pcap_parser_edge_cases() -> None:
    # Empty buffer & truncated signatures should never crash
    assert parse_usbpcap_bytes(b"") == []
    assert parse_usbpcap_bytes(b"USBC\x01\x02") == []
    assert parse_usbpcap_bytes(b"USBS\x01\x02") == []
    # Invalid cb_len (0) ignored cleanly
    bad_cbw = b"USBC" + b"\x01\x00\x00\x00" + b"\x00\x00\x00\x00" + b"\x00\x00\x00" + b"\x00" * 16
    assert parse_usbpcap_bytes(bad_cbw, include_standard=True) == []


def test_transport_factory_platform_selection() -> None:
    with patch.object(platform, "system", return_value="Linux"):
        t = create_platform_transport("/dev/sg2")
        assert t.device_path == "/dev/sg2"
    with patch.object(platform, "system", return_value="Windows"):
        t = create_platform_transport(r"\\.\E:")
        assert t.device_path == r"\\.\E:"
    with patch.object(platform, "system", return_value="Darwin"):
        with pytest.raises(TransportError, match="Unsupported OS"):
            create_platform_transport("/dev/disk2")
