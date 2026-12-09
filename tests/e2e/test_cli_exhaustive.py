"""Exhaustive E2E tests for anchuan-ctl CLI text/JSON modes and error handling."""

from __future__ import annotations

import io
import json
import struct
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from anchuan_sccii.cli import main
from anchuan_sccii.exceptions import TransportError


def _make_cbw(tag: int, lun: int, xfer_len: int, flags: int, cdb: bytes) -> bytes:
    padded = cdb.ljust(16, b"\x00")
    return struct.pack("<4sIIBBB", b"USBC", tag, xfer_len, flags, lun, len(cdb)) + padded


def _make_csw(tag: int, residue: int = 0, status: int = 0) -> bytes:
    return struct.pack("<4sIIB", b"USBS", tag, residue, status)


def test_cli_probe_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["probe", "/dev/sg2", "--mock"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Device    : /dev/sg2" in out
    assert "Firmware  : SCCII-FW-2.04" in out
    assert "SDState   : LOCKED" in out
    assert "VrfAuth   : LOCKED" in out


def test_cli_finger_unlock_lock_mock(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["finger", "detect", "/dev/sg2", "--mock", "--poll", "--max-polls", "2"]) == 0
    assert "PRESENT" in capsys.readouterr().out

    assert main(["finger", "auth-status", "/dev/sg2", "--mock", "--json"]) == 0
    auth_payload = json.loads(capsys.readouterr().out)
    assert auth_payload["auth_verified"] is False
    assert auth_payload["status"] == "0x01"

    monkeypatch.setattr(sys, "stdin", io.StringIO("secret123\n"))
    assert main(["unlock", "/dev/sg2", "--mock", "--password-stdin"]) == 0
    assert "unlocked" in capsys.readouterr().out

    assert main(["lock", "/dev/sg2", "--mock"]) == 0
    assert "locked" in capsys.readouterr().out


def test_cli_parse_capture_text_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cap = tmp_path / "sample.pcapng"
    cap.write_bytes(
        _make_cbw(0x11, 2, 1, 0x80, b"\xfb\x44" + b"\x00" * 10)
        + _make_csw(0x11, residue=0, status=0)
        + _make_cbw(0x12, 2, 36, 0x80, b"\x12\x00\x00\x00\x24\x00")
        + _make_csw(0x12, residue=0, status=0)
    )

    rc = main(["parse-capture", str(cap)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "GetSDState" in out
    assert "1 vendor SCSI command(s)" in out

    rc_all = main(["parse-capture", str(cap), "--all"])
    assert rc_all == 0
    out_all = capsys.readouterr().out
    assert "INQUIRY" in out_all
    assert "2 transaction(s)" in out_all


def test_cli_parse_capture_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["parse-capture", str(tmp_path / "missing.pcapng")])
    assert rc == 1
    assert "not found" in capsys.readouterr().err


def test_cli_probe_transport_error_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("anchuan_sccii.cli.common.create_platform_transport", side_effect=TransportError("No such device")):
        rc = main(["probe", "/dev/sg99"])
    assert rc == 1
    assert "No such device" in capsys.readouterr().err


def test_cli_remaining_edge_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import getpass
    import platform
    import runpy
    import time

    from anchuan_sccii import cli
    from anchuan_sccii.cli import common as cli_common
    from anchuan_sccii.cli.commands import device as cli_device
    from anchuan_sccii.cli.commands import finger as cli_finger
    from anchuan_sccii.discovery import AnchuanDeviceInfo, ScsiLunInfo
    from anchuan_sccii.exceptions import ProtocolError
    from anchuan_sccii.protocol.biometric import ExecuteExtResponse
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse
    from anchuan_sccii.transport.mock import MockScsiTransport

    # 1. _read_secret: empty stdin, empty getpass, and matching confirmed getpass
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n"))
    with pytest.raises(ProtocolError, match="stdin must not be empty"):
        cli._read_secret(from_stdin=True, prompt="pw: ")

    monkeypatch.setattr(getpass, "getpass", lambda _prompt: "")
    with pytest.raises(ProtocolError, match="must not be empty"):
        cli._read_secret(from_stdin=False, prompt="pw: ")

    answers = iter(["secret123", "secret123", "secret123"])
    monkeypatch.setattr(getpass, "getpass", lambda _prompt: next(answers))
    assert cli._read_secret(from_stdin=False, prompt="pw: ", confirm=True) == b"secret123"
    assert cli._read_secret(from_stdin=False, prompt="pw: ", confirm=False) == b"secret123"

    # 2. discover text output when needs_sg_module is False
    lun = ScsiLunInfo("1:0:0:2", "host1", 2, 5, "cdrom-control", "ANCHUAN", "SCCII", "/dev/sr0", "/dev/sg2")
    dev = AnchuanDeviceInfo("1-4", "abcd", "1000", "host1", (lun,), sg_module_loaded=True)
    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: [dev])
    assert main(["discover"]) == 0
    out = capsys.readouterr().out
    assert "SG Driver      : LOADED" in out
    assert "Action Needed" not in out

    # 3. probe when GetSDState and GetSN return Check Condition -> SDState UNSUPPORTED
    class _NoSdSnMock(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[:2] in (b"\xfb\x44", b"\xfc\x04"):
                return ScsiResponse(status=0x02, sense=b"\x70\x00\x05" + b"\x00" * 9 + b"\x20\x00" + b"\x00" * 4)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: _NoSdSnMock())
    assert main(["probe", "/dev/sg2", "--mock"]) == 0
    probe_out = capsys.readouterr().out
    assert "SDState   : UNSUPPORTED" in probe_out

    # 4. finger enroll: poll timeout (text mode, with sleep) and step failure (text + JSON)
    absent_mock = MockScsiTransport()
    absent_mock.finger_present = False
    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: absent_mock)
    sleep_calls: list[float] = []
    monkeypatch.setattr(time, "sleep", sleep_calls.append)
    assert main(["finger", "enroll", "/dev/sg2", "--mock", "--poll", "--max-polls", "2", "--interval", "0"]) == 1
    assert sleep_calls == [0.0]
    assert "Timed out waiting for finger" in capsys.readouterr().err

    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: MockScsiTransport())
    monkeypatch.setattr(
        cli_finger,
        "enroll_finger_step",
        lambda _t, _u, _s: ExecuteExtResponse(status=0x01, payload=b"", raw_frame=b"\x01"),
    )
    assert main(["finger", "enroll", "/dev/sg2", "--mock"]) == 1
    assert "FAILED" in capsys.readouterr().out
    assert main(["finger", "enroll", "/dev/sg2", "--mock", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["enrolled"] is False

    # 5. unlock: Linux non-mock rescan tip + exception when transport is already closed
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(cli_common, "resolve_control_device", lambda dev, **_kw: dev)
    monkeypatch.setattr(
        cli_common,
        "create_platform_transport",
        lambda dev, **_kw: MockScsiTransport(device_path=dev, expected_password=b"secret123"),
    )
    with patch(
        "anchuan_sccii.cli.common._open_transport", return_value=MockScsiTransport(expected_password=b"secret123")
    ):
        monkeypatch.setattr(sys, "stdin", io.StringIO("secret123\n"))
        assert main(["unlock", "/dev/sg2", "--password-stdin"]) == 0
        assert "scsi_host" in capsys.readouterr().out

    class _DropAndCloseOnAuthTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[0] == 0xFB:
                self.close()
                raise TransportError("usb dropped and closed")
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    with patch("anchuan_sccii.cli.common._open_transport", return_value=_DropAndCloseOnAuthTransport()):
        monkeypatch.setattr(sys, "stdin", io.StringIO("secret123\n"))
        assert main(["unlock", "/dev/sg2", "--mock", "--password-stdin"]) == 1
        assert "usb dropped and closed" in capsys.readouterr().err

    # 6. set-password text output
    with patch("anchuan_sccii.cli.common._open_transport", return_value=MockScsiTransport()):
        monkeypatch.setattr(sys, "stdin", io.StringIO("newpass123\n"))
        assert main(["set-password", "/dev/sg2", "--mock", "--password-stdin"]) == 0
        assert "Device password updated" in capsys.readouterr().out

    # 7. lock text output when LogoutSD fails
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
                return ScsiResponse(status=0x02)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    with patch("anchuan_sccii.cli.common._open_transport", return_value=_FailLogoutMock()):
        assert main(["lock", "/dev/sg2", "--mock"]) == 1
        assert "LogoutSD failed" in capsys.readouterr().err

    # 8. parse-capture text output with CBW lacking matching CSW
    cap_no_csw = tmp_path / "no_csw.pcapng"
    cap_no_csw.write_bytes(_make_cbw(0x55, 2, 1, 0x80, b"\xfb\x44" + b"\x00" * 10))
    assert main(["parse-capture", str(cap_no_csw)]) == 0
    no_csw_out = capsys.readouterr().out
    assert "GetSDState" in no_csw_out
    assert "[CSW" not in no_csw_out

    # 9. Module entrypoints (`python -m anchuan_sccii` and `python -m anchuan_sccii.cli`)
    monkeypatch.setattr(sys, "argv", ["anchuan-ctl", "spec"])
    for mod_name in ("anchuan_sccii", "anchuan_sccii.cli"):
        with pytest.raises(SystemExit) as exc_info:
            runpy.run_module(mod_name, run_name="__main__")
        assert exc_info.value.code == 0
        _ = capsys.readouterr()
