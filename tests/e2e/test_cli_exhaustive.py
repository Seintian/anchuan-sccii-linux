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
    with patch("anchuan_sccii.cli.create_platform_transport", side_effect=TransportError("No such device")):
        rc = main(["probe", "/dev/sg99"])
    assert rc == 1
    assert "No such device" in capsys.readouterr().err
