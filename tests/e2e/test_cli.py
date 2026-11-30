"""End-to-end tests for the `anchuan-ctl` CLI entrypoint."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from anchuan_sccii.cli import main
from anchuan_sccii.protocol.pcap_parser import CBW_SIGNATURE, CSW_SIGNATURE


def test_cli_spec_text_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["spec"]) == 0
    out = capsys.readouterr().out
    assert "0xABCD:0x1000" in out
    assert "0xF7" in out
    assert "0xFB" in out

    assert main(["spec", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["vid"] == "0xABCD"
    assert "0xF7" in data["vendor_opcodes"]


def test_cli_probe_mock_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["probe", "mock://e2e", "--mock", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["vendor"] == "ANCHUAN"
    assert payload["firmware_version"] == "SCCII-FW-2.04"
    assert payload["auth_verified"] is False
    assert payload["privdisk_unlocked"] is False
    assert payload["sd_state"] == "0x00"
    assert payload["finger_present"] is True


def test_cli_parse_capture_and_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "does_not_exist.pcapng"
    assert main(["parse-capture", str(missing)]) == 1
    assert "not found" in capsys.readouterr().err.lower()

    cap = tmp_path / "sample.pcapng"
    cbw = struct.pack("<4sIIBBB", CBW_SIGNATURE, 0x42, 1, 0x80, 1, 12) + b"\xfb\x44" + b"\x00" * 14
    csw = struct.pack("<4sIIB", CSW_SIGNATURE, 0x42, 0, 0)
    cap.write_bytes(cbw + csw)

    assert main(["parse-capture", str(cap), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1
    assert rows[0]["label"] == "VENDOR:GetSDState"
    assert rows[0]["csw_status"] == 0
