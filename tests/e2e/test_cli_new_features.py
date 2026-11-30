"""E2E CLI tests for discover, unlock strategies, and finger enroll/info."""

from __future__ import annotations

import json

import pytest

from anchuan_sccii import cli
from anchuan_sccii.discovery import AnchuanDeviceInfo, ScsiLunInfo


def test_cli_discover_found_and_empty(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    sample = AnchuanDeviceInfo(
        usb_bus_id="1-4",
        vid="abcd",
        pid="1000",
        scsi_host="host1",
        luns=(ScsiLunInfo("1:0:0:2", "host1", 2, 5, "cdrom-control", "USB", "Flash Drive", "/dev/sr0", None),),
        sg_module_loaded=False,
    )
    monkeypatch.setattr(cli, "discover_linux_devices", lambda: [sample])
    assert cli.main(["discover"]) == 0
    out = capsys.readouterr().out
    assert "USB 1-4" in out
    assert "sudo modprobe sg" in out

    assert cli.main(["discover", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["control_device"] == "/dev/sr0"

    monkeypatch.setattr(cli, "discover_linux_devices", lambda: [])
    assert cli.main(["discover"]) == 1
    assert "No Anchuan SCCII USB Key" in capsys.readouterr().out


def test_cli_unlock_all_methods_mock(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "checkin", "--password", "secret123"]) == 0
    assert "via checkin-sd" in capsys.readouterr().out

    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "password", "--password", "secret123", "--admin"]) == 0
    assert "via verify-admin-password" in capsys.readouterr().out

    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "finger", "--poll", "--interval", "0"]) == 0
    assert "via biometric" in capsys.readouterr().out


def test_cli_finger_info_and_enroll_mock(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["finger", "info", "/dev/sg2", "--mock"]) == 0
    out = capsys.readouterr().out
    assert "ANCHUAN-FP-MOD" in out

    assert cli.main(["finger", "info", "/dev/sg2", "--mock", "--json"]) == 0
    info_json = json.loads(capsys.readouterr().out)
    assert info_json["module_info"] == "ANCHUAN-FP-MOD"

    assert (
        cli.main(
            [
                "finger",
                "enroll",
                "/dev/sg2",
                "--mock",
                "--finger-id",
                "2",
                "--role",
                "1",
                "--name",
                "thumb2",
                "--poll",
                "--interval",
                "0",
            ]
        )
        == 0
    )
    enroll_out = capsys.readouterr().out
    assert "[step 6/6]" in enroll_out
    assert "EnrollCommit(slot=2" in enroll_out

    assert cli.main(["finger", "enroll", "/dev/sg2", "--mock", "--finger-id", "3", "--name", "index", "--json"]) == 0
    enroll_json = json.loads(capsys.readouterr().out)
    assert enroll_json["enrolled"] is True
    assert len(enroll_json["steps"]) == 6
