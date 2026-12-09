"""E2E CLI tests for discover, unlock strategies, and finger enroll/info."""

from __future__ import annotations

import getpass
import io
import json
import platform
import sys

import pytest

from anchuan_sccii import cli
from anchuan_sccii.cli import common as cli_common
from anchuan_sccii.cli.commands import device as cli_device
from anchuan_sccii.discovery import AnchuanDeviceInfo, ScsiLunInfo


def test_cli_discover_found_and_empty(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    sample = AnchuanDeviceInfo(
        usb_bus_id="1-4",
        vid="abcd",
        pid="1000",
        scsi_host="host1",
        luns=(ScsiLunInfo("1:0:0:2", "host1", 2, 5, "cdrom-control", "USB", "Flash Drive", "/dev/sr0", None),),
        sg_module_loaded=False,
    )
    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: [sample])
    assert cli.main(["discover"]) == 0
    out = capsys.readouterr().out
    assert "USB 1-4" in out
    assert "sudo modprobe sg" in out

    assert cli.main(["discover", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["control_device"] == "/dev/sr0"

    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: [])
    assert cli.main(["discover"]) == 1
    assert "No Anchuan SCCII USB Key" in capsys.readouterr().out

    # Cross-platform discover on Windows / macOS uses discover_devices()
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    assert cli.main(["discover"]) == 1
    assert "No Anchuan SCCII USB Key" in capsys.readouterr().out

    win_sample = AnchuanDeviceInfo(
        usb_bus_id="win-E",
        vid="abcd",
        pid="2001",
        scsi_host="win-E",
        luns=(ScsiLunInfo("win:E:0:2", "win-E", 2, 5, "cdrom-control", "USB", "Flash Drive", r"\\.\E:", None),),
        sg_module_loaded=True,
    )
    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: [win_sample])
    assert cli.main(["discover", "--vid", "0xabcd", "--pid", "2001", "--transport", "usb", "--json"]) == 0
    win_payload = json.loads(capsys.readouterr().out)
    assert win_payload[0]["pid"] == "0x2001"
    assert win_payload[0]["control_device"] == r"\\.\E:"
    assert win_payload[0]["rescan_path"] is None


def test_cli_unlock_all_methods_mock(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from anchuan_sccii.transport.mock import MockScsiTransport

    # CheckInSD (flag=0) must NOT send a redundant UnlockDisk (0xFB 0x42)
    checkin_mock = MockScsiTransport(device_path="/dev/sg2", expected_password=b"secret123")
    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: checkin_mock)
    monkeypatch.setattr(sys, "stdin", io.StringIO("secret123\n"))
    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "checkin", "--password-stdin"]) == 0
    assert "via checkin-sd" in capsys.readouterr().out
    assert checkin_mock.privdisk_unlocked is True
    assert not any(rec.cdb[:2] == b"\xfb\x42" for rec in checkin_mock.history)

    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: MockScsiTransport(device_path="/dev/sg2"))
    monkeypatch.setattr(sys, "stdin", io.StringIO("secret123\n"))
    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "password", "--password-stdin", "--admin"]) == 0
    assert "via verify-admin-password" in capsys.readouterr().out

    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "finger", "--poll", "--interval", "0"]) == 0
    assert "via biometric" in capsys.readouterr().out

    # --admin + --method finger must fail with ProtocolError
    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "finger", "--admin"]) == 1
    assert "--admin" in capsys.readouterr().err


def test_cli_finger_rename_and_set_password(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli.main(
            [
                "finger",
                "rename",
                "/dev/sg2",
                "--mock",
                "--user-id",
                "01020304",
                "--finger-id",
                "0",
                "--role",
                "1",
                "--name",
                "right_thumb",
                "--json",
            ]
        )
        == 0
    )
    rename_json = json.loads(capsys.readouterr().out)
    assert rename_json["updated"] is True
    assert rename_json["name"] == "right_thumb"

    assert cli.main(["finger", "rename", "/dev/sg2", "--mock", "--finger-id", "0", "--name", "left_idx"]) == 0
    assert "RenameFinger(slot=0, name='left_idx'): OK" in capsys.readouterr().out

    monkeypatch.setattr(sys, "stdin", io.StringIO("newsecret456\n"))
    assert cli.main(["set-password", "/dev/sg2", "--mock", "--password-stdin", "--json"]) == 0
    sp_json = json.loads(capsys.readouterr().out)
    assert sp_json["password_updated"] is True

    # Interactive confirmation mismatch must fail
    prompts = iter(["alpha", "beta"])
    monkeypatch.setattr(getpass, "getpass", lambda _prompt: next(prompts))
    assert cli.main(["set-password", "/dev/sg2", "--mock"]) == 1
    assert "do not match" in capsys.readouterr().err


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


def test_cli_validation_and_top_level_error_handling(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Invalid --user-id (non-hex and wrong length)
    assert cli.main(["finger", "delete", "/dev/sg2", "--mock", "--user-id", "ZZZZ"]) == 1
    assert "user-id" in capsys.readouterr().err.lower()

    assert cli.main(["finger", "enroll", "/dev/sg2", "--mock", "--user-id", "0102"]) == 1
    assert "user-id" in capsys.readouterr().err.lower()

    # Invalid --interval and --max-polls
    assert cli.main(["finger", "detect", "/dev/sg2", "--mock", "--interval", "-0.5"]) == 1
    assert "interval" in capsys.readouterr().err.lower()

    assert cli.main(["finger", "detect", "/dev/sg2", "--mock", "--max-polls", "0"]) == 1
    assert "max-polls" in capsys.readouterr().err.lower()

    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "finger", "--interval", "-1"]) == 1
    assert "interval" in capsys.readouterr().err.lower()

    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "finger", "--max-polls", "0"]) == 1
    assert "max-polls" in capsys.readouterr().err.lower()

    # Top-level KeyboardInterrupt (130), OSError (1), unexpected RuntimeError (1)
    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert cli.main(["discover"]) == 130
    assert "interrupted" in capsys.readouterr().err.lower()

    monkeypatch.setattr(
        cli_device, "discover_devices", lambda **_kw: (_ for _ in ()).throw(OSError("sysfs I/O failure"))
    )
    assert cli.main(["discover"]) == 1
    assert "sysfs I/O failure" in capsys.readouterr().err

    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: (_ for _ in ()).throw(RuntimeError("boom")))
    assert cli.main(["discover"]) == 1
    assert "Unexpected error: boom" in capsys.readouterr().err

    # --vid, --pid, --timeout, --transport validation
    assert cli.main(["discover", "--vid", "ZZZZ"]) == 1
    assert "--vid" in capsys.readouterr().err

    assert cli.main(["discover", "--pid", "10000"]) == 1
    assert "--pid" in capsys.readouterr().err

    assert cli.main(["probe", "/dev/sg2", "--mock", "--timeout", "0"]) == 1
    assert "--timeout" in capsys.readouterr().err

    assert cli.main(["probe", "/dev/sg2", "--mock", "--timeout", "-2.5"]) == 1
    assert "--timeout" in capsys.readouterr().err

    assert cli.main(["probe", "/dev/sg2", "--mock", "--timeout", "5.0", "--transport", "native", "--json"]) == 0
    probe_json = json.loads(capsys.readouterr().out)
    assert probe_json["vendor"] == "ANCHUAN"


def test_cli_unlock_lock_json_and_failure_paths(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse
    from anchuan_sccii.transport.mock import MockScsiTransport

    # unlock --admin with default --method checkin switches to verify-admin-password and emits JSON
    monkeypatch.setattr(sys, "stdin", io.StringIO("secret123\n"))
    assert cli.main(["unlock", "/dev/sg2", "--mock", "--admin", "--password-stdin", "--json"]) == 0
    u_data = json.loads(capsys.readouterr().out)
    assert u_data["unlocked"] is True
    assert u_data["method"] == "verify-admin-password"

    # lock --json
    assert cli.main(["lock", "/dev/sg2", "--mock", "--json"]) == 0
    l_data = json.loads(capsys.readouterr().out)
    assert l_data["locked"] is True

    # unlock failure (wrong password) closes transport and exits 1
    bad_mock = MockScsiTransport(device_path="/dev/sg2", expected_password=b"secret123")
    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: bad_mock)
    monkeypatch.setattr(sys, "stdin", io.StringIO("wrong\n"))
    assert cli.main(["unlock", "/dev/sg2", "--mock", "--method", "password", "--password-stdin"]) == 1
    assert bad_mock.is_open is False
    assert "Error:" in capsys.readouterr().err

    # lock LogoutSD failure exits 1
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
                return ScsiResponse(status=0x02, sense=b"\x70\x00\x05" + b"\x00" * 15)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: _FailLogoutMock(device_path="/dev/sg2"))
    assert cli.main(["lock", "/dev/sg2", "--mock", "--json"]) == 1
    fail_lock = json.loads(capsys.readouterr().out)
    assert fail_lock["locked"] is False


def test_cli_finger_poll_timeout_and_text_modes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from anchuan_sccii.transport.mock import MockScsiTransport

    # finger detect --poll timeout exits 1 (both text and JSON)
    def _no_finger_mock(*_a: object, **_kw: object) -> MockScsiTransport:
        t = MockScsiTransport(device_path="/dev/sg2")
        t.finger_present = False
        return t

    monkeypatch.setattr(cli_common, "_open_transport", _no_finger_mock)
    assert cli.main(["finger", "detect", "/dev/sg2", "--mock", "--poll", "--max-polls", "2", "--interval", "0"]) == 1
    assert "NONE" in capsys.readouterr().out

    assert (
        cli.main(["finger", "detect", "/dev/sg2", "--mock", "--poll", "--max-polls", "1", "--interval", "0", "--json"])
        == 1
    )
    poll_row = json.loads(capsys.readouterr().out.strip())
    assert poll_row["finger_present"] is False

    # finger enroll --poll --json timeout exits 1 with valid JSON
    assert (
        cli.main(["finger", "enroll", "/dev/sg2", "--mock", "--poll", "--max-polls", "1", "--interval", "0", "--json"])
        == 1
    )
    enroll_timeout = json.loads(capsys.readouterr().out)
    assert enroll_timeout["enrolled"] is False
    assert "Timed out" in enroll_timeout["error"]

    # Text modes for auth-status, enroll-state, list (non-empty + empty), verify, and delete --json
    def _empty_fingers_mock(*_a: object, **_kw: object) -> MockScsiTransport:
        t = MockScsiTransport(device_path="/dev/sg2")
        t.enrolled_fingers = []
        return t

    monkeypatch.setattr(cli_common, "_open_transport", lambda *_a, **_kw: MockScsiTransport(device_path="/dev/sg2"))
    assert cli.main(["finger", "auth-status", "/dev/sg2", "--mock"]) == 0
    assert "VrfAuth: LOCKED" in capsys.readouterr().out

    assert cli.main(["finger", "enroll-state", "/dev/sg2", "--mock"]) == 0
    assert "EnrollState: ENROLLED" in capsys.readouterr().out

    assert cli.main(["finger", "list", "/dev/sg2", "--mock"]) == 0
    assert "admin_thumb" in capsys.readouterr().out

    assert cli.main(["finger", "verify", "/dev/sg2", "--mock"]) == 0
    assert "VerifyFinger: MATCH" in capsys.readouterr().out

    assert (
        cli.main(["finger", "delete", "/dev/sg2", "--mock", "--user-id", "01020304", "--finger-id", "0", "--json"]) == 0
    )
    del_json = json.loads(capsys.readouterr().out)
    assert del_json["deleted"] is True

    monkeypatch.setattr(cli_common, "_open_transport", _empty_fingers_mock)
    assert cli.main(["finger", "list", "/dev/sg2", "--mock"]) == 0
    assert "No enrolled fingerprints." in capsys.readouterr().out


def test_cli_timeout_handshake_propagation_and_discover_pyusb_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from typing import Any

    from anchuan_sccii.discovery import AnchuanDeviceInfo, ScsiLunInfo
    from anchuan_sccii.session import DisconnectedDevice

    # 1. --timeout propagates to DisconnectedDevice.connect(handshake_timeout_ms=...)
    seen_handshake: list[int] = []
    real_connect = DisconnectedDevice.connect

    def _spy_connect(self: DisconnectedDevice, *args: Any, **kwargs: Any) -> Any:
        seen_handshake.append(int(kwargs["handshake_timeout_ms"]))
        return real_connect(self, *args, **kwargs)

    monkeypatch.setattr(DisconnectedDevice, "connect", _spy_connect)
    assert cli.main(["probe", "/dev/sg2", "--mock", "--timeout", "1.5", "--json"]) == 0
    capsys.readouterr()
    assert seen_handshake == [1500]

    # Non-finite --timeout and --interval are rejected cleanly as ProtocolError (not ValueError)
    for bad_val in ("nan", "inf"):
        assert cli.main(["probe", "/dev/sg2", "--mock", "--timeout", bad_val]) == 1
        err = capsys.readouterr().err
        assert "Error:" in err
        assert "Unexpected" not in err
        assert cli.main(["finger", "detect", "/dev/sg2", "--mock", "--interval", bad_val]) == 1
        err = capsys.readouterr().err
        assert "Error:" in err
        assert "Unexpected" not in err

    # 2. discover uses unified discover_devices() (including PyUSB fallback)
    fake_usb_dev = AnchuanDeviceInfo(
        usb_bus_id="1-4",
        vid="abcd",
        pid="1000",
        scsi_host="libusb",
        luns=(
            ScsiLunInfo(
                scsi_id="usb:1:4:2",
                host="libusb",
                lun=2,
                scsi_type=5,
                role="cdrom-control",
                vendor="0xABCD",
                model="0x1000",
                block_device=None,
                sg_device="usb://abcd:1000:2",
            ),
        ),
        sg_module_loaded=True,
    )
    monkeypatch.setattr(cli_device, "discover_devices", lambda **_kw: [fake_usb_dev])
    assert cli.main(["discover", "--json"]) == 0
    disc_data = json.loads(capsys.readouterr().out)
    assert len(disc_data) == 1
    assert disc_data[0]["control_device"] == "usb://abcd:1000:2"
