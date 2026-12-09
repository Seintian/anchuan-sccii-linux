"""Unit tests for DiskImage.dll biometric ExecuteCmd_ext (0xF8) & GetSN (0xFC 0x04) commands."""

from __future__ import annotations

import pytest

from anchuan_sccii.cli import main as cli_main
from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.biometric import (
    BIO_OP_DETECT_FINGER,
    ENROLL_PRESS_COUNT,
    FINGER_IMAGE_SIZE,
    FINGER_RECORD_SIZE,
    MAX_ENROLLED_FINGERS,
    capture_finger_image_poll,
    delete_finger,
    detect_finger,
    enroll_finger_commit,
    enroll_finger_step,
    execute_cmd_ext,
    get_auth_challenge,
    get_enroll_state,
    get_module_config,
    get_module_info,
    list_fingers,
    parse_execute_ext_frame,
    parse_finger_records,
    pass_through_cmd,
    read_finger_image_chunk,
    reboot_device,
    set_module_config,
    update_finger_info,
    verify_auth_status,
    verify_finger,
    write_auth_block,
    write_user_note,
)
from anchuan_sccii.protocol.cdb import (
    VERIFY_MODE_FINGERPRINT,
    VERIFY_MODE_PASSWORD,
    build_check_in_sd,
    build_get_data_key,
    build_get_seed_key,
    build_get_sn,
    build_set_password,
    calc_trans_key,
)
from anchuan_sccii.transport.base import DataDirection, ScsiResponse
from anchuan_sccii.transport.mock import MockScsiTransport


def test_build_get_sn_and_mock_response() -> None:
    cmd = build_get_sn()
    assert cmd.cdb == b"\xfc\x04" + b"\x00" * 10
    assert cmd.direction == DataDirection.IN
    assert cmd.data_in_len == 16

    t = MockScsiTransport()
    t.open()
    resp = t.execute(cmd.cdb, direction=cmd.direction, data_in_len=cmd.data_in_len)
    assert resp.ok
    assert resp.data == b"4B7D0C4B0103B3F4"


def test_parse_execute_ext_frame_validation() -> None:
    assert parse_execute_ext_frame(b"\x00\x03abc\x00\x00") == b"abc"
    with pytest.raises(ProtocolError, match="too short"):
        parse_execute_ext_frame(b"\x00")
    with pytest.raises(ProtocolError, match="exceeds buffer"):
        parse_execute_ext_frame(b"\x01\x00short")


def test_biometric_commands_against_mock() -> None:
    assert MAX_ENROLLED_FINGERS == 10
    assert ENROLL_PRESS_COUNT == 6
    assert FINGER_IMAGE_SIZE == 25_600

    t = MockScsiTransport()
    t.open()

    fp = detect_finger(t)
    assert fp.status == 0
    assert fp.finger_present is True
    assert t.history[-2].data_out == bytes([BIO_OP_DETECT_FINGER])

    auth_resp = verify_auth_status(t)
    assert not auth_resp.ok
    assert auth_resp.status == 1

    t.authenticated = True
    auth_resp_ok = verify_auth_status(t)
    assert auth_resp_ok.ok

    cap_resp = capture_finger_image_poll(t)
    assert cap_resp.ok

    chunk_resp = read_finger_image_chunk(t, 0x00, 0x01)
    assert chunk_resp.ok
    assert len(chunk_resp.payload) == 256

    pt_resp = pass_through_cmd(t, b"\xde\xad\xbe\xef")
    assert pt_resp.ok
    assert pt_resp.payload == b"\xde\xad\xbe\xef"

    reb_resp = reboot_device(t)
    assert reb_resp.ok
    assert t.history[-2].data_out == b"\x0c123456"
    assert t.authenticated is False

    with pytest.raises(ProtocolError, match="must not be empty"):
        pass_through_cmd(t, b"")
    with pytest.raises(ProtocolError, match="offset"):
        read_finger_image_chunk(t, 256, 0)
    with pytest.raises(ProtocolError, match="offset"):
        read_finger_image_chunk(t, 0, -1)


def test_execute_cmd_ext_empty_body_error() -> None:
    class _EmptyBodyMock(MockScsiTransport):
        def _handle_0xf8_exec(self, direction: DataDirection, data_out: bytes, data_in_len: int) -> ScsiResponse:
            if direction == DataDirection.OUT:
                return ScsiResponse(status=0)
            return ScsiResponse(status=0, data=b"\x00\x00" + b"\x00" * (data_in_len - 2))

    t = _EmptyBodyMock()
    t.open()
    with pytest.raises(ProtocolError, match="empty response body"):
        execute_cmd_ext(t, b"\x02")


def test_decoded_biometric_lifecycle_and_sdk_opcodes() -> None:
    assert FINGER_RECORD_SIZE == 18
    t = MockScsiTransport()
    t.open()

    # 0x0F GetEnrollState
    state = get_enroll_state(t)
    assert state.status == 0
    assert state.has_enrolled_fingers is True

    # 0x03 VerifyFinger
    vrf = verify_finger(t)
    assert vrf.matched is True
    assert vrf.user_id == b"\x01\x00\x00\x00"

    # 0x04 ListFingers
    fingers = list_fingers(t)
    assert len(fingers) == 1
    assert fingers[0].finger_id == 0
    assert fingers[0].role == 1
    assert fingers[0].name == "admin_thumb"

    # 0x07 EnrollFingerStep (flag=1 -> cdb[6]==0x57)
    uid = b"\x01\x02\x03\x04"
    step_resp = enroll_finger_step(t, uid, 1)
    assert step_resp.ok
    assert t.history[-2].cdb[6] == 0x57
    assert t.history[-2].data_out == b"\x07\x01\x02\x03\x04\x01"

    # 0x08 EnrollFingerCommit (flag=1 -> cdb[6]==0x57)
    commit_resp = enroll_finger_commit(t, uid, 2, 0, "index")
    assert commit_resp.ok
    assert t.history[-2].cdb[6] == 0x57
    assert len(t.history[-2].data_out) == 23
    assert len(list_fingers(t)) == 2

    # 0x06 DeleteFinger (flag=1 -> cdb[6]==0x57)
    del_resp = delete_finger(t, uid, 2)
    assert del_resp.ok
    assert t.history[-2].cdb[6] == 0x57
    assert len(list_fingers(t)) == 1

    # 0x05 UpdateFingerInfo, 0x09 WriteUserNote
    assert update_finger_info(t, uid, 0, 1, "renamed").ok
    assert write_user_note(t, uid, "hello").ok
    assert len(t.history[-2].data_out) == 133

    # 0x0A SetModuleConfig & 0x0B GetModuleConfig
    f1, f2, f3 = b"A" * 16, b"B" * 8, b"C" * 8
    assert set_module_config(t, f1, f2, f3).ok
    cfg = get_module_config(t)
    assert cfg.field1_16b == f1
    assert cfg.field2_8b == f2
    assert cfg.field3_8b == f3
    assert len(cfg.field4_32b) == 32

    # 0xAB GetAuthChallenge, 0xAC WriteAuthBlock, 0xFF GetModuleInfo
    chal = get_auth_challenge(t)
    assert chal.ok
    assert len(chal.payload) == 16
    assert write_auth_block(t, b"\x55" * 256).ok
    info = get_module_info(t)
    assert info.ok
    assert info.payload == b"ANCHUAN-FP-MOD"

    # Validation checks
    with pytest.raises(ProtocolError, match="user_id"):
        delete_finger(t, b"\x01", 0)
    with pytest.raises(ProtocolError, match="Enrollment step"):
        enroll_finger_step(t, uid, 7)
    with pytest.raises(ProtocolError, match="exceeds 16"):
        enroll_finger_commit(t, uid, 1, 0, "x" * 17)
    with pytest.raises(ProtocolError, match="exceeds 128"):
        write_user_note(t, uid, "x" * 129)
    with pytest.raises(ProtocolError, match="16, 8, 8"):
        set_module_config(t, b"short", b"B" * 8, b"C" * 8)
    with pytest.raises(ProtocolError, match="256"):
        write_auth_block(t, b"short")
    assert parse_finger_records(b"") == []


def test_calc_trans_key_and_auth_cdbs() -> None:
    import hashlib

    assert VERIFY_MODE_PASSWORD == 0x5A
    assert VERIFY_MODE_FINGERPRINT == 0xA5

    seed = bytes([i & 0xFF for i in range(512)])
    pw = b"456789"
    key = calc_trans_key(pw, seed)
    assert len(key) == 32

    # Independently verify exact DiskImage.dll::CalcTransKey algorithm
    expected = hashlib.sha256(pw + seed).digest()
    iters = 0
    for b in expected:
        iters ^= b
    for _ in range(iters):
        expected = hashlib.sha256(pw + expected).digest()
    assert key == expected

    with pytest.raises(ProtocolError, match="512-byte seed"):
        calc_trans_key(pw, b"too-short")

    t = MockScsiTransport()
    t.open()
    dk_cmd = build_get_data_key(1)
    assert dk_cmd.cdb == b"\xfb\x26" + b"\x00" * 10
    assert t.execute(dk_cmd.cdb, direction=dk_cmd.direction, data_in_len=dk_cmd.data_in_len).ok

    sk_cmd = build_get_seed_key(1)
    assert sk_cmd.cdb == b"\xfb\x46" + b"\x00" * 10
    assert t.execute(sk_cmd.cdb, direction=sk_cmd.direction, data_in_len=sk_cmd.data_in_len).ok

    ci_cmd = build_check_in_sd(b"x" * 32, flag=1)
    assert ci_cmd.cdb[0:2] == b"\xfb\x22"
    assert ci_cmd.cdb[6] == 0x00
    assert build_check_in_sd(b"x" * 32, flag=0).cdb[6] == 0x01
    assert t.execute(ci_cmd.cdb, direction=ci_cmd.direction, data_out=ci_cmd.data_out).ok

    sp_cmd = build_set_password(b"newpw")
    assert sp_cmd.cdb[0:2] == b"\xfb\x23"
    assert len(sp_cmd.data_out) == 512
    assert t.execute(sp_cmd.cdb, direction=sp_cmd.direction, data_out=sp_cmd.data_out).ok


def test_cli_new_finger_actions(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["finger", "list", "mock://dev", "--mock", "--json"]) == 0
    assert "admin_thumb" in capsys.readouterr().out

    assert cli_main(["finger", "verify", "mock://dev", "--mock", "--json"]) == 0
    assert '"matched": true' in capsys.readouterr().out

    assert cli_main(["finger", "enroll-state", "mock://dev", "--mock", "--json"]) == 0
    assert '"has_enrolled_fingers": true' in capsys.readouterr().out

    assert cli_main(["finger", "delete", "mock://dev", "--mock", "--user-id", "01020304", "--finger-id", "0"]) == 0
    assert "OK" in capsys.readouterr().out


def test_biometric_error_paths_and_status_checks() -> None:
    class _CustomBioMock(MockScsiTransport):
        def __init__(self, body: bytes) -> None:
            super().__init__()
            self._custom_body = body

        def _handle_0xf8_exec(self, direction: DataDirection, data_out: bytes, data_in_len: int) -> ScsiResponse:
            if direction == DataDirection.OUT:
                return ScsiResponse(status=0)
            frame = (len(self._custom_body).to_bytes(2, "big") + self._custom_body).ljust(data_in_len, b"\x00")
            return ScsiResponse(status=0, data=frame[:data_in_len])

    # detect_finger with non-zero status + non-zero payload must report finger_present=False
    t_err_fp = _CustomBioMock(b"\x01\x01")
    t_err_fp.open()
    fp = detect_finger(t_err_fp)
    assert fp.status == 1
    assert fp.finger_present is False

    # list_fingers non-zero status -> ProtocolError
    with pytest.raises(ProtocolError, match="ListFingers"):
        list_fingers(t_err_fp)

    # get_module_config non-zero status and truncated payload -> ProtocolError
    with pytest.raises(ProtocolError, match=r"GetModuleConfig.*failed"):
        get_module_config(t_err_fp)

    t_short_cfg = _CustomBioMock(b"\x00" + b"\xaa" * 10)
    t_short_cfg.open()
    with pytest.raises(ProtocolError, match="expected >=64"):
        get_module_config(t_short_cfg)

    # uint8 validation bounds
    t = MockScsiTransport()
    t.open()
    uid = b"\x01\x02\x03\x04"
    with pytest.raises(ProtocolError, match="uint8"):
        update_finger_info(t, uid, 256, 0, "bad")
    with pytest.raises(ProtocolError, match="uint8"):
        delete_finger(t, uid, -1)
    with pytest.raises(ProtocolError, match="uint8"):
        enroll_finger_commit(t, uid, 0, 256, "bad")
