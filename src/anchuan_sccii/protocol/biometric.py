"""Biometric & DiskImage.dll `ExecuteCmd_ext` (0xF8) framed protocol commands.

Recovered from static disassembly of `DiskImage.dll` (`ExecuteCmd_ext` @ RVA `0x4010`,
`DetectFinger` @ `0x4730`, `UpShowImage` @ `0x47b0`, `PassThroughCMD` @ `0x4a20`,
`Reboot` @ `0x4ad0`, `VrfAuth` @ `0x4b60`) and `UserTool.exe` (`0x00413d40..0x00414d74`).

Framing (`DiskImage.dll::ExecuteCmd_ext`):
- Outgoing payload is sent via `CmdDll.dll::ExecuteCmd` (SCSI opcode `0xF8`, 12-byte CDB).
  Write/commit biometric commands (`0x06`, `0x07`, `0x08`) set `flag=1` (`cdb[6] = 0x57`).
- The 512-byte Phase 2 response begins with a 2-byte big-endian length prefix:
  `resp_len = (buf[0] << 8) | buf[1]`, followed by `buf[2 : 2 + resp_len]`, where
  `body[0]` is the status byte (`0x00` = success).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.cos import execute_vendor_cmd
from anchuan_sccii.transport.base import ScsiTransport

# Confirmed DiskImage.dll / UserTool.exe 0xF8 biometric sub-opcodes
BIO_OP_DETECT_FINGER = 0x02  # DiskImage.dll::DetectFinger (0x4730), UserTool 0x413ef0, 1 B
BIO_OP_VERIFY_FINGER = 0x03  # UserTool 0x414c60, 1 B -> [status, user_id:4B] (1:N match)
BIO_OP_LIST_FINGERS = 0x04  # UserTool 0x414920, 1 B -> [status, record[18] * N]
BIO_OP_UPDATE_FINGER_INFO = 0x05  # UserTool 0x414570, 23 B (flag=0), unused SDK wrapper
BIO_OP_DELETE_FINGER = 0x06  # UserTool 0x413e60, 6 B (flag=1/0x57): [0x06, uid:4B, finger_id:1B]
BIO_OP_ENROLL_STEP = 0x07  # UserTool 0x413f70, 6 B (flag=1/0x57): [0x07, uid:4B, step:1B (1..6)]
BIO_OP_ENROLL_COMMIT = 0x08  # UserTool 0x414400, 23 B (flag=1/0x57): [0x08, uid:4B, fid, role, name:16B]
BIO_OP_WRITE_USER_NOTE = 0x09  # UserTool 0x4144a0, 133 B (flag=0): [0x09, uid:4B, text:128B]
BIO_OP_SET_MODULE_CONFIG = 0x0A  # UserTool 0x414a70, 33 B (flag=0): [0x0A, f1:16B, f2:8B, f3:8B]
BIO_OP_GET_MODULE_CONFIG = 0x0B  # UserTool 0x414830, 1 B -> [status, f1:16B, f2:8B, f3:8B, f4:32B]
BIO_OP_REBOOT = 0x0C  # DiskImage.dll::Reboot (0x4ad0), UserTool 0x4149e0, 7 B: 0x0C + b"123456"
BIO_OP_CAPTURE_IMAGE = 0x0D  # DiskImage.dll::UpShowImage p1 (0x47b0), UserTool 0x413d40, 1 B
BIO_OP_READ_IMAGE_CHUNK = 0x0E  # DiskImage.dll::UpShowImage p2 (0x47b0), UserTool 0x414b20, 3 B
BIO_OP_GET_ENROLL_STATE = 0x0F  # UserTool 0x413dc0, 1 B -> [status, enrolled_flag:1B]
BIO_OP_VRF_AUTH = 0xAA  # DiskImage.dll::VrfAuth (0x4b60), UserTool 0x414be0, 1 B
BIO_OP_GET_AUTH_CHALLENGE = 0xAB  # UserTool 0x4146f0, 1 B -> [status, challenge:16B]
BIO_OP_WRITE_AUTH_BLOCK = 0xAC  # UserTool 0x414ce0, 257 B (flag=0): [0xAC, block:256B]
BIO_OP_PASSTHROUGH = 0xB0  # DiskImage.dll::PassThroughCMD (0x4a20), 1+N B
BIO_OP_GET_MODULE_INFO = 0xFF  # UserTool 0x414780, 1 B -> [status, info_bytes...]

REBOOT_MAGIC = b"123456"
FINGER_IMAGE_SIZE = 0x6400  # 25,600 bytes (160x160 8-bit grayscale)
FINGER_RECORD_SIZE = 18  # UserTool 0x414988 (mul 0x38e38e39; shr edx, 2 == // 18)
FINGER_NAME_SIZE = 16
USER_ID_SIZE = 4
USER_NOTE_SIZE = 128
AUTH_BLOCK_SIZE = 256
MAX_ENROLLED_FINGERS = 10  # Vendor manual_V2.pdf section 1.2 (10 * 18 = 0xB4 bytes)
ENROLL_PRESS_COUNT = 6  # Vendor manual_V2.pdf section 2.2 & UserTool 0x404dcb


@dataclass(frozen=True, slots=True)
class FingerDetectResult:
    """Result of `DiskImage.dll::DetectFinger` (`0xF8` sub-opcode `0x02`)."""

    status: int
    finger_present: bool
    raw: bytes


@dataclass(frozen=True, slots=True)
class FingerVerifyResult:
    """Result of 1:N fingerprint verification (`UserTool.exe` `0x414c60`, sub-opcode `0x03`)."""

    status: int
    matched: bool
    user_id: bytes
    raw: bytes


@dataclass(frozen=True, slots=True)
class FingerRecord:
    """Single 18-byte enrolled fingerprint slot record (`UserTool.exe` `0x414920`, sub-opcode `0x04`).

    Layout recovered from `0x0040beac` & `0x0040d97d..0x0040da31`:
    - byte 0: `finger_id` (uint8, passed to `0x06` DeleteFinger)
    - byte 1: `role` / flags (uint8)
    - bytes 2..17: `name` (16-byte NUL-padded label string)
    """

    finger_id: int
    role: int
    name: str
    raw: bytes


@dataclass(frozen=True, slots=True)
class EnrollStateResult:
    """Result of `GetEnrollState` (`UserTool.exe` `0x413dc0`, sub-opcode `0x0F`)."""

    status: int
    has_enrolled_fingers: bool
    raw_flag: int


@dataclass(frozen=True, slots=True)
class ModuleConfigResult:
    """Result of `GetModuleConfig` (`UserTool.exe` `0x414830`, sub-opcode `0x0B`, 64 B payload)."""

    status: int
    field1_16b: bytes
    field2_8b: bytes
    field3_8b: bytes
    field4_32b: bytes


@dataclass(frozen=True, slots=True)
class ExecuteExtResponse:
    """Unwrapped `DiskImage.dll::ExecuteCmd_ext` response (length-prefixed)."""

    status: int
    payload: bytes
    raw_frame: bytes

    @property
    def ok(self) -> bool:
        return self.status == 0


def _validate_user_id(user_id: bytes) -> bytes:
    if len(user_id) != USER_ID_SIZE:
        raise ProtocolError(f"user_id must be exactly {USER_ID_SIZE} bytes, got {len(user_id)}.")
    return user_id


def _encode_finger_name(name: str | bytes) -> bytes:
    raw = name.encode("utf-8") if isinstance(name, str) else name
    if len(raw) > FINGER_NAME_SIZE:
        raise ProtocolError(f"Fingerprint name exceeds {FINGER_NAME_SIZE} bytes: {len(raw)}")
    return raw.ljust(FINGER_NAME_SIZE, b"\x00")


def parse_execute_ext_frame(raw_512: bytes) -> bytes:
    """Unwrap the 2-byte big-endian length header from an `ExecuteCmd` (0xF8) response."""
    if len(raw_512) < 2:
        raise ProtocolError(f"ExecuteCmd_ext response too short: {len(raw_512)} bytes")
    (length,) = struct.unpack_from(">H", raw_512, 0)
    if 2 + length > len(raw_512):
        raise ProtocolError(f"ExecuteCmd_ext declared length {length} exceeds buffer size {len(raw_512) - 2}")
    return raw_512[2 : 2 + length]


def execute_cmd_ext(transport: ScsiTransport, payload: bytes, *, flag: int = 0) -> ExecuteExtResponse:
    """Send a framed `ExecuteCmd_ext` (`0xF8`) command and unwrap its 2-byte length header."""
    raw = execute_vendor_cmd(transport, payload, flag=flag)
    body = parse_execute_ext_frame(raw)
    if not body:
        raise ProtocolError("ExecuteCmd_ext returned an empty response body.")
    return ExecuteExtResponse(status=body[0], payload=body[1:], raw_frame=raw)


def parse_finger_records(payload: bytes) -> list[FingerRecord]:
    """Parse concatenated 18-byte fingerprint slot records returned by `0x04` (`ListFingers`)."""
    count = len(payload) // FINGER_RECORD_SIZE
    records: list[FingerRecord] = []
    for idx in range(count):
        rec = payload[idx * FINGER_RECORD_SIZE : (idx + 1) * FINGER_RECORD_SIZE]
        finger_id = rec[0]
        role = rec[1]
        name_raw = rec[2:FINGER_RECORD_SIZE].split(b"\x00", 1)[0]
        name = name_raw.decode("utf-8", errors="replace")
        records.append(FingerRecord(finger_id=finger_id, role=role, name=name, raw=rec))
    return records


def detect_finger(transport: ScsiTransport) -> FingerDetectResult:
    """Poll the fingerprint sensor (`DiskImage.dll::DetectFinger`, RVA `0x4730`, opcode `0x02`)."""
    resp = execute_cmd_ext(transport, bytes([BIO_OP_DETECT_FINGER]))
    present = bool(resp.payload[0]) if (resp.ok and resp.payload) else False
    return FingerDetectResult(status=resp.status, finger_present=present, raw=bytes([resp.status]) + resp.payload)


def verify_finger(transport: ScsiTransport) -> FingerVerifyResult:
    """Perform 1:N fingerprint verification (`UserTool.exe` `0x414c60`, opcode `0x03`)."""
    resp = execute_cmd_ext(transport, bytes([BIO_OP_VERIFY_FINGER]))
    uid = (
        resp.payload[:USER_ID_SIZE] if len(resp.payload) >= USER_ID_SIZE else resp.payload.ljust(USER_ID_SIZE, b"\x00")
    )
    return FingerVerifyResult(
        status=resp.status,
        matched=resp.ok,
        user_id=uid,
        raw=bytes([resp.status]) + resp.payload,
    )


def list_fingers(transport: ScsiTransport) -> list[FingerRecord]:
    """List enrolled fingerprint records (`UserTool.exe` `0x414920`, opcode `0x04`)."""
    resp = execute_cmd_ext(transport, bytes([BIO_OP_LIST_FINGERS]))
    if not resp.ok:
        raise ProtocolError(f"ListFingers (0x04) failed with status 0x{resp.status:02x}")
    return parse_finger_records(resp.payload)


def update_finger_info(
    transport: ScsiTransport,
    user_id: bytes,
    finger_id: int,
    role: int,
    name: str | bytes,
) -> ExecuteExtResponse:
    """Send 23-byte finger slot metadata update (`UserTool.exe` `0x414570`, opcode `0x05`, `flag=0`)."""
    uid = _validate_user_id(user_id)
    if not (0 <= finger_id <= 0xFF and 0 <= role <= 0xFF):
        raise ProtocolError(f"finger_id ({finger_id}) and role ({role}) must be uint8 (0..255).")
    payload = bytes([BIO_OP_UPDATE_FINGER_INFO]) + uid + bytes([finger_id, role]) + _encode_finger_name(name)
    return execute_cmd_ext(transport, payload, flag=0)


def delete_finger(transport: ScsiTransport, user_id: bytes, finger_id: int) -> ExecuteExtResponse:
    """Delete an enrolled fingerprint slot (`UserTool.exe` `0x413e60`, opcode `0x06`, `flag=1`)."""
    uid = _validate_user_id(user_id)
    if not (0 <= finger_id <= 0xFF):
        raise ProtocolError(f"finger_id must be uint8 (0..255), got {finger_id}")
    payload = bytes([BIO_OP_DELETE_FINGER]) + uid + bytes([finger_id])
    return execute_cmd_ext(transport, payload, flag=1)


def enroll_finger_step(transport: ScsiTransport, user_id: bytes, step: int) -> ExecuteExtResponse:
    """Capture one fingerprint enrollment press (`UserTool.exe` `0x413f70`, opcode `0x07`, `flag=1`).

    `step` must be in `1..6` (`ENROLL_PRESS_COUNT`).
    """
    uid = _validate_user_id(user_id)
    if not (1 <= step <= ENROLL_PRESS_COUNT):
        raise ProtocolError(f"Enrollment step must be 1..{ENROLL_PRESS_COUNT}, got {step}")
    payload = bytes([BIO_OP_ENROLL_STEP]) + uid + bytes([step])
    return execute_cmd_ext(transport, payload, flag=1)


def enroll_finger_commit(
    transport: ScsiTransport,
    user_id: bytes,
    finger_id: int,
    role: int,
    name: str | bytes,
) -> ExecuteExtResponse:
    """Commit an enrolled fingerprint template & metadata (`UserTool.exe` `0x414400`, opcode `0x08`, `flag=1`)."""
    uid = _validate_user_id(user_id)
    if not (0 <= finger_id <= 0xFF and 0 <= role <= 0xFF):
        raise ProtocolError(f"finger_id ({finger_id}) and role ({role}) must be uint8 (0..255).")
    payload = bytes([BIO_OP_ENROLL_COMMIT]) + uid + bytes([finger_id, role]) + _encode_finger_name(name)
    return execute_cmd_ext(transport, payload, flag=1)


def write_user_note(transport: ScsiTransport, user_id: bytes, text: str | bytes) -> ExecuteExtResponse:
    """Write 128-byte NUL-padded user note (`UserTool.exe` `0x4144a0`, opcode `0x09`, 133 B)."""
    uid = _validate_user_id(user_id)
    raw = text.encode("utf-8") if isinstance(text, str) else text
    if len(raw) > USER_NOTE_SIZE:
        raise ProtocolError(f"User note exceeds {USER_NOTE_SIZE} bytes: {len(raw)}")
    payload = bytes([BIO_OP_WRITE_USER_NOTE]) + uid + raw.ljust(USER_NOTE_SIZE, b"\x00")
    return execute_cmd_ext(transport, payload, flag=0)


def set_module_config(
    transport: ScsiTransport,
    field1_16b: bytes,
    field2_8b: bytes,
    field3_8b: bytes,
) -> ExecuteExtResponse:
    """Write 32-byte module configuration (`UserTool.exe` `0x414a70`, opcode `0x0A`, 33 B)."""
    if len(field1_16b) != 16 or len(field2_8b) != 8 or len(field3_8b) != 8:
        raise ProtocolError("set_module_config expects field lengths (16, 8, 8) bytes.")
    payload = bytes([BIO_OP_SET_MODULE_CONFIG]) + field1_16b + field2_8b + field3_8b
    return execute_cmd_ext(transport, payload, flag=0)


def get_module_config(transport: ScsiTransport) -> ModuleConfigResult:
    """Read 64-byte module configuration (`UserTool.exe` `0x414830`, opcode `0x0B`)."""
    resp = execute_cmd_ext(transport, bytes([BIO_OP_GET_MODULE_CONFIG]))
    if not resp.ok:
        raise ProtocolError(f"GetModuleConfig (0x0B) failed with status 0x{resp.status:02x}")
    if len(resp.payload) < 64:
        raise ProtocolError(f"GetModuleConfig expected >=64 payload bytes, got {len(resp.payload)}")
    return ModuleConfigResult(
        status=resp.status,
        field1_16b=resp.payload[0:16],
        field2_8b=resp.payload[16:24],
        field3_8b=resp.payload[24:32],
        field4_32b=resp.payload[32:64],
    )


def get_enroll_state(transport: ScsiTransport) -> EnrollStateResult:
    """Query whether fingerprints are enrolled (`UserTool.exe` `0x413dc0`, opcode `0x0F`)."""
    resp = execute_cmd_ext(transport, bytes([BIO_OP_GET_ENROLL_STATE]))
    raw_flag = resp.payload[0] if (resp.ok and resp.payload) else 0
    return EnrollStateResult(status=resp.status, has_enrolled_fingers=bool(raw_flag), raw_flag=raw_flag)


def verify_auth_status(transport: ScsiTransport) -> ExecuteExtResponse:
    """Query authentication verification state (`DiskImage.dll::VrfAuth`, RVA `0x4b60`, opcode `0xAA`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_VRF_AUTH]))


def get_auth_challenge(transport: ScsiTransport) -> ExecuteExtResponse:
    """Read 16-byte authentication challenge/status block (`UserTool.exe` `0x4146f0`, opcode `0xAB`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_GET_AUTH_CHALLENGE]))


def write_auth_block(transport: ScsiTransport, block_256b: bytes) -> ExecuteExtResponse:
    """Write 256-byte authentication/data block (`UserTool.exe` `0x414ce0`, opcode `0xAC`, 257 B)."""
    if len(block_256b) != AUTH_BLOCK_SIZE:
        raise ProtocolError(f"write_auth_block expects exactly {AUTH_BLOCK_SIZE} bytes, got {len(block_256b)}.")
    return execute_cmd_ext(transport, bytes([BIO_OP_WRITE_AUTH_BLOCK]) + block_256b)


def capture_finger_image_poll(transport: ScsiTransport) -> ExecuteExtResponse:
    """Trigger/poll raw fingerprint image capture (`UpShowImage` phase 1, opcode `0x0D`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_CAPTURE_IMAGE]))


def read_finger_image_chunk(transport: ScsiTransport, offset_hi: int, offset_lo: int) -> ExecuteExtResponse:
    """Read a chunk of the 160x160 raw grayscale sensor image (`UpShowImage` phase 2, opcode `0x0E`)."""
    if not (0 <= offset_hi <= 0xFF and 0 <= offset_lo <= 0xFF):
        raise ProtocolError(f"offset_hi ({offset_hi}) and offset_lo ({offset_lo}) must be uint8 (0..255).")
    cmd = bytes([BIO_OP_READ_IMAGE_CHUNK, offset_hi, offset_lo])
    return execute_cmd_ext(transport, cmd)


def pass_through_cmd(transport: ScsiTransport, inner: bytes) -> ExecuteExtResponse:
    """Tunnel an inner command via `DiskImage.dll::PassThroughCMD` (RVA `0x4a20`, prefix `0xB0`)."""
    if not inner:
        raise ProtocolError("PassThroughCMD inner payload must not be empty.")
    return execute_cmd_ext(transport, bytes([BIO_OP_PASSTHROUGH]) + inner)


def reboot_device(transport: ScsiTransport) -> ExecuteExtResponse:
    """Send device reboot command (`DiskImage.dll::Reboot`, RVA `0x4ad0`, `0x0C` + `b'123456'`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_REBOOT]) + REBOOT_MAGIC)


def get_module_info(transport: ScsiTransport) -> ExecuteExtResponse:
    """Query variable-length module info/status (`UserTool.exe` `0x414780`, opcode `0xFF`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_GET_MODULE_INFO]))
