"""Biometric & DiskImage.dll `ExecuteCmd_ext` (0xF8) framed protocol commands.

Recovered from static disassembly of `DiskImage.dll` (`ExecuteCmd_ext` @ RVA `0x4010`,
`DetectFinger` @ `0x4730`, `UpShowImage` @ `0x47b0`, `PassThroughCMD` @ `0x4a20`,
`Reboot` @ `0x4ad0`, `VrfAuth` @ `0x4b60`) and `UserTool.exe` (`0x00413d40..0x00414d40`).

Framing (`DiskImage.dll::ExecuteCmd_ext`):
- Outgoing payload is sent via `CmdDll.dll::ExecuteCmd` (SCSI opcode `0xF8`, 12-byte CDB).
- The 512-byte Phase 2 response begins with a 2-byte big-endian length prefix:
  `resp_len = (buf[0] << 8) | buf[1]`, followed by `buf[2 : 2 + resp_len]`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.cos import execute_vendor_cmd
from anchuan_sccii.transport.base import ScsiTransport

# Confirmed DiskImage.dll / UserTool.exe 0xF8 biometric sub-opcodes
BIO_OP_DETECT_FINGER = 0x02  # DiskImage.dll::DetectFinger (RVA 0x4730), 1 B
BIO_OP_REBOOT = 0x0C  # DiskImage.dll::Reboot (RVA 0x4ad0), 7 B: 0x0C + b"123456"
BIO_OP_CAPTURE_IMAGE = 0x0D  # DiskImage.dll::UpShowImage phase 1 (RVA 0x47b0), 1 B
BIO_OP_READ_IMAGE_CHUNK = 0x0E  # DiskImage.dll::UpShowImage phase 2 (RVA 0x47b0), 3 B
BIO_OP_VRF_AUTH = 0xAA  # DiskImage.dll::VrfAuth (RVA 0x4b60), 1 B
BIO_OP_PASSTHROUGH = 0xB0  # DiskImage.dll::PassThroughCMD (RVA 0x4a20), 1+N B

REBOOT_MAGIC = b"123456"
FINGER_IMAGE_SIZE = 0x6400  # 25,600 bytes (160x160 8-bit grayscale)
MAX_ENROLLED_FINGERS = 10  # Vendor manual_V2.pdf section 1.2
ENROLL_PRESS_COUNT = 6  # Vendor manual_V2.pdf section 2.2


@dataclass(frozen=True, slots=True)
class FingerDetectResult:
    """Result of `DiskImage.dll::DetectFinger` (`0xF8` sub-opcode `0x02`)."""

    status: int
    finger_present: bool
    raw: bytes


@dataclass(frozen=True, slots=True)
class ExecuteExtResponse:
    """Unwrapped `DiskImage.dll::ExecuteCmd_ext` response (length-prefixed)."""

    status: int
    payload: bytes
    raw_frame: bytes

    @property
    def ok(self) -> bool:
        return self.status == 0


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


def detect_finger(transport: ScsiTransport) -> FingerDetectResult:
    """Poll the fingerprint sensor (`DiskImage.dll::DetectFinger`, RVA `0x4730`, opcode `0x02`)."""
    resp = execute_cmd_ext(transport, bytes([BIO_OP_DETECT_FINGER]))
    present = bool(resp.payload[0]) if resp.payload else False
    return FingerDetectResult(status=resp.status, finger_present=present, raw=bytes([resp.status]) + resp.payload)


def verify_auth_status(transport: ScsiTransport) -> ExecuteExtResponse:
    """Query authentication verification state (`DiskImage.dll::VrfAuth`, RVA `0x4b60`, opcode `0xAA`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_VRF_AUTH]))


def capture_finger_image_poll(transport: ScsiTransport) -> ExecuteExtResponse:
    """Trigger/poll raw fingerprint image capture (`UpShowImage` phase 1, opcode `0x0D`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_CAPTURE_IMAGE]))


def read_finger_image_chunk(transport: ScsiTransport, offset_hi: int, offset_lo: int) -> ExecuteExtResponse:
    """Read a chunk of the 160x160 raw grayscale sensor image (`UpShowImage` phase 2, opcode `0x0E`)."""
    cmd = bytes([BIO_OP_READ_IMAGE_CHUNK, offset_hi & 0xFF, offset_lo & 0xFF])
    return execute_cmd_ext(transport, cmd)


def pass_through_cmd(transport: ScsiTransport, inner: bytes) -> ExecuteExtResponse:
    """Tunnel an inner command via `DiskImage.dll::PassThroughCMD` (RVA `0x4a20`, prefix `0xB0`)."""
    if not inner:
        raise ProtocolError("PassThroughCMD inner payload must not be empty.")
    return execute_cmd_ext(transport, bytes([BIO_OP_PASSTHROUGH]) + inner)


def reboot_device(transport: ScsiTransport) -> ExecuteExtResponse:
    """Send device reboot command (`DiskImage.dll::Reboot`, RVA `0x4ad0`, `0x0C` + `b'123456'`)."""
    return execute_cmd_ext(transport, bytes([BIO_OP_REBOOT]) + REBOOT_MAGIC)
