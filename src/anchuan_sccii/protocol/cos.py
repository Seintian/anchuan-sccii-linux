"""COS APDU (0xF7) and ExecuteCmd (0xF8) two-phase SCSI tunneling helpers."""

from __future__ import annotations

from dataclasses import dataclass

from anchuan_sccii.exceptions import ProtocolError, ScsiCommandError
from anchuan_sccii.protocol.cdb import OP_COS_TUNNEL, OP_EXECUTE_CMD, SECTOR_SIZE
from anchuan_sccii.transport.base import DataDirection, ScsiTransport

COS_CDB_16 = bytes([OP_COS_TUNNEL]) + b"\x00" * 15

# ISO 7816-4 SW1 values that validly pair with SW2 = 0x00
_ISO7816_SW1_ALLOWING_ZERO_SW2 = frozenset(
    {
        0x90,  # 9000: Normal processing
        0x61,  # 6100: 256 response bytes available
        0x62,  # 6200: Warning (state unchanged)
        0x63,  # 6300: Warning (state changed)
        0x64,  # 6400: Execution error (state unchanged)
        0x65,  # 6500: Execution error (state changed)
        0x67,  # 6700: Wrong length
        0x68,  # 6800: Functions in CLA not supported
        0x69,  # 6900: Command not allowed
        0x6A,  # 6A00: Wrong parameters P1-P2
        0x6B,  # 6B00: Wrong parameters P1-P2
        0x6C,  # 6C00: Wrong Le (256 bytes)
        0x6D,  # 6D00: INS not supported
        0x6E,  # 6E00: CLA not supported
        0x6F,  # 6F00: No precise diagnosis
    }
)


@dataclass(frozen=True, slots=True)
class CosApdu:
    """ISO 7816-4 short-length APDU command container for SendCosCmd (0xF7)."""

    cla: int
    ins: int
    p1: int = 0x00
    p2: int = 0x00
    data: bytes = b""
    le: int | None = None

    def to_bytes(self) -> bytes:
        for field_name, val in (("cla", self.cla), ("ins", self.ins), ("p1", self.p1), ("p2", self.p2)):
            if not (0 <= val <= 0xFF):
                raise ProtocolError(f"Short APDU {field_name} must be uint8 (0..255), got {val}")
        if len(self.data) > 255:
            raise ProtocolError(f"Short APDU data exceeds 255 bytes: {len(self.data)}")
        header = bytes([self.cla, self.ins, self.p1, self.p2])
        out = bytearray(header)
        if self.data:
            out.append(len(self.data))
            out.extend(self.data)
        if self.le is not None:
            if not (1 <= self.le <= 256):
                raise ProtocolError(f"Short APDU Le must be 1..256 (or None to omit), got {self.le}")
            out.append(0x00 if self.le == 256 else self.le)
        return bytes(out)


@dataclass(frozen=True, slots=True)
class CosResponse:
    """Parsed COS response containing payload bytes and trailing SW1/SW2 status word."""

    data: bytes
    sw1: int
    sw2: int
    raw: bytes

    @property
    def sw(self) -> int:
        return (self.sw1 << 8) | self.sw2

    @property
    def ok(self) -> bool:
        return self.sw == 0x9000


def build_cos_cdb() -> bytes:
    """Return the 16-byte CDB for `CmdDll.dll::SendCosCmd` (RVA `0x0033c0`)."""
    return COS_CDB_16


def build_execute_cmd_cdb(*, flag: int = 0) -> bytes:
    """Return the 12-byte CDB for `CmdDll.dll::ExecuteCmd` (RVA `0x001a80`).

    Byte 6 is set to `0x57` ('W') when `flag == 1`, otherwise `0x00`.
    """
    if flag not in (0, 1):
        raise ProtocolError(f"ExecuteCmd flag must be 0 or 1, got {flag}")
    buf = bytearray(12)
    buf[0] = OP_EXECUTE_CMD
    if flag == 1:
        buf[6] = 0x57
    return bytes(buf)


def parse_cos_response(raw: bytes, *, strip_trailing_zeros: bool = True) -> CosResponse:
    """Extract (data, SW1, SW2) from a raw SendCosCmd Phase 2 response buffer."""
    trimmed = raw.rstrip(b"\x00") if strip_trailing_zeros else raw
    # Preserve trailing 0x00 when it is SW2 of a valid ISO 7816-4 status word (9000, 6X00)
    if (
        strip_trailing_zeros
        and trimmed
        and trimmed[-1] in _ISO7816_SW1_ALLOWING_ZERO_SW2
        and len(raw) > len(trimmed)
        and raw[len(trimmed)] == 0x00
    ):
        trimmed = raw[: len(trimmed) + 1]
    if len(trimmed) < 2:
        raise ProtocolError(f"COS response too short to contain SW1/SW2 ({len(trimmed)} bytes).")
    return CosResponse(
        data=trimmed[:-2],
        sw1=trimmed[-2],
        sw2=trimmed[-1],
        raw=raw,
    )


def send_cos_cmd(
    transport: ScsiTransport,
    cmd: bytes | CosApdu,
    *,
    resp_len: int = 256,
    strip_trailing_zeros: bool = True,
) -> CosResponse:
    """Execute the 2-phase `SendCosCmd` (0xF7) exchange on a ScsiTransport.

    Phase 1 (`DATA_OUT`): 16-byte `F7 00..00` CDB carrying `cmd` bytes.
    Phase 2 (`DATA_IN`):  16-byte `F7 00..00` CDB reading `resp_len` bytes.
    """
    payload = cmd.to_bytes() if isinstance(cmd, CosApdu) else cmd
    if not payload or len(payload) > 0xFFFF:
        raise ProtocolError(f"COS command length must be 1..65535 bytes, got {len(payload)}")
    if not (2 <= resp_len <= 0xFFFF):
        raise ProtocolError(f"COS response length must be 2..65535 bytes, got {resp_len}")

    cdb = build_cos_cdb()
    write_resp = transport.execute(cdb, direction=DataDirection.OUT, data_out=payload)
    if not write_resp.ok:
        raise ScsiCommandError(
            f"SendCosCmd phase 1 (OUT) failed with SCSI status 0x{write_resp.status:02x}",
            cdb=cdb,
            status=write_resp.status,
            sense=write_resp.sense,
            sense_key=write_resp.sense_key,
            asc=write_resp.asc,
            ascq=write_resp.ascq,
        )

    read_resp = transport.execute(cdb, direction=DataDirection.IN, data_in_len=resp_len)
    if not read_resp.ok:
        raise ScsiCommandError(
            f"SendCosCmd phase 2 (IN) failed with SCSI status 0x{read_resp.status:02x}",
            cdb=cdb,
            status=read_resp.status,
            sense=read_resp.sense,
            sense_key=read_resp.sense_key,
            asc=read_resp.asc,
            ascq=read_resp.ascq,
        )
    return parse_cos_response(read_resp.data, strip_trailing_zeros=strip_trailing_zeros)


def execute_vendor_cmd(transport: ScsiTransport, payload: bytes, *, flag: int = 0) -> bytes:
    """Execute the 2-phase `ExecuteCmd` (0xF8) exchange on a ScsiTransport.

    Phase 1 (`DATA_OUT`): 12-byte `F8` CDB carrying `payload`.
    Phase 2 (`DATA_IN`):  12-byte `F8` CDB reading 512 bytes.
    """
    if not payload:
        raise ProtocolError("ExecuteCmd payload must not be empty.")

    cdb = build_execute_cmd_cdb(flag=flag)
    write_resp = transport.execute(cdb, direction=DataDirection.OUT, data_out=payload)
    if not write_resp.ok:
        raise ScsiCommandError(
            f"ExecuteCmd phase 1 (OUT) failed with SCSI status 0x{write_resp.status:02x}",
            cdb=cdb,
            status=write_resp.status,
            sense=write_resp.sense,
            sense_key=write_resp.sense_key,
            asc=write_resp.asc,
            ascq=write_resp.ascq,
        )

    read_resp = transport.execute(cdb, direction=DataDirection.IN, data_in_len=SECTOR_SIZE)
    if not read_resp.ok:
        raise ScsiCommandError(
            f"ExecuteCmd phase 2 (IN) failed with SCSI status 0x{read_resp.status:02x}",
            cdb=cdb,
            status=read_resp.status,
            sense=read_resp.sense,
            sense_key=read_resp.sense_key,
            asc=read_resp.asc,
            ascq=read_resp.ascq,
        )
    return read_resp.data
