"""Typed SCSI CDB builders and response parsers grounded in CmdDll.dll / DEVICEIO.dll disassembly."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.transport.base import DataDirection

# Standard SCSI opcodes
OP_TEST_UNIT_READY = 0x00
OP_INQUIRY = 0x12

# Recovered Anchuan SCCII vendor SCSI opcode families (CmdDll.dll)
OP_COS_TUNNEL = 0xF7  # 16-byte CDB: SendCosCmd (RVA 0x0033c0)
OP_EXECUTE_CMD = 0xF8  # 12-byte CDB: ExecuteCmd (RVA 0x001a80)
OP_SECURITY_CTL = 0xFB  # 12-byte CDB: PrivDisk / Auth control
OP_DEVICE_INFO = 0xFC  # 12-byte CDB: Device & firmware info

# 0xFC subcommands
SUB_GET_FIRMWARE_VER = 0x00  # GetFirmwareVer (RVA 0x002210)
SUB_GET_DISK_LUN = 0x02  # GetDiskLun (RVA 0x002070)
SUB_GET_SN = 0x04  # DiskImage.dll::GetSN (RVA 0x004be0, 16 B IN)
SUB_GET_DISK_INFO_TABLE = 0x20  # GetDiskInfoTable (RVA 0x002010)

# 0xFB subcommands
SUB_ENABLE_HIDDEN_DISK = 0x10  # EnableHiddenDisk (RVA 0x001810)
SUB_SET_VERIFY_METHOD = 0x13  # SetVerifyMethod (RVA 0x0035e0) / _ex (RVA 0x003640)
SUB_VERIFY_PASSWORD = 0x21  # VerifyPassword (RVA 0x0037d0)
SUB_CHECK_IN_SD = 0x22  # CheckInSD (RVA 0x001560)
SUB_LOGOUT_SD = 0x25  # LogoutSD (RVA 0x002860)
SUB_VERIFY_ADMIN_PASSWORD = 0x40  # VerifyAdminPassword (RVA 0x003770)
SUB_UNLOCK_DISK = 0x42  # UnlockDisk (RVA 0x003700)
SUB_GET_SD_STATE = 0x44  # GetSDState (RVA 0x002730)

SECTOR_SIZE = 512


@dataclass(frozen=True, slots=True)
class ScsiCommand:
    """Typed SCSI command descriptor ready for execution on a ScsiTransport."""

    name: str
    cdb: bytes
    direction: DataDirection = DataDirection.NONE
    data_out: bytes = b""
    data_in_len: int = 0
    dll_ref: str = ""


@dataclass(frozen=True, slots=True)
class InquiryResponse:
    """Parsed 36-byte standard SCSI INQUIRY response."""

    peripheral_device_type: int
    removable: bool
    vendor: str
    product: str
    revision: str
    raw: bytes


@dataclass(frozen=True, slots=True)
class FirmwareInfo:
    """Parsed 512-byte GetFirmwareVer (0xFC 0x00) response."""

    version: str
    raw: bytes


@dataclass(frozen=True, slots=True)
class SecureDiskState:
    """Parsed 1-byte GetSDState (0xFB 0x44) response."""

    raw_byte: int

    @property
    def is_unlocked(self) -> bool:
        return self.raw_byte != 0


def _cdb12(op: int, sub: int = 0, b2: int = 0, b6: int = 0) -> bytes:
    """Build a 12-byte vendor CDB with specific byte positions set."""
    buf = bytearray(12)
    buf[0] = op & 0xFF
    buf[1] = sub & 0xFF
    buf[2] = b2 & 0xFF
    buf[6] = b6 & 0xFF
    return bytes(buf)


def build_test_ready() -> ScsiCommand:
    """Build 6-byte SCSI TEST UNIT READY (`CmdDll.dll::TestReady`, RVA `0x0036a0`)."""
    return ScsiCommand(
        name="TestReady",
        cdb=b"\x00\x00\x00\x00\x00\x00",
        direction=DataDirection.NONE,
        dll_ref="CmdDll.dll::TestReady@0x0036a0",
    )


def build_inquiry(alloc_len: int = 36) -> ScsiCommand:
    """Build 6-byte SCSI INQUIRY (`DEVICEIO.dll::sub_1340`, RVA `0x001340`)."""
    if not (36 <= alloc_len <= 255):
        raise ProtocolError(f"INQUIRY allocation length must be 36..255, got {alloc_len}")
    cdb = struct.pack(">BBBBBB", OP_INQUIRY, 0, 0, 0, alloc_len, 0)
    return ScsiCommand(
        name="Inquiry",
        cdb=cdb,
        direction=DataDirection.IN,
        data_in_len=alloc_len,
        dll_ref="DEVICEIO.dll::sub_1340@0x001340",
    )


def build_get_firmware_ver() -> ScsiCommand:
    """Build 12-byte GetFirmwareVer CDB (`CmdDll.dll::GetFirmwareVer`, RVA `0x002210`)."""
    return ScsiCommand(
        name="GetFirmwareVer",
        cdb=_cdb12(OP_DEVICE_INFO, SUB_GET_FIRMWARE_VER),
        direction=DataDirection.IN,
        data_in_len=SECTOR_SIZE,
        dll_ref="CmdDll.dll::GetFirmwareVer@0x002210",
    )


def build_get_disk_lun() -> ScsiCommand:
    """Build 12-byte GetDiskLun CDB (`CmdDll.dll::GetDiskLun`, RVA `0x002070`)."""
    return ScsiCommand(
        name="GetDiskLun",
        cdb=_cdb12(OP_DEVICE_INFO, SUB_GET_DISK_LUN),
        direction=DataDirection.IN,
        data_in_len=1,
        dll_ref="CmdDll.dll::GetDiskLun@0x002070",
    )


def build_get_disk_info_table() -> ScsiCommand:
    """Build 12-byte GetDiskInfoTable CDB (`CmdDll.dll::GetDiskInfoTable`, RVA `0x002010`)."""
    return ScsiCommand(
        name="GetDiskInfoTable",
        cdb=_cdb12(OP_DEVICE_INFO, SUB_GET_DISK_INFO_TABLE),
        direction=DataDirection.IN,
        data_in_len=SECTOR_SIZE,
        dll_ref="CmdDll.dll::GetDiskInfoTable@0x002010",
    )


def build_get_sd_state() -> ScsiCommand:
    """Build 12-byte GetSDState CDB (`CmdDll.dll::GetSDState`, RVA `0x002730`)."""
    return ScsiCommand(
        name="GetSDState",
        cdb=_cdb12(OP_SECURITY_CTL, SUB_GET_SD_STATE),
        direction=DataDirection.IN,
        data_in_len=1,
        dll_ref="CmdDll.dll::GetSDState@0x002730",
    )


def build_set_verify_method(mode: int, *, extended: bool = True) -> ScsiCommand:
    """Build 12-byte SetVerifyMethod[_ex] CDB (`0x0035e0` / `0x003640`)."""
    if not (0 <= mode <= 0xFF):
        raise ProtocolError(f"Verify mode must be a uint8 (0..255), got {mode}")
    b2 = 0x55 if extended else 0x00
    ref = "CmdDll.dll::SetVerifyMethod_ex@0x003640" if extended else "CmdDll.dll::SetVerifyMethod@0x0035e0"
    return ScsiCommand(
        name="SetVerifyMethod_ex" if extended else "SetVerifyMethod",
        cdb=_cdb12(OP_SECURITY_CTL, SUB_SET_VERIFY_METHOD, b2=b2, b6=mode),
        direction=DataDirection.IN,
        data_in_len=1,
        dll_ref=ref,
    )


def pad_to_sectors(payload: bytes) -> bytes:
    """Zero-pad payload to a non-empty multiple of 512-byte sectors (`sectors << 9`)."""
    if not payload:
        raise ProtocolError("Password/credential payload must not be empty.")
    sectors = (len(payload) + SECTOR_SIZE - 1) // SECTOR_SIZE
    return payload.ljust(sectors * SECTOR_SIZE, b"\x00")


def build_verify_password(payload: bytes, *, admin: bool = False) -> ScsiCommand:
    """Build 12-byte VerifyPassword (`0x0037d0`) or VerifyAdminPassword (`0x003770`) CDB."""
    padded = pad_to_sectors(payload)
    sub = SUB_VERIFY_ADMIN_PASSWORD if admin else SUB_VERIFY_PASSWORD
    ref = "CmdDll.dll::VerifyAdminPassword@0x003770" if admin else "CmdDll.dll::VerifyPassword@0x0037d0"
    return ScsiCommand(
        name="VerifyAdminPassword" if admin else "VerifyPassword",
        cdb=_cdb12(OP_SECURITY_CTL, sub),
        direction=DataDirection.OUT,
        data_out=padded,
        dll_ref=ref,
    )


def build_unlock_disk() -> ScsiCommand:
    """Build 12-byte UnlockDisk CDB (`CmdDll.dll::UnlockDisk`, RVA `0x003700`)."""
    return ScsiCommand(
        name="UnlockDisk",
        cdb=_cdb12(OP_SECURITY_CTL, SUB_UNLOCK_DISK),
        direction=DataDirection.NONE,
        dll_ref="CmdDll.dll::UnlockDisk@0x003700",
    )


def build_enable_hidden_disk() -> ScsiCommand:
    """Build 12-byte EnableHiddenDisk CDB (`CmdDll.dll::EnableHiddenDisk`, RVA `0x001810`)."""
    return ScsiCommand(
        name="EnableHiddenDisk",
        cdb=_cdb12(OP_SECURITY_CTL, SUB_ENABLE_HIDDEN_DISK),
        direction=DataDirection.NONE,
        dll_ref="CmdDll.dll::EnableHiddenDisk@0x001810",
    )


def build_logout_sd() -> ScsiCommand:
    """Build 12-byte LogoutSD CDB (`CmdDll.dll::LogoutSD`, RVA `0x002860`)."""
    return ScsiCommand(
        name="LogoutSD",
        cdb=_cdb12(OP_SECURITY_CTL, SUB_LOGOUT_SD),
        direction=DataDirection.NONE,
        dll_ref="CmdDll.dll::LogoutSD@0x002860",
    )


def build_get_sn() -> ScsiCommand:
    """Build 12-byte GetSN CDB (`DiskImage.dll::GetSN`, RVA `0x004be0`, 16 B IN)."""
    return ScsiCommand(
        name="GetSN",
        cdb=_cdb12(OP_DEVICE_INFO, SUB_GET_SN),
        direction=DataDirection.IN,
        data_in_len=16,
        dll_ref="DiskImage.dll::GetSN@0x004be0",
    )


def parse_inquiry(data: bytes) -> InquiryResponse:
    """Parse a 36-byte standard SCSI INQUIRY response."""
    if len(data) < 36:
        raise ProtocolError(f"INQUIRY response too short: expected >=36 bytes, got {len(data)}")
    return InquiryResponse(
        peripheral_device_type=data[0] & 0x1F,
        removable=bool(data[1] & 0x80),
        vendor=data[8:16].decode("ascii", errors="replace").strip(),
        product=data[16:32].decode("ascii", errors="replace").strip(),
        revision=data[32:36].decode("ascii", errors="replace").strip(),
        raw=data,
    )


def parse_firmware_ver(data: bytes) -> FirmwareInfo:
    """Parse a 512-byte GetFirmwareVer response into an ASCII version string + raw block."""
    if not data:
        raise ProtocolError("Empty GetFirmwareVer response.")
    nul_terminated = data.split(b"\x00", 1)[0]
    version = nul_terminated.decode("ascii", errors="replace").strip()
    return FirmwareInfo(version=version, raw=data)


def parse_sd_state(data: bytes) -> SecureDiskState:
    """Parse the 1-byte GetSDState response."""
    if len(data) < 1:
        raise ProtocolError("Empty GetSDState response.")
    return SecureDiskState(raw_byte=data[0])
