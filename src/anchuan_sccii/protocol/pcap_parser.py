"""Structured USBPcap (.pcapng / raw) CBW/CSW SCSI stream parser."""

from __future__ import annotations

import struct
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from anchuan_sccii.protocol.cdb import (
    OP_COS_TUNNEL,
    OP_DEVICE_INFO,
    OP_EXECUTE_CMD,
    OP_SECURITY_CTL,
    SUB_CHECK_IN_SD,
    SUB_ENABLE_HIDDEN_DISK,
    SUB_GET_DATA_KEY,
    SUB_GET_DISK_INFO_TABLE,
    SUB_GET_DISK_LUN,
    SUB_GET_FIRMWARE_VER,
    SUB_GET_SD_STATE,
    SUB_GET_SEED_KEY,
    SUB_GET_SN,
    SUB_LOGOUT_SD,
    SUB_SET_PASSWORD,
    SUB_SET_VERIFY_METHOD,
    SUB_UNLOCK_DISK,
    SUB_VERIFY_ADMIN_PASSWORD,
    SUB_VERIFY_PASSWORD,
)

CBW_SIGNATURE = b"USBC"
CSW_SIGNATURE = b"USBS"
CBW_SIZE = 31
CSW_SIZE = 13

STANDARD_SCSI_OPCODES: dict[int, str] = {
    0x00: "TEST UNIT READY",
    0x03: "REQUEST SENSE",
    0x12: "INQUIRY",
    0x1A: "MODE SENSE(6)",
    0x1E: "PREVENT ALLOW MEDIUM REMOVAL",
    0x23: "READ FORMAT CAPACITIES",
    0x25: "READ CAPACITY(10)",
    0x28: "READ(10)",
    0x2A: "WRITE(10)",
    0x35: "SYNCHRONIZE CACHE(10)",
    0x43: "READ TOC/PMA/ATIP",
    0x46: "GET CONFIGURATION",
    0x4A: "GET EVENT STATUS NOTIFICATION",
    0x5A: "MODE SENSE(10)",
}

_VENDOR_0XFC_LABELS: dict[int, str] = {
    SUB_GET_FIRMWARE_VER: "VENDOR:GetFirmwareVer",
    SUB_GET_DISK_LUN: "VENDOR:GetDiskLun",
    SUB_GET_SN: "VENDOR:GetSN",
    SUB_GET_DISK_INFO_TABLE: "VENDOR:GetDiskInfoTable",
}

_VENDOR_0XFB_LABELS: dict[int, str] = {
    SUB_ENABLE_HIDDEN_DISK: "VENDOR:EnableHiddenDisk",
    SUB_SET_VERIFY_METHOD: "VENDOR:SetVerifyMethod",
    SUB_VERIFY_PASSWORD: "VENDOR:VerifyPassword",
    SUB_CHECK_IN_SD: "VENDOR:CheckInSD",
    SUB_SET_PASSWORD: "VENDOR:SetPassword",
    SUB_LOGOUT_SD: "VENDOR:LogoutSD",
    SUB_GET_DATA_KEY: "VENDOR:GetDataKey",
    SUB_VERIFY_ADMIN_PASSWORD: "VENDOR:VerifyAdminPassword",
    SUB_UNLOCK_DISK: "VENDOR:UnlockDisk",
    SUB_GET_SD_STATE: "VENDOR:GetSDState",
    SUB_GET_SEED_KEY: "VENDOR:GetSeedKey",
}


def classify_cdb(cdb: bytes) -> tuple[str, bool]:
    """Return `(human_label, is_vendor)` for a SCSI CDB."""
    if not cdb:
        return ("EMPTY", True)
    op = cdb[0]
    if op in STANDARD_SCSI_OPCODES:
        return (STANDARD_SCSI_OPCODES[op], False)
    if op == OP_COS_TUNNEL:
        return ("VENDOR:SendCosCmd(0xF7)", True)
    if op == OP_EXECUTE_CMD:
        if len(cdb) > 6 and cdb[6] == 0x57:
            return ("VENDOR:ExecuteCmd(0xF8,write)", True)
        return ("VENDOR:ExecuteCmd(0xF8)", True)
    if op == OP_DEVICE_INFO and len(cdb) > 1:
        return (_VENDOR_0XFC_LABELS.get(cdb[1], f"VENDOR:0xFC:{cdb[1]:02x}"), True)
    if op == OP_SECURITY_CTL and len(cdb) > 1:
        if cdb[1] == SUB_SET_VERIFY_METHOD and len(cdb) > 2 and cdb[2] == 0x55:
            return ("VENDOR:SetVerifyMethod_ex", True)
        return (_VENDOR_0XFB_LABELS.get(cdb[1], f"VENDOR:0xFB:{cdb[1]:02x}"), True)
    return (f"VENDOR/UNKNOWN(0x{op:02x})", True)


@dataclass(frozen=True, slots=True)
class ScsiTransaction:
    """Paired USB Mass Storage BOT CBW (+ optional matching CSW) transaction."""

    cbw_offset: int
    tag: int
    lun: int
    direction: str  # "IN" or "OUT"
    transfer_length: int
    cdb: bytes
    opcode: int
    label: str
    is_vendor: bool
    csw_offset: int | None = None
    csw_status: int | None = None
    csw_residue: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "cbw_offset": self.cbw_offset,
            "csw_offset": self.csw_offset,
            "tag": f"0x{self.tag:08x}",
            "lun": self.lun,
            "direction": self.direction,
            "transfer_length": self.transfer_length,
            "opcode": f"0x{self.opcode:02x}",
            "label": self.label,
            "is_vendor": self.is_vendor,
            "cdb_hex": self.cdb.hex(" "),
            "csw_status": self.csw_status,
            "csw_residue": self.csw_residue,
        }


def parse_usbpcap_bytes(raw: bytes, *, include_standard: bool = False) -> list[ScsiTransaction]:
    """Scan raw capture bytes for 31-byte USBC CBW and 13-byte USBS CSW frames in O(N) time."""
    pos = 0
    pending: dict[int, deque[int]] = {}  # tag -> FIFO queue of indices into transactions list
    transactions: list[ScsiTransaction] = []

    idx_cbw = raw.find(CBW_SIGNATURE, 0)
    idx_csw = raw.find(CSW_SIGNATURE, 0)

    while idx_cbw != -1 or idx_csw != -1:
        if idx_cbw != -1 and idx_cbw < pos:
            idx_cbw = raw.find(CBW_SIGNATURE, pos)
        if idx_csw != -1 and idx_csw < pos:
            idx_csw = raw.find(CSW_SIGNATURE, pos)

        if idx_cbw == -1 and idx_csw == -1:
            break
        if idx_cbw == -1:
            idx = idx_csw
        elif idx_csw == -1:
            idx = idx_cbw
        else:
            idx = idx_cbw if idx_cbw <= idx_csw else idx_csw

        if idx == idx_cbw and idx + CBW_SIZE <= len(raw):
            _sig, tag, xfer_len, flags, lun, cb_len = struct.unpack_from("<4sIIBBB", raw, idx)
            if 1 <= cb_len <= 16 and (flags & 0x7F) == 0 and lun < 16:
                cdb = raw[idx + 15 : idx + 15 + cb_len]
                label, is_vendor = classify_cdb(cdb)
                if include_standard or is_vendor:
                    direction = "IN" if (flags & 0x80) else "OUT"
                    tx = ScsiTransaction(
                        cbw_offset=idx,
                        tag=tag,
                        lun=lun,
                        direction=direction,
                        transfer_length=xfer_len,
                        cdb=cdb,
                        opcode=cdb[0],
                        label=label,
                        is_vendor=is_vendor,
                    )
                    pending.setdefault(tag, deque()).append(len(transactions))
                    transactions.append(tx)
                pos = idx + CBW_SIZE
            else:
                pos = idx + 4
        elif idx == idx_csw and idx + CSW_SIZE <= len(raw):
            _sig, tag, residue, status = struct.unpack_from("<4sIIB", raw, idx)
            if tag in pending and status <= 2:
                queue = pending[tag]
                tx_idx = queue.popleft()
                if not queue:
                    del pending[tag]
                old = transactions[tx_idx]
                transactions[tx_idx] = ScsiTransaction(
                    cbw_offset=old.cbw_offset,
                    tag=old.tag,
                    lun=old.lun,
                    direction=old.direction,
                    transfer_length=old.transfer_length,
                    cdb=old.cdb,
                    opcode=old.opcode,
                    label=old.label,
                    is_vendor=old.is_vendor,
                    csw_offset=idx,
                    csw_status=status,
                    csw_residue=residue,
                )
                pos = idx + CSW_SIZE
            else:
                pos = idx + 4
        else:
            pos = idx + 4

    return transactions


def parse_usbpcap_file(path: str | Path, *, include_standard: bool = False) -> list[ScsiTransaction]:
    """Read a .pcapng or raw USB capture file and extract SCSI transactions."""
    return parse_usbpcap_bytes(Path(path).read_bytes(), include_standard=include_standard)
