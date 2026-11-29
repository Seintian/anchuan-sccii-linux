#!/usr/bin/env python3
"""
Cross-platform SCSI Pass-Through prober for Anchuan SCCII USB Key (VID 0xABCD, PID 0x1000).

- On Linux: sends SCSI CDBs via SG_IO ioctl to /dev/sgX (requires udev rule or root).
- On Windows: sends SCSI CDBs via IOCTL_SCSI_PASS_THROUGH_DIRECT to \\\\.\\E: or \\\\.\\PhysicalDriveN.

Default operation is completely read-only (standard SCSI INQUIRY, opcode 0x12).
"""

from __future__ import annotations

import argparse
import ctypes
import platform
import struct
import sys

# Standard SCSI opcodes
SCSI_INQUIRY = 0x12
SCSI_TEST_UNIT_READY = 0x00

# Direction constants
DXFER_NONE = 0
DXFER_TO_DEV = 1
DXFER_FROM_DEV = 2


def send_scsi_linux(device_path: str, cdb: bytes, data_in_len: int = 0, data_out: bytes = b"", timeout_ms: int = 5000) -> tuple[int, bytes, bytes]:
    """Send a SCSI CDB via Linux SG_IO ioctl (/dev/sg*)."""
    import fcntl

    SG_IO = 0x2285
    SG_DXFER_NONE = -1
    SG_DXFER_TO_DEV = -2
    SG_DXFER_FROM_DEV = -3

    class SgIoHdr(ctypes.Structure):
        _fields_ = [
            ("interface_id", ctypes.c_int),
            ("dxfer_direction", ctypes.c_int),
            ("cmd_len", ctypes.c_ubyte),
            ("mx_sb_len", ctypes.c_ubyte),
            ("iovec_count", ctypes.c_ushort),
            ("dxfer_len", ctypes.c_uint),
            ("dxferp", ctypes.c_void_p),
            ("cmdp", ctypes.c_void_p),
            ("sbp", ctypes.c_void_p),
            ("timeout", ctypes.c_uint),
            ("flags", ctypes.c_uint),
            ("pack_id", ctypes.c_int),
            ("usr_ptr", ctypes.c_void_p),
            ("status", ctypes.c_ubyte),
            ("masked_status", ctypes.c_ubyte),
            ("msg_status", ctypes.c_ubyte),
            ("sb_len_wr", ctypes.c_ubyte),
            ("host_status", ctypes.c_ushort),
            ("driver_status", ctypes.c_ushort),
            ("resid", ctypes.c_int),
            ("duration", ctypes.c_uint),
            ("info", ctypes.c_uint),
        ]

    cmd_buf = ctypes.create_string_buffer(cdb, len(cdb))
    sense_buf = ctypes.create_string_buffer(32)

    if data_out:
        dxfer_dir = SG_DXFER_TO_DEV
        data_buf = ctypes.create_string_buffer(data_out, len(data_out))
        dxfer_len = len(data_out)
    elif data_in_len > 0:
        dxfer_dir = SG_DXFER_FROM_DEV
        data_buf = ctypes.create_string_buffer(data_in_len)
        dxfer_len = data_in_len
    else:
        dxfer_dir = SG_DXFER_NONE
        data_buf = None
        dxfer_len = 0

    hdr = SgIoHdr()
    hdr.interface_id = ord("S")
    hdr.dxfer_direction = dxfer_dir
    hdr.cmd_len = len(cdb)
    hdr.mx_sb_len = len(sense_buf)
    hdr.dxfer_len = dxfer_len
    hdr.dxferp = ctypes.addressof(data_buf) if data_buf is not None else 0
    hdr.cmdp = ctypes.addressof(cmd_buf)
    hdr.sbp = ctypes.addressof(sense_buf)
    hdr.timeout = timeout_ms

    with open(device_path, "r+b", buffering=0) as fd:
        fcntl.ioctl(fd, SG_IO, hdr)

    received = data_buf.raw[: max(0, dxfer_len - hdr.resid)] if (data_buf is not None and dxfer_dir == SG_DXFER_FROM_DEV) else b""
    sense = sense_buf.raw[: hdr.sb_len_wr]
    return hdr.status, received, sense


def send_scsi_windows(device_path: str, cdb: bytes, data_in_len: int = 0, data_out: bytes = b"", timeout_s: int = 5) -> tuple[int, bytes, bytes]:
    """Send a SCSI CDB via Windows IOCTL_SCSI_PASS_THROUGH_DIRECT."""
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x0004D014

    SCSI_IOCTL_DATA_OUT = 0
    SCSI_IOCTL_DATA_IN = 1
    SCSI_IOCTL_DATA_UNSPECIFIED = 2

    class ScsiPassThroughDirectWithBuffers(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ushort),
            ("ScsiStatus", ctypes.c_ubyte),
            ("PathId", ctypes.c_ubyte),
            ("TargetId", ctypes.c_ubyte),
            ("Lun", ctypes.c_ubyte),
            ("CdbLength", ctypes.c_ubyte),
            ("SenseInfoLength", ctypes.c_ubyte),
            ("DataIn", ctypes.c_ubyte),
            ("DataTransferLength", ctypes.c_uint32),
            ("TimeOutValue", ctypes.c_uint32),
            ("DataBuffer", ctypes.c_void_p),
            ("SenseInfoOffset", ctypes.c_uint32),
            ("Cdb", ctypes.c_ubyte * 16),
            ("Filler", ctypes.c_uint32),
            ("SenseBuf", ctypes.c_ubyte * 32),
        ]

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateFileW(
        device_path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        raise OSError(f"CreateFileW({device_path!r}) failed with WinError {ctypes.GetLastError()}")

    try:
        sptd = ScsiPassThroughDirectWithBuffers()
        sptd.Length = ctypes.sizeof(ScsiPassThroughDirectWithBuffers) - 36  # size of SCSI_PASS_THROUGH_DIRECT
        sptd.CdbLength = len(cdb)
        sptd.SenseInfoLength = 32
        sptd.TimeOutValue = timeout_s
        sptd.SenseInfoOffset = ScsiPassThroughDirectWithBuffers.SenseBuf.offset

        for i, b in enumerate(cdb[:16]):
            sptd.Cdb[i] = b

        if data_out:
            sptd.DataIn = SCSI_IOCTL_DATA_OUT
            data_buf = ctypes.create_string_buffer(data_out, len(data_out))
            sptd.DataTransferLength = len(data_out)
            sptd.DataBuffer = ctypes.addressof(data_buf)
        elif data_in_len > 0:
            sptd.DataIn = SCSI_IOCTL_DATA_IN
            data_buf = ctypes.create_string_buffer(data_in_len)
            sptd.DataTransferLength = data_in_len
            sptd.DataBuffer = ctypes.addressof(data_buf)
        else:
            sptd.DataIn = SCSI_IOCTL_DATA_UNSPECIFIED
            data_buf = None
            sptd.DataTransferLength = 0
            sptd.DataBuffer = 0

        bytes_returned = ctypes.c_uint32(0)
        ok = kernel32.DeviceIoControl(
            handle,
            IOCTL_SCSI_PASS_THROUGH_DIRECT,
            ctypes.byref(sptd),
            ctypes.sizeof(sptd),
            ctypes.byref(sptd),
            ctypes.sizeof(sptd),
            ctypes.byref(bytes_returned),
            None,
        )
        if not ok:
            raise OSError(f"DeviceIoControl(IOCTL_SCSI_PASS_THROUGH_DIRECT) failed with WinError {ctypes.GetLastError()}")

        received = data_buf.raw[: sptd.DataTransferLength] if (data_buf is not None and sptd.DataIn == SCSI_IOCTL_DATA_IN) else b""
        sense = bytes(sptd.SenseBuf)
        return sptd.ScsiStatus, received, sense
    finally:
        kernel32.CloseHandle(handle)


def parse_inquiry(data: bytes) -> str:
    if len(data) < 36:
        return f"Short INQUIRY response ({len(data)} bytes): {data.hex()}"
    pdt = data[0] & 0x1F
    vendor = data[8:16].decode("ascii", errors="replace").strip()
    product = data[16:32].decode("ascii", errors="replace").strip()
    rev = data[32:36].decode("ascii", errors="replace").strip()
    return f"PDT=0x{pdt:02x} Vendor={vendor!r} Product={product!r} Rev={rev!r}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Send read-only SCSI INQUIRY or custom CDB to Anchuan SCCII USB Key.")
    parser.add_argument("device", help=r"Device path (Linux: /dev/sg2, Windows: \\.\E:)")
    parser.add_argument("--cdb", help="Custom CDB hex string (e.g. '120000002400'). Default: SCSI INQUIRY.")
    parser.add_argument("--read-len", type=int, default=36, help="Expected response length in bytes (default: 36).")
    parser.add_argument("--write-hex", default="", help="Optional outgoing payload as hex string.")
    args = parser.parse_args()

    cdb = bytes.fromhex(args.cdb) if args.cdb else struct.pack(">BBBBBB", SCSI_INQUIRY, 0, 0, 0, args.read_len, 0)
    data_out = bytes.fromhex(args.write_hex) if args.write_hex else b""

    system = platform.system()
    if system == "Linux":
        status, data, sense = send_scsi_linux(args.device, cdb, data_in_len=args.read_len if not data_out else 0, data_out=data_out)
    elif system == "Windows":
        status, data, sense = send_scsi_windows(args.device, cdb, data_in_len=args.read_len if not data_out else 0, data_out=data_out)
    else:
        print(f"Unsupported OS: {system}", file=sys.stderr)
        return 1

    print(f"SCSI Status : 0x{status:02x}")
    print(f"CDB         : {cdb.hex(' ')}")
    if data:
        print(f"Data ({len(data)} B) : {data.hex(' ')}")
        if cdb[0] == SCSI_INQUIRY:
            print(f"INQUIRY     : {parse_inquiry(data)}")
    if status != 0 and any(sense):
        print(f"Sense       : {sense.hex(' ')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
