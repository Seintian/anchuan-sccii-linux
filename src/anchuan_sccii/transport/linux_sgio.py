"""Linux SG_IO (/dev/sg*) SCSI Pass-Through transport implementation."""

from __future__ import annotations

import ctypes
import os

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3
SENSE_BUF_LEN = 32


class _SgIoHdr(ctypes.Structure):
    """Linux <scsi/sg.h> sg_io_hdr_t structure."""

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


class LinuxSgIoTransport:
    """SCSI Pass-Through transport using Linux SG_IO ioctl on /dev/sg* devices."""

    def __init__(self, device_path: str) -> None:
        self._device_path = device_path
        self._fd: int | None = None

    @property
    def device_path(self) -> str:
        return self._device_path

    @property
    def is_open(self) -> bool:
        return self._fd is not None

    def open(self) -> None:
        if self._fd is not None:
            return
        try:
            self._fd = os.open(self._device_path, os.O_RDWR)
        except OSError as exc:
            raise TransportError(f"Failed to open Linux SG device {self._device_path!r}: {exc}") from exc

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def execute(
        self,
        cdb: bytes,
        direction: DataDirection = DataDirection.NONE,
        data_out: bytes = b"",
        data_in_len: int = 0,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> ScsiResponse:
        if self._fd is None:
            raise TransportError(f"Transport for {self._device_path!r} is not open.")
        if not (1 <= len(cdb) <= 16):
            raise TransportError(f"Invalid CDB length: {len(cdb)} (must be 1..16).")

        try:
            import fcntl
        except ImportError as exc:
            raise TransportError("LinuxSgIoTransport requires a POSIX environment with fcntl.") from exc

        cmd_buf = ctypes.create_string_buffer(cdb, len(cdb))
        sense_buf = ctypes.create_string_buffer(SENSE_BUF_LEN)

        if direction == DataDirection.OUT and data_out:
            dxfer_dir = SG_DXFER_TO_DEV
            data_buf = ctypes.create_string_buffer(data_out, len(data_out))
            dxfer_len = len(data_out)
        elif direction == DataDirection.IN and data_in_len > 0:
            dxfer_dir = SG_DXFER_FROM_DEV
            data_buf = ctypes.create_string_buffer(data_in_len)
            dxfer_len = data_in_len
        else:
            dxfer_dir = SG_DXFER_NONE
            data_buf = None
            dxfer_len = 0

        hdr = _SgIoHdr()
        hdr.interface_id = ord("S")
        hdr.dxfer_direction = dxfer_dir
        hdr.cmd_len = len(cdb)
        hdr.mx_sb_len = SENSE_BUF_LEN
        hdr.dxfer_len = dxfer_len
        hdr.dxferp = ctypes.addressof(data_buf) if data_buf is not None else 0
        hdr.cmdp = ctypes.addressof(cmd_buf)
        hdr.sbp = ctypes.addressof(sense_buf)
        hdr.timeout = timeout_ms

        try:
            fcntl.ioctl(self._fd, SG_IO, hdr)
        except OSError as exc:
            raise TransportError(f"SG_IO ioctl failed on {self._device_path!r}: {exc}") from exc

        received = (
            data_buf.raw[: max(0, dxfer_len - hdr.resid)]
            if (data_buf is not None and dxfer_dir == SG_DXFER_FROM_DEV)
            else b""
        )
        sense = sense_buf.raw[: hdr.sb_len_wr]
        return ScsiResponse(status=hdr.status, data=received, sense=sense, residue=hdr.resid)
