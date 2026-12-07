"""Linux SG_IO (/dev/sg*) SCSI Pass-Through transport implementation."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from types import TracebackType

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3
SENSE_BUF_LEN = 32
DRIVER_OK = 0x00
DRIVER_SENSE = 0x08


class SgIoHdr(ctypes.Structure):
    """Linux <scsi/sg.h> `struct sg_io_hdr` (88 bytes on 64-bit LP64 x86_64/aarch64).

    Exact LP64 field offsets verified against Linux UAPI `<scsi/sg.h>`:
      0: interface_id (int32)       4: dxfer_direction (int32)
      8: cmd_len (uint8)            9: mx_sb_len (uint8)
     10: iovec_count (uint16)      12: dxfer_len (uint32)
     16: dxferp (void*)            24: cmdp (void*)
     32: sbp (void*)               40: timeout (uint32)
     44: flags (uint32)            48: pack_id (int32)
     [52..55: 4-byte natural alignment padding before usr_ptr]
     56: usr_ptr (void*)           64: status (uint8)
     65: masked_status (uint8)     66: msg_status (uint8)
     67: sb_len_wr (uint8)         68: host_status (uint16)
     70: driver_status (uint16)    72: resid (int32)
     76: duration (uint32)         80: info (uint32)
     [84..87: 4-byte trailing struct padding -> sizeof == 88]
    """

    _fields_ = [
        ("interface_id", ctypes.c_int32),
        ("dxfer_direction", ctypes.c_int32),
        ("cmd_len", ctypes.c_uint8),
        ("mx_sb_len", ctypes.c_uint8),
        ("iovec_count", ctypes.c_uint16),
        ("dxfer_len", ctypes.c_uint32),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("pack_id", ctypes.c_int32),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_uint8),
        ("masked_status", ctypes.c_uint8),
        ("msg_status", ctypes.c_uint8),
        ("sb_len_wr", ctypes.c_uint8),
        ("host_status", ctypes.c_uint16),
        ("driver_status", ctypes.c_uint16),
        ("resid", ctypes.c_int32),
        ("duration", ctypes.c_uint32),
        ("info", ctypes.c_uint32),
    ]


if sys.platform != "win32":

    def _sg_ioctl(fd: int, hdr: SgIoHdr) -> None:
        import fcntl

        fcntl.ioctl(fd, SG_IO, hdr)
else:

    def _sg_ioctl(fd: int, hdr: SgIoHdr) -> None:
        raise TransportError("LinuxSgIoTransport requires a POSIX environment with fcntl.")


class LinuxSgIoTransport:
    """SCSI Pass-Through transport using Linux SG_IO ioctl on /dev/sg* devices."""

    def __init__(self, device_path: str, *, default_timeout_ms: int = DEFAULT_TIMEOUT_MS) -> None:
        if default_timeout_ms < 0:
            raise TransportError(f"Invalid default_timeout_ms: {default_timeout_ms} (must be >= 0).")
        self._device_path = device_path
        self._default_timeout_ms = default_timeout_ms
        self._fd: int | None = None

    @property
    def device_path(self) -> str:
        return self._device_path

    @property
    def is_open(self) -> bool:
        return self._fd is not None

    def __enter__(self) -> LinuxSgIoTransport:
        self.open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def open(self) -> None:
        if self._fd is not None:
            return
        nonblock = getattr(os, "O_NONBLOCK", 0)
        try:
            self._fd = os.open(self._device_path, os.O_RDWR | nonblock)
        except OSError as exc:
            if exc.errno == errno.EROFS:
                try:
                    self._fd = os.open(self._device_path, os.O_RDONLY | nonblock)
                    return
                except OSError as ro_exc:
                    raise TransportError(
                        f"Failed to open read-only Linux SG device {self._device_path!r}: {ro_exc}"
                    ) from ro_exc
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
        timeout_ms: int | None = None,
    ) -> ScsiResponse:
        if self._fd is None:
            raise TransportError(f"Transport for {self._device_path!r} is not open.")
        if not (1 <= len(cdb) <= 16):
            raise TransportError(f"Invalid CDB length: {len(cdb)} (must be 1..16).")
        if data_in_len < 0:
            raise TransportError(f"Invalid data_in_len: {data_in_len} (must be >= 0).")
        effective_timeout = self._default_timeout_ms if timeout_ms is None else timeout_ms
        if effective_timeout < 0:
            raise TransportError(f"Invalid timeout_ms: {effective_timeout} (must be >= 0).")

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

        hdr = SgIoHdr()
        hdr.interface_id = ord("S")
        hdr.dxfer_direction = dxfer_dir
        hdr.cmd_len = len(cdb)
        hdr.mx_sb_len = SENSE_BUF_LEN
        hdr.dxfer_len = dxfer_len
        hdr.dxferp = ctypes.addressof(data_buf) if data_buf is not None else 0
        hdr.cmdp = ctypes.addressof(cmd_buf)
        hdr.sbp = ctypes.addressof(sense_buf)
        hdr.timeout = effective_timeout

        try:
            _sg_ioctl(self._fd, hdr)
        except OSError as exc:
            if exc.errno == errno.EPERM and not self._device_path.startswith("/dev/sg"):
                raise TransportError(
                    f"SG_IO ioctl failed on {self._device_path!r}: {exc}. "
                    "Linux blocks vendor SCSI opcodes on /dev/sd* and /dev/sr* without CAP_SYS_RAWIO; "
                    "load the 'sg' driver (`sudo modprobe sg`), install udev/70-anchuan-sccii.rules, "
                    "and target the LUN 2 /dev/sg* node (or run with sudo)."
                ) from exc
            raise TransportError(f"SG_IO ioctl failed on {self._device_path!r}: {exc}") from exc

        if hdr.host_status != 0:
            raise TransportError(
                f"SG_IO host adapter error on {self._device_path!r}: host_status=0x{hdr.host_status:04x}"
            )
        if (hdr.driver_status & 0x0F) not in (DRIVER_OK, DRIVER_SENSE):
            raise TransportError(
                f"SG_IO driver error on {self._device_path!r}: driver_status=0x{hdr.driver_status:04x}"
            )

        received = (
            data_buf.raw[: max(0, dxfer_len - hdr.resid)]
            if (data_buf is not None and dxfer_dir == SG_DXFER_FROM_DEV)
            else b""
        )
        sense = sense_buf.raw[: hdr.sb_len_wr]
        return ScsiResponse(status=hdr.status, data=received, sense=sense, residue=hdr.resid)
