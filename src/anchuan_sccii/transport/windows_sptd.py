"""Windows IOCTL_SCSI_PASS_THROUGH_DIRECT transport implementation."""

from __future__ import annotations

import ctypes
import platform

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x0004D014

SCSI_IOCTL_DATA_OUT = 0
SCSI_IOCTL_DATA_IN = 1
SCSI_IOCTL_DATA_UNSPECIFIED = 2
SENSE_BUF_LEN = 32


class _ScsiPassThroughDirect(ctypes.Structure):
    """Windows SCSI_PASS_THROUGH_DIRECT header (44 B on x86, 56 B on x64)."""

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
    ]


class _ScsiPassThroughDirectWithBuffers(ctypes.Structure):
    """Windows SCSI_PASS_THROUGH_DIRECT + aligned sense buffer."""

    _fields_ = [
        ("sptd", _ScsiPassThroughDirect),
        ("Filler", ctypes.c_uint32),
        ("SenseBuf", ctypes.c_ubyte * SENSE_BUF_LEN),
    ]


class WindowsSptdTransport:
    """SCSI Pass-Through transport using Windows IOCTL_SCSI_PASS_THROUGH_DIRECT."""

    def __init__(self, device_path: str) -> None:
        self._device_path = device_path
        self._handle: int | None = None

    @property
    def device_path(self) -> str:
        return self._device_path

    @property
    def is_open(self) -> bool:
        return self._handle is not None

    def open(self) -> None:
        if self._handle is not None:
            return
        if platform.system() != "Windows":
            raise TransportError("WindowsSptdTransport can only be used on Windows.")

        kernel32 = ctypes.windll.kernel32
        invalid_handle = ctypes.c_void_p(-1).value
        handle = kernel32.CreateFileW(
            self._device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if handle == invalid_handle:
            err = ctypes.GetLastError()
            raise TransportError(f"CreateFileW({self._device_path!r}) failed with WinError {err}.")
        self._handle = int(handle)

    def close(self) -> None:
        if self._handle is not None:
            try:
                ctypes.windll.kernel32.CloseHandle(self._handle)
            finally:
                self._handle = None

    def execute(
        self,
        cdb: bytes,
        direction: DataDirection = DataDirection.NONE,
        data_out: bytes = b"",
        data_in_len: int = 0,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> ScsiResponse:
        if self._handle is None:
            raise TransportError(f"Transport for {self._device_path!r} is not open.")
        if not (1 <= len(cdb) <= 16):
            raise TransportError(f"Invalid CDB length: {len(cdb)} (must be 1..16).")

        buf = _ScsiPassThroughDirectWithBuffers()
        buf.sptd.Length = ctypes.sizeof(_ScsiPassThroughDirect)
        buf.sptd.CdbLength = len(cdb)
        buf.sptd.SenseInfoLength = SENSE_BUF_LEN
        buf.sptd.TimeOutValue = max(1, (timeout_ms + 999) // 1000)
        buf.sptd.SenseInfoOffset = _ScsiPassThroughDirectWithBuffers.SenseBuf.offset

        for i, b in enumerate(cdb):
            buf.sptd.Cdb[i] = b

        if direction == DataDirection.OUT and data_out:
            buf.sptd.DataIn = SCSI_IOCTL_DATA_OUT
            data_buf = ctypes.create_string_buffer(data_out, len(data_out))
            buf.sptd.DataTransferLength = len(data_out)
            buf.sptd.DataBuffer = ctypes.addressof(data_buf)
        elif direction == DataDirection.IN and data_in_len > 0:
            buf.sptd.DataIn = SCSI_IOCTL_DATA_IN
            data_buf = ctypes.create_string_buffer(data_in_len)
            buf.sptd.DataTransferLength = data_in_len
            buf.sptd.DataBuffer = ctypes.addressof(data_buf)
        else:
            buf.sptd.DataIn = SCSI_IOCTL_DATA_UNSPECIFIED
            data_buf = None
            buf.sptd.DataTransferLength = 0
            buf.sptd.DataBuffer = 0

        bytes_returned = ctypes.c_uint32(0)
        ok = ctypes.windll.kernel32.DeviceIoControl(
            self._handle,
            IOCTL_SCSI_PASS_THROUGH_DIRECT,
            ctypes.byref(buf),
            ctypes.sizeof(buf),
            ctypes.byref(buf),
            ctypes.sizeof(buf),
            ctypes.byref(bytes_returned),
            None,
        )
        if not ok:
            err = ctypes.GetLastError()
            raise TransportError(f"DeviceIoControl(IOCTL_SCSI_PASS_THROUGH_DIRECT) failed with WinError {err}.")

        received = (
            data_buf.raw[: buf.sptd.DataTransferLength]
            if (data_buf is not None and buf.sptd.DataIn == SCSI_IOCTL_DATA_IN)
            else b""
        )
        sense = bytes(buf.SenseBuf)
        return ScsiResponse(status=buf.sptd.ScsiStatus, data=received, sense=sense)
