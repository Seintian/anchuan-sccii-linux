"""Cross-platform USB Mass Storage Bulk-Only Transport (BOT) via optional `pyusb`.

Speaks standard USB Mass Storage BOT (`USBC` 31-byte CBW -> optional DATA IN/OUT
-> `USBS` 13-byte CSW) over bulk endpoints, enabling SCSI pass-through on macOS,
Linux, and Windows when `pyusb` (and a `libusb` backend) is installed.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import struct
from types import TracebackType
from typing import Any, NamedTuple

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse

_logger = logging.getLogger(__name__)

CBW_SIGNATURE = b"USBC"
CSW_SIGNATURE = b"USBS"
CBW_SIZE = 31
CSW_SIZE = 13

USB_CLASS_MASS_STORAGE = 0x08
USB_SUBCLASS_SCSI = 0x06
USB_PROTOCOL_BOT = 0x50

CSW_STATUS_PASSED = 0x00
CSW_STATUS_FAILED = 0x01
CSW_STATUS_PHASE_ERROR = 0x02

SCSI_STATUS_GOOD = 0x00
SCSI_STATUS_CHECK_CONDITION = 0x02

SCSI_OP_REQUEST_SENSE = 0x03
REQUEST_SENSE_LEN = 18
REQUEST_SENSE_CDB = bytes([SCSI_OP_REQUEST_SENSE, 0x00, 0x00, 0x00, REQUEST_SENSE_LEN, 0x00])

BOT_RESET_REQ_TYPE = 0x21
BOT_RESET_REQ = 0xFF


class ParsedUsbUri(NamedTuple):
    """Parsed components of a `usb://<vid>:<pid>[:<lun>][@<bus>-<addr>]` URI."""

    vid: int
    pid: int | None
    lun: int
    bus: int | None = None
    address: int | None = None


def parse_usb_uri(uri: str) -> ParsedUsbUri:
    """Parse `usb://<vid>:<pid>[:<lun>][@<bus>-<addr>]` into a `ParsedUsbUri`.

    Examples:
        `usb://abcd:1000`         -> `ParsedUsbUri(0xABCD, 0x1000, 2, None, None)`
        `usb://0xabcd:0x1000:1`   -> `ParsedUsbUri(0xABCD, 0x1000, 1, None, None)`
        `usb://abcd:*:2`          -> `ParsedUsbUri(0xABCD, None, 2, None, None)`
        `usb://abcd:1000:2@1-5`   -> `ParsedUsbUri(0xABCD, 0x1000, 2, 1, 5)`
    """
    if not uri.startswith("usb://"):
        raise TransportError(f"Invalid USB URI {uri!r}: expected 'usb://<vid>:<pid>[:<lun>][@<bus>-<addr>]'.")
    body = uri[len("usb://") :]

    bus: int | None = None
    address: int | None = None
    if "@" in body:
        body, loc = body.split("@", 1)
        loc_parts = loc.split("-")
        if len(loc_parts) != 2:
            raise TransportError(f"Invalid bus-address suffix in USB URI {uri!r}: expected '@<bus>-<addr>'.")
        try:
            bus = int(loc_parts[0], 10)
            address = int(loc_parts[1], 10)
        except ValueError as exc:
            raise TransportError(f"Invalid bus-address integers in USB URI {uri!r}: {loc!r}") from exc
        if bus < 0 or address < 0:
            raise TransportError(f"Bus and address must be non-negative in USB URI {uri!r}.")

    parts = body.split(":")
    if len(parts) not in (2, 3):
        raise TransportError(f"Invalid USB URI {uri!r}: expected 'usb://<vid>:<pid>[:<lun>][@<bus>-<addr>]'.")

    try:
        vid = int(parts[0], 16)
    except ValueError as exc:
        raise TransportError(f"Invalid hex VID in USB URI {uri!r}: {parts[0]!r}") from exc
    if not (0 <= vid <= 0xFFFF):
        raise TransportError(f"VID out of range (0x0000..0xFFFF) in USB URI {uri!r}.")

    pid_str = parts[1].strip()
    if pid_str in ("*", "any", ""):
        pid: int | None = None
    else:
        try:
            pid = int(pid_str, 16)
        except ValueError as exc:
            raise TransportError(f"Invalid hex PID in USB URI {uri!r}: {pid_str!r}") from exc
        if not (0 <= pid <= 0xFFFF):
            raise TransportError(f"PID out of range (0x0000..0xFFFF) in USB URI {uri!r}.")

    lun = 2
    if len(parts) == 3:
        try:
            lun = int(parts[2], 0)
        except ValueError as exc:
            raise TransportError(f"Invalid LUN in USB URI {uri!r}: {parts[2]!r}") from exc
        if not (0 <= lun <= 15):
            raise TransportError(f"LUN out of range (0..15) in USB URI {uri!r}: {lun}")

    return ParsedUsbUri(vid=vid, pid=pid, lun=lun, bus=bus, address=address)


def _import_pyusb() -> tuple[Any, Any]:
    try:
        import usb.core
        import usb.util
    except ImportError as exc:
        raise TransportError(
            "PyUsbBotTransport requires the optional 'pyusb' dependency "
            "(install with `uv sync --extra usb` or `pip install pyusb`)."
        ) from exc
    return (usb.core, usb.util)


class PyUsbBotTransport:
    """Cross-platform USB Mass Storage Bulk-Only Transport (`ScsiTransport`) backed by `pyusb`."""

    def __init__(
        self,
        vid: int,
        pid: int | None = None,
        *,
        lun: int = 2,
        bus: int | None = None,
        address: int | None = None,
        interface_index: int = 0,
        default_timeout_ms: int = DEFAULT_TIMEOUT_MS,
        device_path: str | None = None,
    ) -> None:
        if not (0 <= vid <= 0xFFFF):
            raise TransportError(f"Invalid USB VID: 0x{vid:x}")
        if pid is not None and not (0 <= pid <= 0xFFFF):
            raise TransportError(f"Invalid USB PID: 0x{pid:x}")
        if not (0 <= lun <= 15):
            raise TransportError(f"Invalid SCSI LUN: {lun} (must be 0..15)")
        if default_timeout_ms < 0:
            raise TransportError(f"Invalid default_timeout_ms: {default_timeout_ms} (must be >= 0).")

        self._vid = vid
        self._pid = pid
        self._lun = lun
        self._bus = bus
        self._address = address
        self._interface_index = interface_index
        self._default_timeout_ms = default_timeout_ms
        pid_part = f"{pid:04x}" if pid is not None else "*"
        loc_part = f"@{bus}-{address}" if (bus is not None and address is not None) else ""
        self._device_path = device_path or f"usb://{vid:04x}:{pid_part}:{lun}{loc_part}"

        self._dev: Any = None
        self._intf_num: int | None = None
        self._ep_in: Any = None
        self._ep_out: Any = None
        self._detached_kernel_driver: bool = False
        self._tag: int = 0

    @classmethod
    def from_uri(cls, uri: str, *, default_timeout_ms: int = DEFAULT_TIMEOUT_MS) -> PyUsbBotTransport:
        parsed = parse_usb_uri(uri)
        return cls(
            vid=parsed.vid,
            pid=parsed.pid,
            lun=parsed.lun,
            bus=parsed.bus,
            address=parsed.address,
            default_timeout_ms=default_timeout_ms,
            device_path=uri,
        )

    @property
    def device_path(self) -> str:
        return self._device_path

    @property
    def is_open(self) -> bool:
        return self._dev is not None

    def __enter__(self) -> PyUsbBotTransport:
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
        if self._dev is not None:
            return

        usb_core, usb_util = _import_pyusb()
        find_kwargs: dict[str, Any] = {"idVendor": self._vid}
        if self._pid is not None:
            find_kwargs["idProduct"] = self._pid
        if self._bus is not None:
            find_kwargs["bus"] = self._bus
        if self._address is not None:
            find_kwargs["address"] = self._address

        try:
            dev = usb_core.find(**find_kwargs)
        except Exception as exc:
            raise TransportError(f"PyUSB device lookup failed for {self._device_path!r}: {exc}") from exc

        if dev is None:
            pid_desc = f"0x{self._pid:04X}" if self._pid is not None else "*"
            raise TransportError(f"No USB device found matching VID 0x{self._vid:04X}, PID {pid_desc}.")

        intf_num: int | None = None
        detached = False
        try:
            try:
                cfg = dev.get_active_configuration()
            except Exception:
                dev.set_configuration()
                cfg = dev.get_active_configuration()

            intf = None
            for candidate in cfg:
                if (
                    getattr(candidate, "bInterfaceClass", None) == USB_CLASS_MASS_STORAGE
                    and getattr(candidate, "bInterfaceSubClass", None) == USB_SUBCLASS_SCSI
                    and getattr(candidate, "bInterfaceProtocol", None) == USB_PROTOCOL_BOT
                ):
                    intf = candidate
                    break
            if intf is None:
                intf = cfg[(self._interface_index, 0)]

            intf_num = int(intf.bInterfaceNumber)
            try:
                if dev.is_kernel_driver_active(intf_num):
                    dev.detach_kernel_driver(intf_num)
                    detached = True
            except (NotImplementedError, AttributeError):
                pass

            usb_util.claim_interface(dev, intf_num)

            ep_out = usb_util.find_descriptor(
                intf,
                custom_match=lambda e: (
                    usb_util.endpoint_direction(e.bEndpointAddress) == usb_util.ENDPOINT_OUT
                    and usb_util.endpoint_type(e.bmAttributes) == usb_util.ENDPOINT_TYPE_BULK
                ),
            )
            ep_in = usb_util.find_descriptor(
                intf,
                custom_match=lambda e: (
                    usb_util.endpoint_direction(e.bEndpointAddress) == usb_util.ENDPOINT_IN
                    and usb_util.endpoint_type(e.bmAttributes) == usb_util.ENDPOINT_TYPE_BULK
                ),
            )
            if ep_out is None or ep_in is None:
                raise TransportError(f"USB Mass Storage bulk endpoints not found on {self._device_path!r}.")

            self._dev = dev
            self._intf_num = intf_num
            self._ep_in = ep_in
            self._ep_out = ep_out
            self._detached_kernel_driver = detached
            if self._pid is None and hasattr(dev, "idProduct"):
                self._pid = int(dev.idProduct)
        except TransportError:
            self._cleanup_dev(dev, intf_num, detached, usb_util)
            raise
        except Exception as exc:
            self._cleanup_dev(dev, intf_num, detached, usb_util)
            raise TransportError(f"Failed to open PyUSB BOT device {self._device_path!r}: {exc}") from exc

    @staticmethod
    def _cleanup_dev(dev: Any, intf_num: int | None, detached: bool, usb_util: Any) -> None:
        if intf_num is not None:
            with contextlib.suppress(Exception):
                usb_util.release_interface(dev, intf_num)
            if detached:
                with contextlib.suppress(Exception):
                    dev.attach_kernel_driver(intf_num)
        with contextlib.suppress(Exception):
            usb_util.dispose_resources(dev)

    def close(self) -> None:
        if self._dev is None:
            return
        dev = self._dev
        intf_num = self._intf_num
        detached = self._detached_kernel_driver
        self._dev = None
        self._intf_num = None
        self._ep_in = None
        self._ep_out = None
        self._detached_kernel_driver = False
        try:
            _, usb_util = _import_pyusb()
            self._cleanup_dev(dev, intf_num, detached, usb_util)
        except TransportError:
            pass

    def _next_tag(self) -> int:
        self._tag = (self._tag + 1) & 0xFFFFFFFF
        if self._tag == 0:
            self._tag = 1
        return self._tag

    def _raise_if_fatal_usb_error(self, exc: Exception, *, phase: str) -> None:
        """Fail immediately on non-stall fatal USB errors (timeout, disconnect) instead of masking them."""
        if isinstance(exc, TimeoutError) or type(exc).__name__ == "USBTimeoutError":
            raise TransportError(f"USB BOT {phase} timed out on {self._device_path!r}: {exc}") from exc
        err_no = getattr(exc, "errno", None)
        if err_no in (errno.ETIMEDOUT, errno.ENODEV, errno.ENOENT):
            raise TransportError(f"USB BOT {phase} failed on {self._device_path!r}: {exc}") from exc

    def _clear_halt(self, ep: Any) -> None:
        with contextlib.suppress(Exception):
            self._dev.clear_halt(ep.bEndpointAddress)

    def _bulk_only_reset(self, timeout_ms: int) -> None:
        """Issue USB Mass Storage Bulk-Only Reset (Spec §5.3.3.1) and clear bulk endpoint halts."""
        if self._dev is None or self._intf_num is None:
            return
        with contextlib.suppress(Exception):
            self._dev.ctrl_transfer(
                BOT_RESET_REQ_TYPE,
                BOT_RESET_REQ,
                0,
                self._intf_num,
                None,
                timeout=timeout_ms,
            )
        if self._ep_in is not None:
            self._clear_halt(self._ep_in)
        if self._ep_out is not None:
            self._clear_halt(self._ep_out)

    def _execute_bot_transaction(
        self,
        cdb: bytes,
        direction: DataDirection,
        data_out: bytes,
        data_in_len: int,
        effective_timeout: int,
    ) -> tuple[int, bytes, int]:
        """Run a single CBW -> [DATA] -> CSW transaction and return `(csw_status, received, csw_residue)`."""
        if direction == DataDirection.OUT and data_out:
            transfer_len = len(data_out)
            flags = 0x00
        elif direction == DataDirection.IN and data_in_len > 0:
            transfer_len = data_in_len
            flags = 0x80
        else:
            transfer_len = 0
            flags = 0x00

        tag = self._next_tag()
        cbw = struct.pack(
            "<4sIIBBB",
            CBW_SIGNATURE,
            tag,
            transfer_len,
            flags,
            self._lun & 0x0F,
            len(cdb),
        ) + cdb.ljust(16, b"\x00")

        try:
            written = self._ep_out.write(cbw, timeout=effective_timeout)
            if written != CBW_SIZE:
                raise TransportError(f"Short USB BOT CBW write: {written}/{CBW_SIZE} bytes.")
        except TransportError:
            raise
        except Exception as exc:
            raise TransportError(f"USB BOT CBW write failed on {self._device_path!r}: {exc}") from exc

        received = b""
        data_exc: Exception | None = None
        if direction == DataDirection.OUT and data_out:
            try:
                self._ep_out.write(data_out, timeout=effective_timeout)
            except Exception as exc:
                self._raise_if_fatal_usb_error(exc, phase="DATA OUT")
                data_exc = exc
                self._clear_halt(self._ep_out)
        elif direction == DataDirection.IN and data_in_len > 0:
            try:
                raw_in = self._ep_in.read(data_in_len, timeout=effective_timeout)
                received = bytes(raw_in)
            except Exception as exc:
                self._raise_if_fatal_usb_error(exc, phase="DATA IN")
                data_exc = exc
                self._clear_halt(self._ep_in)

        try:
            raw_csw = bytes(self._ep_in.read(CSW_SIZE, timeout=effective_timeout))
        except Exception:
            self._clear_halt(self._ep_in)
            try:
                raw_csw = bytes(self._ep_in.read(CSW_SIZE, timeout=effective_timeout))
            except Exception as exc:
                cause = data_exc if data_exc is not None else exc
                raise TransportError(f"USB BOT CSW read failed on {self._device_path!r}: {exc}") from cause

        if len(raw_csw) != CSW_SIZE:
            raise TransportError(f"Invalid USB BOT CSW length: expected {CSW_SIZE}, got {len(raw_csw)}.")

        sig, csw_tag, csw_residue, csw_status = struct.unpack("<4sIIB", raw_csw)
        if sig != CSW_SIGNATURE:
            raise TransportError(f"Invalid USB BOT CSW signature: {sig!r}.")
        if csw_tag != tag:
            raise TransportError(f"USB BOT CSW tag mismatch: expected 0x{tag:08x}, got 0x{csw_tag:08x}.")
        if csw_status == CSW_STATUS_PHASE_ERROR:
            self._bulk_only_reset(effective_timeout)
            raise TransportError(f"USB BOT phase error (status=0x02) on {self._device_path!r}.")

        if direction == DataDirection.IN and data_in_len > 0:
            received = received[: max(0, data_in_len - csw_residue)]
        return (csw_status, received, csw_residue)

    def execute(
        self,
        cdb: bytes,
        direction: DataDirection = DataDirection.NONE,
        data_out: bytes = b"",
        data_in_len: int = 0,
        timeout_ms: int | None = None,
    ) -> ScsiResponse:
        if self._dev is None or self._ep_in is None or self._ep_out is None:
            raise TransportError(f"Transport for {self._device_path!r} is not open.")
        if not (1 <= len(cdb) <= 16):
            raise TransportError(f"Invalid CDB length: {len(cdb)} (must be 1..16).")
        if data_in_len < 0:
            raise TransportError(f"Invalid data_in_len: {data_in_len} (must be >= 0).")

        effective_timeout = self._default_timeout_ms if timeout_ms is None else timeout_ms
        if effective_timeout < 0:
            raise TransportError(f"Invalid timeout_ms: {effective_timeout} (must be >= 0).")

        csw_status, received, csw_residue = self._execute_bot_transaction(
            cdb, direction, data_out, data_in_len, effective_timeout
        )

        sense = b""
        if csw_status == CSW_STATUS_FAILED and cdb[0] != SCSI_OP_REQUEST_SENSE:
            try:
                sense_status, sense_data, _ = self._execute_bot_transaction(
                    REQUEST_SENSE_CDB,
                    DataDirection.IN,
                    b"",
                    REQUEST_SENSE_LEN,
                    effective_timeout,
                )
                if sense_status == CSW_STATUS_PASSED:
                    sense = sense_data
            except TransportError as exc:
                _logger.debug("Auto-sense REQUEST SENSE failed on %r: %s", self._device_path, exc)

        scsi_status = SCSI_STATUS_GOOD if csw_status == CSW_STATUS_PASSED else SCSI_STATUS_CHECK_CONDITION
        return ScsiResponse(status=scsi_status, data=received, sense=sense, residue=csw_residue)
