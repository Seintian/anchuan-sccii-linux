"""Unit tests for cross-platform PyUsbBotTransport and USB URI parsing."""

from __future__ import annotations

import builtins
import struct
import types
from typing import Any

import pytest

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport import create_platform_transport
from anchuan_sccii.transport.base import DataDirection
from anchuan_sccii.transport.pyusb_bot import (
    CBW_SIZE,
    CSW_SIGNATURE,
    USB_CLASS_MASS_STORAGE,
    USB_PROTOCOL_BOT,
    USB_SUBCLASS_SCSI,
    PyUsbBotTransport,
    parse_usb_uri,
)


class _FakeEndpoint:
    def __init__(self, address: int, attributes: int = 0x02) -> None:
        self.bEndpointAddress = address
        self.bmAttributes = attributes
        self.writes: list[tuple[bytes, int | None]] = []
        self.read_queue: list[bytes | Exception] = []

    def write(self, data: bytes, timeout: int | None = None) -> int:
        self.writes.append((bytes(data), timeout))
        return len(data)

    def read(self, size: int, timeout: int | None = None) -> bytes:
        item = self.read_queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item[:size]


class _FakeInterface:
    def __init__(self, intf_num: int, endpoints: list[_FakeEndpoint]) -> None:
        self.bInterfaceNumber = intf_num
        self.bInterfaceClass = USB_CLASS_MASS_STORAGE
        self.bInterfaceSubClass = USB_SUBCLASS_SCSI
        self.bInterfaceProtocol = USB_PROTOCOL_BOT
        self.endpoints = endpoints


class _FakeUsbDevice:
    def __init__(self, intf: _FakeInterface, *, id_product: int = 0x1000) -> None:
        self._intf = intf
        self.idProduct = id_product
        self.detached: list[int] = []
        self.attached: list[int] = []
        self.halted_cleared: list[int] = []
        self.ctrl_transfers: list[tuple[int, int, int, int]] = []

    def get_active_configuration(self) -> list[_FakeInterface]:
        return [self._intf]

    def is_kernel_driver_active(self, intf_num: int) -> bool:
        return True

    def detach_kernel_driver(self, intf_num: int) -> None:
        self.detached.append(intf_num)

    def attach_kernel_driver(self, intf_num: int) -> None:
        self.attached.append(intf_num)

    def clear_halt(self, ep_addr: int) -> None:
        self.halted_cleared.append(ep_addr)

    def ctrl_transfer(
        self,
        bm_request_type: int,
        b_request: int,
        w_value: int,
        w_index: int,
        data_or_w_length: Any,
        timeout: int | None = None,
    ) -> int:
        self.ctrl_transfers.append((bm_request_type, b_request, w_value, w_index))
        return 0


def _make_fake_pyusb(dev: _FakeUsbDevice | None) -> tuple[Any, Any, dict[str, int]]:
    state = {"claimed": 0, "released": 0, "disposed": 0}
    usb_core = types.SimpleNamespace(find=lambda **_kw: dev)

    def claim_interface(_d: Any, _n: int) -> None:
        state["claimed"] += 1

    def release_interface(_d: Any, _n: int) -> None:
        state["released"] += 1

    def dispose_resources(_d: Any) -> None:
        state["disposed"] += 1

    def find_descriptor(intf: _FakeInterface, *, custom_match: Any) -> _FakeEndpoint | None:
        for ep in intf.endpoints:
            if custom_match(ep):
                return ep
        return None

    usb_util = types.SimpleNamespace(
        ENDPOINT_IN=0x80,
        ENDPOINT_OUT=0x00,
        ENDPOINT_TYPE_BULK=0x02,
        endpoint_direction=lambda addr: addr & 0x80,
        endpoint_type=lambda attr: attr & 0x03,
        claim_interface=claim_interface,
        release_interface=release_interface,
        dispose_resources=dispose_resources,
        find_descriptor=find_descriptor,
    )
    return usb_core, usb_util, state


def test_parse_usb_uri_and_factory() -> None:
    assert parse_usb_uri("usb://abcd:1000") == (0xABCD, 0x1000, 2, None, None)
    assert parse_usb_uri("usb://0xabcd:0x1000:1") == (0xABCD, 0x1000, 1, None, None)
    assert parse_usb_uri("usb://abcd:*:2") == (0xABCD, None, 2, None, None)
    assert parse_usb_uri("usb://abcd:any:0") == (0xABCD, None, 0, None, None)
    assert parse_usb_uri("usb://abcd:1000:2@1-5") == (0xABCD, 0x1000, 2, 1, 5)
    assert parse_usb_uri("usb://abcd:1000@3-12") == (0xABCD, 0x1000, 2, 3, 12)

    for bad in (
        "http://abcd:1000",
        "usb://abcd",
        "usb://zzzz:1000",
        "usb://10000:1000",
        "usb://abcd:zzzz",
        "usb://abcd:10000",
        "usb://abcd:1000:bad",
        "usb://abcd:1000:16",
        "usb://abcd:1000:2@1",
        "usb://abcd:1000:2@a-b",
        "usb://abcd:1000:2@-1-2",
    ):
        with pytest.raises(TransportError):
            parse_usb_uri(bad)

    t = create_platform_transport("usb://abcd:1000:2@1-5", timeout_ms=3_000)
    assert isinstance(t, PyUsbBotTransport)
    assert t.device_path == "usb://abcd:1000:2@1-5"

    with pytest.raises(TransportError, match="Transport mode 'usb'"):
        create_platform_transport("/dev/sg2", transport_mode="usb")


def test_pyusb_missing_dependency_error(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("usb"):
            raise ImportError("No module named 'usb'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    t = PyUsbBotTransport(0xABCD, 0x1000)
    with pytest.raises(TransportError, match="optional 'pyusb' dependency"):
        t.open()


def test_pyusb_bot_lifecycle_transfers_and_stall_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    ep_out = _FakeEndpoint(0x02)
    ep_in = _FakeEndpoint(0x81)
    intf = _FakeInterface(0, [ep_out, ep_in])
    dev = _FakeUsbDevice(intf, id_product=0x2001)
    usb_core, usb_util, state = _make_fake_pyusb(dev)

    monkeypatch.setattr("anchuan_sccii.transport.pyusb_bot._import_pyusb", lambda: (usb_core, usb_util))

    t_closed = PyUsbBotTransport.from_uri("usb://abcd:*:2", default_timeout_ms=5_000)
    with pytest.raises(TransportError, match="not open"):
        t_closed.execute(b"\x00" * 6)

    with PyUsbBotTransport.from_uri("usb://abcd:*:2", default_timeout_ms=5_000) as t:
        t.open()  # idempotent
        assert t.is_open is True
        assert dev.detached == [0]
        assert state["claimed"] == 1

        # 1. DATA_IN with residue slicing (tag=1)
        ep_in.read_queue.extend(
            [
                b"HELLO_WORLD!",
                struct.pack("<4sIIB", CSW_SIGNATURE, 1, 7, 0x00),
            ]
        )
        resp_in = t.execute(b"\x12\x00\x00\x00\x0c\x00", direction=DataDirection.IN, data_in_len=12)
        assert resp_in.ok
        assert resp_in.data == b"HELLO"
        assert resp_in.residue == 7
        assert len(ep_out.writes[-1][0]) == CBW_SIZE

        # 2. DATA_OUT + CSW FAILED (0x01 -> SCSI CHECK CONDITION 0x02) (tag=2)
        #    Auto-sense REQUEST SENSE (0x03) executes with tag=3 and populates sense bytes.
        sense_18 = bytes([0x70, 0x00, 0x09]) + b"\x00" * 9 + bytes([0x02, 0x00]) + b"\x00" * 4
        ep_in.read_queue.extend(
            [
                struct.pack("<4sIIB", CSW_SIGNATURE, 2, 0, 0x01),
                sense_18,
                struct.pack("<4sIIB", CSW_SIGNATURE, 3, 0, 0x00),
            ]
        )
        resp_out = t.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.OUT, data_out=b"\x02")
        assert resp_out.status == 0x02
        assert resp_out.ok is False
        assert resp_out.sense == sense_18
        assert resp_out.sense_code == 0x090200

        # 3. Stall recovery on CSW read (tag=4)
        ep_in.read_queue.extend(
            [
                RuntimeError("USB Pipe Stall"),
                struct.pack("<4sIIB", CSW_SIGNATURE, 4, 0, 0x00),
            ]
        )
        resp_none = t.execute(b"\x00" * 6, direction=DataDirection.NONE)
        assert resp_none.ok
        assert 0x81 in dev.halted_cleared

        # 4. CSW phase error -> Bulk-Only Reset + clear_halt + TransportError (tag=5)
        ep_in.read_queue.append(struct.pack("<4sIIB", CSW_SIGNATURE, 5, 0, 0x02))
        with pytest.raises(TransportError, match="phase error"):
            t.execute(b"\x00" * 6, direction=DataDirection.NONE)
        assert (0x21, 0xFF, 0, 0) in dev.ctrl_transfers
        assert 0x02 in dev.halted_cleared

        # 5. CSW tag mismatch -> TransportError (tag=6)
        ep_in.read_queue.append(struct.pack("<4sIIB", CSW_SIGNATURE, 999, 0, 0x00))
        with pytest.raises(TransportError, match="tag mismatch"):
            t.execute(b"\x00" * 6, direction=DataDirection.NONE)

    assert t._dev is None
    assert state["released"] == 1
    assert state["disposed"] == 1
    assert dev.attached == [0]


def test_pyusb_bot_open_failure_releases_interface_and_reattaches_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    # Missing bulk endpoints after claim_interface must still release interface & reattach kernel driver
    intf_no_eps = _FakeInterface(0, [])
    dev = _FakeUsbDevice(intf_no_eps)
    usb_core, usb_util, state = _make_fake_pyusb(dev)
    monkeypatch.setattr("anchuan_sccii.transport.pyusb_bot._import_pyusb", lambda: (usb_core, usb_util))

    t = PyUsbBotTransport(0xABCD, 0x1000)
    with pytest.raises(TransportError, match="bulk endpoints not found"):
        t.open()
    assert not t.is_open
    assert state["claimed"] == 1
    assert state["released"] == 1
    assert state["disposed"] == 1
    assert dev.detached == [0]
    assert dev.attached == [0]


def test_pyusb_bot_validation_and_error_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    # Constructor validation
    with pytest.raises(TransportError, match="Invalid USB VID"):
        PyUsbBotTransport(0x10000)
    with pytest.raises(TransportError, match="Invalid USB PID"):
        PyUsbBotTransport(0xABCD, 0x10000)
    with pytest.raises(TransportError, match="Invalid SCSI LUN"):
        PyUsbBotTransport(0xABCD, 0x1000, lun=16)
    with pytest.raises(TransportError, match="Invalid default_timeout_ms"):
        PyUsbBotTransport(0xABCD, 0x1000, default_timeout_ms=-1)

    # open() lookup error & not-found error with bus/address kwargs
    seen_kwargs: dict[str, Any] = {}

    def _find_none(**kwargs: Any) -> None:
        seen_kwargs.update(kwargs)
        return None

    _, usb_util, _ = _make_fake_pyusb(None)
    monkeypatch.setattr(
        "anchuan_sccii.transport.pyusb_bot._import_pyusb",
        lambda: (types.SimpleNamespace(find=_find_none), usb_util),
    )
    t_loc = PyUsbBotTransport(0xABCD, 0x1000, bus=1, address=5)
    assert t_loc.device_path == "usb://abcd:1000:2@1-5"
    with pytest.raises(TransportError, match="No USB device found"):
        t_loc.open()
    assert seen_kwargs == {"idVendor": 0xABCD, "idProduct": 0x1000, "bus": 1, "address": 5}

    monkeypatch.setattr(
        "anchuan_sccii.transport.pyusb_bot._import_pyusb",
        lambda: (
            types.SimpleNamespace(find=lambda **_kw: (_ for _ in ()).throw(RuntimeError("libusb boom"))),
            usb_util,
        ),
    )
    with pytest.raises(TransportError, match="PyUSB device lookup failed"):
        t_loc.open()

    # Open with set_configuration() fallback + non-MSC interface fallback + execute() error paths
    ep_out = _FakeEndpoint(0x02, 0x02)
    ep_in = _FakeEndpoint(0x81, 0x02)
    intf_other = _FakeInterface(0, [ep_out, ep_in])
    intf_other.bInterfaceClass = 0xFF
    dev = _FakeUsbDevice(intf_other)
    cfg_calls = {"n": 0}

    class _FakeCfg:
        def __init__(self, intf: Any) -> None:
            self._intf = intf

        def __iter__(self) -> Any:
            return iter([self._intf])

        def __getitem__(self, key: Any) -> Any:
            assert key == (0, 0)
            return self._intf

    def _flaky_cfg() -> Any:
        cfg_calls["n"] += 1
        if cfg_calls["n"] == 1:
            raise RuntimeError("not configured")
        return _FakeCfg(intf_other)

    dev.get_active_configuration = _flaky_cfg  # type: ignore[method-assign]
    dev.set_configuration = lambda: None  # type: ignore[attr-defined]
    usb_core, usb_util, _ = _make_fake_pyusb(dev)
    monkeypatch.setattr("anchuan_sccii.transport.pyusb_bot._import_pyusb", lambda: (usb_core, usb_util))

    with PyUsbBotTransport(0xABCD, 0x1000) as t:
        # Invalid execute() arguments
        with pytest.raises(TransportError, match="Invalid CDB length"):
            t.execute(b"")
        with pytest.raises(TransportError, match="Invalid data_in_len"):
            t.execute(b"\x00" * 6, data_in_len=-1)
        with pytest.raises(TransportError, match="Invalid timeout_ms"):
            t.execute(b"\x00" * 6, timeout_ms=-5)

        # Tag wraparound from 0xFFFFFFFF -> 1
        t._tag = 0xFFFFFFFF
        assert t._next_tag() == 1
        t._tag = 0

        # Invalid CSW length (tag=1)
        ep_in.read_queue.append(b"SHORT")
        with pytest.raises(TransportError, match="Invalid USB BOT CSW length"):
            t.execute(b"\x00" * 6)

        # Invalid CSW signature (tag=2)
        ep_in.read_queue.append(struct.pack("<4sIIB", b"XXXX", 2, 0, 0x00))
        with pytest.raises(TransportError, match="Invalid USB BOT CSW signature"):
            t.execute(b"\x00" * 6)

        # CSW double read failure (tag=3)
        ep_in.read_queue.extend([RuntimeError("stall 1"), RuntimeError("stall 2")])
        with pytest.raises(TransportError, match="CSW read failed"):
            t.execute(b"\x00" * 6)

        # DATA_IN stall recovery + auto-sense TransportError suppression (tag=4, auto-sense tag=5 fails)
        ep_in.read_queue.extend(
            [
                RuntimeError("data in stall"),
                struct.pack("<4sIIB", CSW_SIGNATURE, 4, 0, 0x01),
                b"BAD_SENSE_CSW",
            ]
        )
        resp_fail = t.execute(b"\x12\x00\x00\x00\x08\x00", direction=DataDirection.IN, data_in_len=8)
        assert resp_fail.status == 0x02
        assert resp_fail.sense == b""

        # Short CBW write & CBW write exception
        orig_write = ep_out.write
        ep_out.write = lambda data, timeout=None: 10  # type: ignore[method-assign]
        with pytest.raises(TransportError, match="Short USB BOT CBW write"):
            t.execute(b"\x00" * 6)

        ep_out.write = lambda data, timeout=None: (_ for _ in ()).throw(RuntimeError("io err"))  # type: ignore[method-assign]
        with pytest.raises(TransportError, match="CBW write failed"):
            t.execute(b"\x00" * 6)
        ep_out.write = orig_write  # type: ignore[method-assign]

        # Fatal DATA IN errors (TimeoutError, ENODEV disconnect) must fail immediately, not be masked
        ep_in.read_queue.append(TimeoutError("usb timeout"))
        with pytest.raises(TransportError, match="DATA IN timed out"):
            t.execute(b"\x12\x00\x00\x00\x08\x00", direction=DataDirection.IN, data_in_len=8)

        ep_in.read_queue.append(OSError(19, "No such device"))
        with pytest.raises(TransportError, match="DATA IN failed"):
            t.execute(b"\x12\x00\x00\x00\x08\x00", direction=DataDirection.IN, data_in_len=8)


def test_pyusb_bot_remaining_edge_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins
    import sys

    from anchuan_sccii.transport.pyusb_bot import _import_pyusb

    # 1. _import_pyusb real import + ImportError path
    fake_usb_core = types.ModuleType("usb.core")
    fake_usb_util = types.ModuleType("usb.util")
    fake_usb = types.ModuleType("usb")
    fake_usb.core = fake_usb_core  # type: ignore[attr-defined]
    fake_usb.util = fake_usb_util  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "usb", fake_usb)
    monkeypatch.setitem(sys.modules, "usb.core", fake_usb_core)
    monkeypatch.setitem(sys.modules, "usb.util", fake_usb_util)
    assert _import_pyusb() == (fake_usb_core, fake_usb_util)

    monkeypatch.delitem(sys.modules, "usb", raising=False)
    monkeypatch.delitem(sys.modules, "usb.core", raising=False)
    monkeypatch.delitem(sys.modules, "usb.util", raising=False)
    real_import = builtins.__import__

    def _block_usb(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "usb" or name.startswith("usb."):
            raise ImportError("missing pyusb")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_usb)
    with pytest.raises(TransportError, match="requires the optional 'pyusb'"):
        _import_pyusb()
    monkeypatch.setattr(builtins, "__import__", real_import)

    # 2. close() when not open, _bulk_only_reset when unopened / missing endpoints
    t_unopened = PyUsbBotTransport(0xABCD, 0x1000)
    t_unopened.close()
    t_unopened._bulk_only_reset(1000)

    # 3. open() with is_kernel_driver_active raising NotImplementedError + generic exception cleanup
    ep_out = _FakeEndpoint(0x02, 0x02)
    ep_in = _FakeEndpoint(0x81, 0x02)
    intf = _FakeInterface(0, [ep_out, ep_in])
    dev = _FakeUsbDevice(intf)
    monkeypatch.setattr(dev, "is_kernel_driver_active", lambda _n: (_ for _ in ()).throw(NotImplementedError("win")))
    usb_core, usb_util, _state = _make_fake_pyusb(dev)
    monkeypatch.setattr("anchuan_sccii.transport.pyusb_bot._import_pyusb", lambda: (usb_core, usb_util))

    t = PyUsbBotTransport(0xABCD, 0x1000)
    t.open()
    assert t._detached_kernel_driver is False

    # DATA_OUT non-fatal stall recovery (clears halt and reads CSW)
    orig_write = ep_out.write
    call_n = {"n": 0}

    def _stall_on_data_out(data: bytes, timeout: int | None = None) -> int:
        call_n["n"] += 1
        if call_n["n"] == 2:
            raise RuntimeError("ep stall")
        return orig_write(data, timeout=timeout)

    ep_out.write = _stall_on_data_out  # type: ignore[method-assign]
    ep_in.read_queue.append(struct.pack("<4sIIB", CSW_SIGNATURE, 1, 0, 0x00))
    resp_out_stall = t.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.OUT, data_out=b"DATA")
    assert resp_out_stall.ok
    assert 0x02 in dev.halted_cleared
    ep_out.write = orig_write  # type: ignore[method-assign]

    # Auto-sense returning non-zero CSW status leaves sense empty (tag=2 fails, sense tag=3 returns CSW status=1)
    ep_in.read_queue.extend(
        [
            struct.pack("<4sIIB", CSW_SIGNATURE, 2, 0, 0x01),
            b"\x00" * 18,
            struct.pack("<4sIIB", CSW_SIGNATURE, 3, 0, 0x01),
        ]
    )
    resp_bad_sense = t.execute(b"\x00" * 6, direction=DataDirection.NONE)
    assert resp_bad_sense.status == 0x02
    assert resp_bad_sense.sense == b""

    # _bulk_only_reset with None endpoints
    saved_in, saved_out = t._ep_in, t._ep_out
    t._ep_in = None
    t._ep_out = None
    t._bulk_only_reset(500)
    t._ep_in, t._ep_out = saved_in, saved_out

    # close() suppressing TransportError when _import_pyusb fails
    monkeypatch.setattr(
        "anchuan_sccii.transport.pyusb_bot._import_pyusb",
        lambda: (_ for _ in ()).throw(TransportError("gone")),
    )
    t.close()
    assert not t.is_open

    # open() generic exception triggers _cleanup_dev(intf_num=None) and wraps in TransportError
    dev_err = _FakeUsbDevice(intf)
    dev_err.get_active_configuration = lambda: (_ for _ in ()).throw(RuntimeError("cfg boom"))  # type: ignore[method-assign]
    dev_err.set_configuration = lambda: (_ for _ in ()).throw(RuntimeError("set_cfg boom"))  # type: ignore[attr-defined]
    usb_core2, usb_util2, state2 = _make_fake_pyusb(dev_err)
    monkeypatch.setattr("anchuan_sccii.transport.pyusb_bot._import_pyusb", lambda: (usb_core2, usb_util2))
    with pytest.raises(TransportError, match="Failed to open PyUSB BOT device"):
        PyUsbBotTransport(0xABCD, 0x1000).open()
    assert state2["disposed"] == 1
    assert state2["released"] == 0

    # open() with is_kernel_driver_active returning False (does not detach or reattach)
    dev_no_detach = _FakeUsbDevice(intf)
    monkeypatch.setattr(dev_no_detach, "is_kernel_driver_active", lambda _n: False)
    usb_core3, usb_util3, _ = _make_fake_pyusb(dev_no_detach)
    monkeypatch.setattr("anchuan_sccii.transport.pyusb_bot._import_pyusb", lambda: (usb_core3, usb_util3))
    with PyUsbBotTransport(0xABCD, 0x1000) as t3:
        assert t3._detached_kernel_driver is False
    assert dev_no_detach.attached == []
