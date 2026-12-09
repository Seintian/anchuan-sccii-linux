"""Unit tests for cross-platform discovery (Linux sysfs, Windows, PyUSB) and LinuxSgIoTransport."""

from __future__ import annotations

import builtins
import ctypes
import errno
import os
import platform
import sys
import types
from pathlib import Path, PurePosixPath
from typing import Any, cast

import pytest

from anchuan_sccii import discovery
from anchuan_sccii.discovery import (
    AnchuanDeviceInfo,
    LinuxSysfsDiscovery,
    PyUsbDiscovery,
    ScsiLunInfo,
    WindowsDriveDiscovery,
    _enumerate_windows_removable_drives,
    _find_usb_ancestor,
    _first_child_name,
    _read_text,
    discover_devices,
    discover_linux_devices,
    resolve_control_device,
)
from anchuan_sccii.discovery import windows as discovery_win
from anchuan_sccii.exceptions import ProtocolError, TransportError
from anchuan_sccii.transport import linux_sgio
from anchuan_sccii.transport.base import DataDirection, ScsiResponse
from anchuan_sccii.transport.linux_sgio import LinuxSgIoTransport
from anchuan_sccii.transport.mock import MockScsiTransport


class _VirtualSysfsPath:
    """In-memory POSIX-like Path tree so Linux sysfs tests run identically on Windows, macOS, and Linux."""

    def __init__(self, tree: dict[str, Any], path: PurePosixPath) -> None:
        self._tree = tree
        self._path = path

    @property
    def name(self) -> str:
        return self._path.name

    @property
    def parent(self) -> _VirtualSysfsPath:
        return _VirtualSysfsPath(self._tree, self._path.parent)

    def __truediv__(self, part: str) -> _VirtualSysfsPath:
        return _VirtualSysfsPath(self._tree, self._path / part)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _VirtualSysfsPath):
            return self._path == other._path
        return False

    def __hash__(self) -> int:
        return hash(self._path)

    def _node(self) -> Any:
        return self._tree.get(str(self._path))

    def is_dir(self) -> bool:
        node = self._node()
        if isinstance(node, PurePosixPath):
            return isinstance(self._tree.get(str(node)), set)
        return isinstance(node, set)

    def exists(self) -> bool:
        node = self._node()
        if isinstance(node, PurePosixPath):
            return str(node) in self._tree
        return node is not None

    def resolve(self) -> _VirtualSysfsPath:
        node = self._node()
        if isinstance(node, Exception):
            raise node
        if isinstance(node, PurePosixPath):
            return _VirtualSysfsPath(self._tree, node)
        return self

    def iterdir(self) -> list[_VirtualSysfsPath]:
        node = self._node()
        if isinstance(node, Exception):
            raise node
        if not isinstance(node, set):
            raise OSError(errno.ENOTDIR, "Not a directory")
        return [_VirtualSysfsPath(self._tree, self._path / child) for child in sorted(node)]

    def read_text(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        _ = (encoding, errors)
        node = self._node()
        if isinstance(node, Exception):
            raise node
        if isinstance(node, str):
            return node
        raise OSError(errno.ENOENT, "No such file")


def _v_mkdir(tree: dict[str, Any], path_str: str) -> None:
    p = PurePosixPath(path_str)
    parts = p.parts
    cur = PurePosixPath(parts[0])
    tree.setdefault(str(cur), set())
    for part in parts[1:]:
        nxt = cur / part
        parent_set = tree.setdefault(str(cur), set())
        if isinstance(parent_set, set):
            parent_set.add(part)
        tree.setdefault(str(nxt), set())
        cur = nxt


def _v_write(tree: dict[str, Any], path_str: str, content: str) -> None:
    p = PurePosixPath(path_str)
    _v_mkdir(tree, str(p.parent))
    parent_set = tree[str(p.parent)]
    assert isinstance(parent_set, set)
    parent_set.add(p.name)
    tree[str(p)] = content


def _v_symlink(tree: dict[str, Any], link_str: str, target_str: str) -> None:
    p = PurePosixPath(link_str)
    _v_mkdir(tree, str(p.parent))
    parent_set = tree[str(p.parent)]
    assert isinstance(parent_set, set)
    parent_set.add(p.name)
    tree[str(p)] = PurePosixPath(target_str)


def _build_virtual_sysfs(*, with_sg: bool, pid: str = "1000") -> tuple[dict[str, Any], Path]:
    tree: dict[str, Any] = {}
    usb_dev = "/sys/devices/pci0/usb1/1-4"
    _v_write(tree, f"{usb_dev}/idVendor", "abcd\n")
    _v_write(tree, f"{usb_dev}/idProduct", f"{pid}\n")

    if with_sg:
        _v_mkdir(tree, "/sys/module/sg")

    _v_mkdir(tree, "/sys/class/scsi_device")

    luns = [
        ("1:0:0:0", "0", "sdb", "sg0"),
        ("1:0:0:1", "0", "sdc", "sg1"),
        ("1:0:0:2", "5", "sr0", "sg2"),
    ]
    for scsi_id, scsi_type, blk, sg in luns:
        target = f"{usb_dev}/1-4:1.0/host1/target1:0:0/{scsi_id}"
        _v_mkdir(tree, f"{target}/block/{blk}")
        if with_sg:
            _v_mkdir(tree, f"{target}/scsi_generic/{sg}")
        _v_write(tree, f"{target}/vendor", "USB     \n")
        _v_write(tree, f"{target}/model", "Flash Drive     \n")
        _v_write(tree, f"{target}/type", f"{scsi_type}\n")
        _v_symlink(tree, f"/sys/class/scsi_device/{scsi_id}/device", target)

    # Unrelated device that must be ignored
    other = "/sys/devices/pci0/usb1/1-5"
    _v_write(tree, f"{other}/idVendor", "1234\n")
    _v_write(tree, f"{other}/idProduct", "5678\n")
    other_lun = f"{other}/host0/0:0:0:0"
    _v_mkdir(tree, f"{other_lun}/block/sda")
    _v_symlink(tree, "/sys/class/scsi_device/0:0:0:0/device", other_lun)

    return tree, cast(Path, _VirtualSysfsPath(tree, PurePosixPath("/sys")))


def test_discover_linux_devices_with_sg() -> None:
    _, sysfs = _build_virtual_sysfs(with_sg=True)
    strategy = LinuxSysfsDiscovery(sysfs_root=sysfs)
    assert strategy.name == "linux-sysfs"
    devices = strategy.discover()
    assert len(devices) == 1
    dev = devices[0]
    assert dev.usb_bus_id == "1-4"
    assert dev.scsi_host == "host1"
    assert dev.sg_module_loaded is True
    assert dev.needs_sg_module is False
    assert dev.control_device == "/dev/sg2"
    assert len(dev.luns) == 3
    assert [lun.role for lun in dev.luns] == ["public-disk", "privdisk", "cdrom-control"]
    assert dev.to_dict()["control_device"] == "/dev/sg2"
    assert resolve_control_device("auto", sysfs_root=sysfs) == "/dev/sg2"
    assert resolve_control_device("/dev/sg9", sysfs_root=sysfs) == "/dev/sg9"


def test_discover_linux_devices_without_sg() -> None:
    _, sysfs = _build_virtual_sysfs(with_sg=False)
    devices = discover_linux_devices(sysfs_root=sysfs)
    assert len(devices) == 1
    dev = devices[0]
    assert dev.sg_module_loaded is False
    assert dev.needs_sg_module is True
    assert dev.control_device == "/dev/sr0"
    assert resolve_control_device("auto", sysfs_root=sysfs) == "/dev/sr0"


def test_discover_empty_sysfs_and_auto_error(tmp_path: Path) -> None:
    assert discover_linux_devices(sysfs_root=tmp_path) == []
    with pytest.raises(TransportError, match="No Anchuan SCCII USB Key"):
        resolve_control_device("auto", sysfs_root=tmp_path)


def test_linux_sysfs_edge_cases_and_helpers() -> None:
    tree: dict[str, Any] = {}
    _v_mkdir(tree, "/sys/class/scsi_device")
    # OSError when reading a file
    tree["/sys/unreadable"] = OSError(errno.EACCES, "denied")
    assert _read_text(cast(Path, _VirtualSysfsPath(tree, PurePosixPath("/sys/unreadable")))) == ""

    # _first_child_name: missing dir, empty dir, and OSError on iterdir
    assert _first_child_name(cast(Path, _VirtualSysfsPath(tree, PurePosixPath("/sys/missing")))) is None
    _v_mkdir(tree, "/sys/empty_dir")
    assert _first_child_name(cast(Path, _VirtualSysfsPath(tree, PurePosixPath("/sys/empty_dir")))) is None

    class _ErrDir(_VirtualSysfsPath):
        def is_dir(self) -> bool:
            return True

        def iterdir(self) -> list[_VirtualSysfsPath]:
            raise OSError(errno.EIO, "io error")

    assert _first_child_name(cast(Path, _ErrDir(tree, PurePosixPath("/sys/err_dir")))) is None

    # _find_usb_ancestor exceeding 12 levels without matching
    deep = "/a/b/c/d/e/f/g/h/i/j/k/l/m/n"
    _v_mkdir(tree, deep)
    assert _find_usb_ancestor(cast(Path, _VirtualSysfsPath(tree, PurePosixPath(deep))), vid="abcd", pid=None) is None

    # scsi_class.iterdir() raising OSError -> returns []
    err_root = _VirtualSysfsPath(tree, PurePosixPath("/err_sys"))

    class _ErrScsiRoot(_VirtualSysfsPath):
        def __truediv__(self, part: str) -> _VirtualSysfsPath:
            nxt = super().__truediv__(part)
            if str(nxt._path) == "/err_sys/class/scsi_device":
                return _ErrDir(self._tree, nxt._path)
            return _ErrScsiRoot(self._tree, nxt._path)

    _ = err_root
    assert discover_linux_devices(sysfs_root=cast(Path, _ErrScsiRoot(tree, PurePosixPath("/err_sys")))) == []


def test_discovery_sysfs_malformed_dangling_and_resolve_error() -> None:
    tree, sysfs = _build_virtual_sysfs(with_sg=False)
    _v_mkdir(tree, "/sys/class/scsi_generic")
    _v_mkdir(tree, "/sys/class/scsi_device/malformed")
    _v_mkdir(tree, "/sys/class/scsi_device/a:b:c:d")
    _v_symlink(tree, "/sys/class/scsi_device/9:0:0:0/device", "/sys/does_not_exist")
    # Resolve raising OSError
    _v_mkdir(tree, "/sys/class/scsi_device/8:0:0:0")
    tree["/sys/class/scsi_device/8:0:0:0"].add("device")
    tree["/sys/class/scsi_device/8:0:0:0/device"] = OSError(errno.ELOOP, "symlink loop")
    # Overwrite type on LUN 0 with non-integer
    _v_write(tree, "/sys/devices/pci0/usb1/1-4/1-4:1.0/host1/target1:0:0/1:0:0:0/type", "not_an_int\n")

    devices = discover_linux_devices(sysfs_root=sysfs)
    assert len(devices) == 1
    assert devices[0].sg_module_loaded is True
    assert devices[0].luns[0].scsi_type == -1


def test_linux_sysfs_multi_pid_wildcard() -> None:
    _, sysfs = _build_virtual_sysfs(with_sg=True, pid="2001")
    wildcard_found = discover_devices(sysfs_root=sysfs, vid="abcd", pid=None)
    assert len(wildcard_found) == 1
    assert wildcard_found[0].pid == "2001"
    assert discover_devices(sysfs_root=sysfs, vid="abcd", pid="1000") == []
    assert resolve_control_device("auto", sysfs_root=sysfs, vid="abcd", pid=None) == "/dev/sg2"


def test_linux_sgio_open_erofs_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int]] = []

    def fake_open(path: str, flags: int) -> int:
        calls.append((path, flags))
        if flags & os.O_RDWR:
            raise OSError(errno.EROFS, "Read-only file system")
        return 42

    closed: list[int] = []
    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "close", closed.append)

    transport = LinuxSgIoTransport("/dev/sr0")
    transport.open()
    assert transport.is_open is True
    assert len(calls) == 2
    o_accmode: int = getattr(os, "O_ACCMODE", 0x3)
    assert (calls[1][1] & o_accmode) == os.O_RDONLY
    transport.close()
    assert closed == [42]
    assert transport.is_open is False


def test_linux_sgio_eperm_actionable_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "open", lambda _p, _f: 99)
    monkeypatch.setattr(os, "close", lambda _fd: None)

    def fake_ioctl(_fd: int, _hdr: object) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(linux_sgio, "_sg_ioctl", fake_ioctl)

    transport = LinuxSgIoTransport("/dev/sr0")
    transport.open()
    with pytest.raises(TransportError, match="modprobe sg"):
        transport.execute(bytes([0xFC] + [0] * 11), direction=DataDirection.IN, data_in_len=512)
    transport.close()


def test_discovery_dataclass_and_non_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    empty_dev = AnchuanDeviceInfo("1-1", "abcd", "1000", "host0", (), True)
    assert empty_dev.control_lun is None
    assert empty_dev.control_device is None

    lun0 = ScsiLunInfo("1:0:0:0", "host1", 0, 0, "public-disk", "USB", "Flash Drive", "/dev/sdb", "/dev/sg0")
    no_cdrom = AnchuanDeviceInfo("1-1", "abcd", "1000", "host1", (lun0,), True)
    assert no_cdrom.control_lun == lun0
    assert no_cdrom.control_device == "/dev/sg0"

    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    assert discover_linux_devices() == []


def test_enumerate_windows_removable_drives(monkeypatch: pytest.MonkeyPatch) -> None:
    # Non-Windows returns []
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert _enumerate_windows_removable_drives() == []

    # Windows with WinDLL mocked: length == 0
    monkeypatch.setattr(platform, "system", lambda: "Windows")

    class _FakeKernel32Zero:
        class _Fn:
            argtypes: Any = None
            restype: Any = None

            def __call__(self, *_a: Any) -> int:
                return 0

        GetLogicalDriveStringsW = _Fn()
        GetDriveTypeW = _Fn()

    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeKernel32Zero(), raising=False)
    assert _enumerate_windows_removable_drives() == []

    # Windows with C:\ (FIXED=3), E:\ (REMOVABLE=2), F:\ (CDROM=5)
    drive_types = {"C:\\": 3, "E:\\": discovery.DRIVE_REMOVABLE, "F:\\": discovery.DRIVE_CDROM}

    class _GetDrivesFn:
        argtypes: Any = None
        restype: Any = None

        def __call__(self, _size: int, buf: Any) -> int:
            payload = "C:\\\x00E:\\\x00F:\\\x00\x00"
            buf.value = payload
            return len(payload)

    class _GetTypeFn:
        argtypes: Any = None
        restype: Any = None

        def __call__(self, root: str) -> int:
            return drive_types.get(root, 0)

    class _FakeKernel32:
        GetLogicalDriveStringsW = _GetDrivesFn()
        GetDriveTypeW = _GetTypeFn()

    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeKernel32(), raising=False)
    monkeypatch.setattr(ctypes, "wstring_at", lambda _buf, _length: "C:\\\x00E:\\\x00F:\\\x00\x00")
    assert _enumerate_windows_removable_drives() == [
        ("E", discovery.DRIVE_REMOVABLE),
        ("F", discovery.DRIVE_CDROM),
    ]


def test_windows_drive_discovery_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    # Non-Windows -> []
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert WindowsDriveDiscovery().discover() == []

    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        discovery_win,
        "_enumerate_windows_removable_drives",
        lambda: [
            ("D", discovery.DRIVE_REMOVABLE),  # INQUIRY fails (status != 0)
            ("E", discovery.DRIVE_REMOVABLE),  # Non-Anchuan vendor
            ("F", discovery.DRIVE_CDROM),  # Valid vendor, firmware check fails / bad data
            ("G", discovery.DRIVE_CDROM),  # Valid vendor, parse_firmware_ver raises AnchuanError
            ("H", discovery.DRIVE_REMOVABLE),  # Transport raises OSError
        ],
    )

    class _CustomTransport:
        def __init__(self, dev_path: str, default_timeout_ms: int = 2000) -> None:
            self._path = dev_path
            self._mock = MockScsiTransport(
                device_path=dev_path,
                vendor="GENERIC" if dev_path.endswith("E:") else "ANCHUAN",
                product="USB DISK" if dev_path.endswith("E:") else "SCCII Key",
                firmware_version="OtherFW" if dev_path.endswith("E:") else "AisinoChip",
                default_timeout_ms=default_timeout_ms,
            )

        def __enter__(self) -> _CustomTransport:
            if self._path.endswith("H:"):
                raise OSError("access denied")
            self._mock.open()
            return self

        def __exit__(self, *_a: object) -> None:
            self._mock.close()

        def execute(self, cdb: bytes, **kwargs: Any) -> ScsiResponse:
            if self._path.endswith("D:") and cdb[0] == 0x12:
                return ScsiResponse(data=b"", status=0x02)
            if self._path.endswith("F:") and cdb[0] == 0xFC:
                return ScsiResponse(data=b"", status=0x02)
            if self._path.endswith("G:") and cdb[0] == 0xFC:
                return ScsiResponse(data=b"\x01", status=0x00)
            return self._mock.execute(cdb, **kwargs)

    monkeypatch.setattr(discovery_win, "WindowsSptdTransport", _CustomTransport)

    from anchuan_sccii.protocol.cdb import parse_firmware_ver as orig_parse_fw

    def _flaky_parse_fw(data: bytes) -> Any:
        if data == b"\x01":
            raise ProtocolError("truncated fw")
        return orig_parse_fw(data)

    monkeypatch.setattr(discovery_win, "parse_firmware_ver", _flaky_parse_fw)

    found = discover_devices(vid="abcd", pid="1000")
    assert [d.control_device for d in found] == [r"\\.\F:", r"\\.\G:"]


def test_windows_pyusb_and_macos_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Mocked PyUsbDiscovery with explicit pid
    seen_kwargs: list[dict[str, Any]] = []
    fake_usb_dev = types.SimpleNamespace(idVendor=0xABCD, idProduct=0x2001, bus=1, address=9)

    def _fake_find(**kw: Any) -> list[Any]:
        seen_kwargs.append(kw)
        return [fake_usb_dev]

    fake_usb_core = types.SimpleNamespace(find=_fake_find)
    fake_usb_pkg = types.ModuleType("usb")
    fake_usb_pkg.core = fake_usb_core  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "usb", fake_usb_pkg)
    monkeypatch.setitem(sys.modules, "usb.core", fake_usb_core)

    pyusb_found = discover_devices(vid="abcd", pid="2001", transport_mode="usb")
    assert len(pyusb_found) == 1
    assert seen_kwargs[-1]["idProduct"] == 0x2001
    assert pyusb_found[0].pid == "2001"
    assert pyusb_found[0].control_device == "usb://abcd:2001:2"
    assert pyusb_found[0].needs_sg_module is False
    assert PyUsbDiscovery().name == "pyusb"

    # 2. PyUsbDiscovery when usb.core cannot be imported -> []
    monkeypatch.delitem(sys.modules, "usb", raising=False)
    monkeypatch.delitem(sys.modules, "usb.core", raising=False)
    real_import = builtins.__import__

    def _block_usb_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "usb" or name.startswith("usb."):
            raise ImportError("no pyusb")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_usb_import)
    assert PyUsbDiscovery().discover(vid="abcd") == []
    monkeypatch.setattr(builtins, "__import__", real_import)

    # 3. Mocked WindowsDriveDiscovery (empty list, single-drive non-matching, single-drive matching)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(discovery_win, "_enumerate_windows_removable_drives", list)
    assert WindowsDriveDiscovery().discover(vid="abcd", pid=None) == []

    monkeypatch.setattr(
        discovery_win, "_enumerate_windows_removable_drives", lambda: [("Z", discovery.DRIVE_REMOVABLE)]
    )
    monkeypatch.setattr(
        discovery_win,
        "WindowsSptdTransport",
        lambda dev_path, default_timeout_ms=2000: MockScsiTransport(
            device_path=dev_path,
            vendor="GENERIC",
            product="USB",
            firmware_version="Other",
            default_timeout_ms=default_timeout_ms,
        ),
    )
    assert WindowsDriveDiscovery().discover(vid="abcd", pid=None) == []

    monkeypatch.setattr(discovery_win, "_enumerate_windows_removable_drives", lambda: [("E", discovery.DRIVE_CDROM)])
    monkeypatch.setattr(
        discovery_win,
        "WindowsSptdTransport",
        lambda dev_path, default_timeout_ms=2000: MockScsiTransport(
            device_path=dev_path,
            vendor="ANCHUAN",
            product="SCCII USB Key",
            firmware_version="AisinoChip UDisk Ver0.3",
            default_timeout_ms=default_timeout_ms,
        ),
    )
    win_found = WindowsDriveDiscovery().discover(vid="abcd", pid=None)
    assert len(win_found) == 1
    assert win_found[0].control_device == r"\\.\E:"
    assert win_found[0].needs_sg_module is False
    assert WindowsDriveDiscovery().name == "windows-drive"

    # 4. macOS fallback when PyUsbDiscovery raises TransportError -> discover_devices returns []
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        discovery,
        "PyUsbDiscovery",
        lambda: types.SimpleNamespace(discover=lambda **_kw: (_ for _ in ()).throw(TransportError("libusb missing"))),
    )
    assert discover_devices() == []
    with pytest.raises(TransportError, match="pyusb"):
        resolve_control_device("auto")


def test_windows_discovery_prioritizes_cdrom_control_lun_and_pyusb_disambiguates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        discovery_win,
        "_enumerate_windows_removable_drives",
        lambda: [("E", discovery.DRIVE_REMOVABLE), ("F", discovery.DRIVE_CDROM)],
    )
    monkeypatch.setattr(
        discovery_win,
        "WindowsSptdTransport",
        lambda dev_path, default_timeout_ms=2000: MockScsiTransport(
            device_path=dev_path,
            vendor="ANCHUAN",
            product="SCCII USB Key",
            firmware_version="AisinoChip UDisk Ver0.3",
            default_timeout_ms=default_timeout_ms,
        ),
    )
    win_found = WindowsDriveDiscovery().discover(vid="abcd", pid=None)
    assert len(win_found) == 2
    assert win_found[0].control_device == r"\\.\F:"
    assert win_found[0].rescan_path is None
    assert win_found[1].control_device == r"\\.\E:"

    fake_usb_core = types.SimpleNamespace(
        find=lambda **_kw: [
            types.SimpleNamespace(idVendor=0xABCD, idProduct=0x1000, bus=1, address=4),
            types.SimpleNamespace(idVendor=0xABCD, idProduct=0x1000, bus=2, address=7),
        ]
    )
    monkeypatch.setitem(sys.modules, "usb", types.SimpleNamespace(core=fake_usb_core))
    monkeypatch.setitem(sys.modules, "usb.core", fake_usb_core)
    multi = PyUsbDiscovery().discover(vid="abcd")
    assert [d.control_device for d in multi] == ["usb://abcd:1000:2@1-4", "usb://abcd:1000:2@2-7"]

    broken_usb_core = types.SimpleNamespace(find=lambda **_kw: (_ for _ in ()).throw(RuntimeError("No backend")))
    monkeypatch.setitem(sys.modules, "usb", types.SimpleNamespace(core=broken_usb_core))
    monkeypatch.setitem(sys.modules, "usb.core", broken_usb_core)
    with pytest.raises(TransportError, match="PyUSB device enumeration failed"):
        PyUsbDiscovery().discover(vid="abcd")
