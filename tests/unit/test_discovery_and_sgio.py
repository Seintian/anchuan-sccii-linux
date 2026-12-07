"""Unit tests for Linux sysfs discovery and LinuxSgIoTransport EROFS/EPERM handling."""

from __future__ import annotations

import errno
import os
import sys
from pathlib import Path

import pytest

from anchuan_sccii.discovery import discover_linux_devices, resolve_control_device
from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DataDirection
from anchuan_sccii.transport.linux_sgio import LinuxSgIoTransport

_SKIP_WIN_SYSFS = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Linux sysfs paths contain ':' which is illegal on Windows filesystems",
)
_SKIP_WIN_POSIX = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Linux SG_IO requires POSIX fcntl and os.O_ACCMODE",
)


def _build_fake_sysfs(tmp_path: Path, *, with_sg: bool) -> Path:
    sysfs = tmp_path / "sys"
    usb_dev = sysfs / "devices" / "pci0" / "usb1" / "1-4"
    usb_dev.mkdir(parents=True)
    (usb_dev / "idVendor").write_text("abcd\n", encoding="utf-8")
    (usb_dev / "idProduct").write_text("1000\n", encoding="utf-8")

    if with_sg:
        (sysfs / "module" / "sg").mkdir(parents=True)

    scsi_class = sysfs / "class" / "scsi_device"
    scsi_class.mkdir(parents=True)

    luns = [
        ("1:0:0:0", "0", "sdb", "sg0"),
        ("1:0:0:1", "0", "sdc", "sg1"),
        ("1:0:0:2", "5", "sr0", "sg2"),
    ]
    for scsi_id, scsi_type, blk, sg in luns:
        target = usb_dev / "1-4:1.0" / "host1" / "target1:0:0" / scsi_id
        (target / "block" / blk).mkdir(parents=True)
        if with_sg:
            (target / "scsi_generic" / sg).mkdir(parents=True)
        (target / "vendor").write_text("USB     \n", encoding="utf-8")
        (target / "model").write_text("Flash Drive     \n", encoding="utf-8")
        (target / "type").write_text(f"{scsi_type}\n", encoding="utf-8")

        entry = scsi_class / scsi_id
        entry.mkdir()
        os.symlink(target, entry / "device")

    # Add an unrelated device that must be ignored
    other = sysfs / "devices" / "pci0" / "usb1" / "1-5"
    other.mkdir(parents=True)
    (other / "idVendor").write_text("1234\n", encoding="utf-8")
    (other / "idProduct").write_text("5678\n", encoding="utf-8")
    other_lun = other / "host0" / "0:0:0:0"
    (other_lun / "block" / "sda").mkdir(parents=True)
    other_entry = scsi_class / "0:0:0:0"
    other_entry.mkdir()
    os.symlink(other_lun, other_entry / "device")

    return sysfs


@_SKIP_WIN_SYSFS
def test_discover_linux_devices_with_sg(tmp_path: Path) -> None:
    sysfs = _build_fake_sysfs(tmp_path, with_sg=True)
    devices = discover_linux_devices(sysfs_root=sysfs)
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


@_SKIP_WIN_SYSFS
def test_discover_linux_devices_without_sg(tmp_path: Path) -> None:
    sysfs = _build_fake_sysfs(tmp_path, with_sg=False)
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


@_SKIP_WIN_POSIX
def test_linux_sgio_open_erofs_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int]] = []

    def fake_open(path: str, flags: int) -> int:
        calls.append((path, flags))
        if flags & os.O_RDWR:
            raise OSError(errno.EROFS, "Read-only file system")
        return 42

    closed: list[int] = []
    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "close", lambda fd: closed.append(fd))

    transport = LinuxSgIoTransport("/dev/sr0")
    transport.open()
    assert transport.is_open is True
    assert len(calls) == 2
    o_accmode: int = getattr(os, "O_ACCMODE", 0x3)
    assert (calls[1][1] & o_accmode) == os.O_RDONLY
    transport.close()
    assert closed == [42]
    assert transport.is_open is False


@_SKIP_WIN_POSIX
def test_linux_sgio_eperm_actionable_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    monkeypatch.setattr(os, "open", lambda _p, _f: 99)
    monkeypatch.setattr(os, "close", lambda _fd: None)

    def fake_ioctl(_fd: int, _req: int, _hdr: object) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(fcntl, "ioctl", fake_ioctl)

    transport = LinuxSgIoTransport("/dev/sr0")
    transport.open()
    with pytest.raises(TransportError, match="modprobe sg"):
        transport.execute(bytes([0xFC] + [0] * 11), direction=DataDirection.IN, data_in_len=512)
    transport.close()


def test_discovery_dataclass_and_non_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    import platform

    from anchuan_sccii.discovery import AnchuanDeviceInfo, ScsiLunInfo

    # Empty luns -> control_lun and control_device are None
    empty_dev = AnchuanDeviceInfo("1-1", "abcd", "1000", "host0", (), True)
    assert empty_dev.control_lun is None
    assert empty_dev.control_device is None

    # Fallback when LUN 2 / CD-ROM is absent -> picks first LUN
    lun0 = ScsiLunInfo("1:0:0:0", "host1", 0, 0, "public-disk", "USB", "Flash Drive", "/dev/sdb", "/dev/sg0")
    no_cdrom = AnchuanDeviceInfo("1-1", "abcd", "1000", "host1", (lun0,), True)
    assert no_cdrom.control_lun == lun0
    assert no_cdrom.control_device == "/dev/sg0"

    # Non-Linux host with default /sys returns []
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    assert discover_linux_devices() == []


@_SKIP_WIN_SYSFS
def test_linux_sysfs_multi_pid_wildcard(tmp_path: Path) -> None:
    from anchuan_sccii.discovery import discover_devices

    # Multi-PID wildcard (pid=None matches e.g. PID 0x2001 under VID 0xABCD)
    sysfs = _build_fake_sysfs(tmp_path, with_sg=True)
    usb_dev = sysfs / "devices" / "pci0" / "usb1" / "1-4"
    (usb_dev / "idProduct").write_text("2001\n", encoding="utf-8")

    wildcard_found = discover_devices(sysfs_root=sysfs, vid="abcd", pid=None)
    assert len(wildcard_found) == 1
    assert wildcard_found[0].pid == "2001"
    assert discover_devices(sysfs_root=sysfs, vid="abcd", pid="1000") == []
    assert resolve_control_device("auto", sysfs_root=sysfs, vid="abcd", pid=None) == "/dev/sg2"


def test_windows_pyusb_and_macos_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    import platform
    import sys
    import types

    from anchuan_sccii import discovery
    from anchuan_sccii.discovery import PyUsbDiscovery, WindowsDriveDiscovery, discover_devices
    from anchuan_sccii.transport.mock import MockScsiTransport

    # 1. Mocked PyUsbDiscovery
    fake_usb_dev = types.SimpleNamespace(idVendor=0xABCD, idProduct=0x2001, bus=1, address=9)
    fake_usb_core = types.SimpleNamespace(find=lambda **_kw: [fake_usb_dev])
    fake_usb_pkg = types.ModuleType("usb")
    fake_usb_pkg.core = fake_usb_core  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "usb", fake_usb_pkg)
    monkeypatch.setitem(sys.modules, "usb.core", fake_usb_core)

    pyusb_found = discover_devices(vid="abcd", pid=None, transport_mode="usb")
    assert len(pyusb_found) == 1
    assert pyusb_found[0].pid == "2001"
    assert pyusb_found[0].control_device == "usb://abcd:2001:2"
    assert pyusb_found[0].needs_sg_module is False
    assert PyUsbDiscovery().name == "pyusb"

    # 3. Mocked WindowsDriveDiscovery
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(discovery, "_enumerate_windows_removable_drives", lambda: [("E", discovery.DRIVE_CDROM)])
    monkeypatch.setattr(
        discovery,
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

    # 4. macOS fallback message when no device found
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(discovery, "PyUsbDiscovery", lambda: types.SimpleNamespace(discover=lambda **_kw: []))
    with pytest.raises(TransportError, match="pyusb"):
        resolve_control_device("auto")


@_SKIP_WIN_SYSFS
def test_discovery_sysfs_malformed_and_dangling(tmp_path: Path) -> None:
    # Malformed SCSI IDs, dangling symlink, non-integer type, and /sys/class/scsi_generic built-in sg
    sysfs = _build_fake_sysfs(tmp_path, with_sg=False)
    (sysfs / "class" / "scsi_generic").mkdir(parents=True)
    scsi_class = sysfs / "class" / "scsi_device"
    (scsi_class / "malformed").mkdir()
    (scsi_class / "a:b:c:d").mkdir()
    dangling = scsi_class / "9:0:0:0"
    dangling.mkdir()
    os.symlink(tmp_path / "does_not_exist", dangling / "device")
    # Overwrite type on LUN 0 with non-integer
    lun0_target = (scsi_class / "1:0:0:0" / "device").resolve()
    (lun0_target / "type").write_text("not_an_int\n", encoding="utf-8")

    devices = discover_linux_devices(sysfs_root=sysfs)
    assert len(devices) == 1
    assert devices[0].sg_module_loaded is True
    assert devices[0].luns[0].scsi_type == -1


def test_windows_discovery_prioritizes_cdrom_control_lun_and_pyusb_disambiguates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import platform
    import types

    from anchuan_sccii import discovery
    from anchuan_sccii.discovery import PyUsbDiscovery, WindowsDriveDiscovery
    from anchuan_sccii.transport.mock import MockScsiTransport

    # WindowsDriveDiscovery: LUN 0 removable (E:) returned before LUN 2 CD-ROM (F:)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        discovery,
        "_enumerate_windows_removable_drives",
        lambda: [("E", discovery.DRIVE_REMOVABLE), ("F", discovery.DRIVE_CDROM)],
    )
    monkeypatch.setattr(
        discovery,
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

    # PyUsbDiscovery: multiple identical devices get @<bus>-<addr> disambiguation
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

    # Explicit PyUSB discovery surfaces backend/permission failures instead of silently returning []
    broken_usb_core = types.SimpleNamespace(find=lambda **_kw: (_ for _ in ()).throw(RuntimeError("No backend")))
    monkeypatch.setitem(sys.modules, "usb", types.SimpleNamespace(core=broken_usb_core))
    monkeypatch.setitem(sys.modules, "usb.core", broken_usb_core)
    with pytest.raises(TransportError, match="PyUSB device enumeration failed"):
        PyUsbDiscovery().discover(vid="abcd")
