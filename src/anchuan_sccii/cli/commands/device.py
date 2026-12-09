"""Device discovery, read-only probing, and protocol specification CLI commands."""

from __future__ import annotations

import argparse
import json

from anchuan_sccii import __version__
from anchuan_sccii.cli.common import _connect_from_args, _parse_usb_hex_id
from anchuan_sccii.cli.spec import PROTOCOL_SPEC_SUMMARY
from anchuan_sccii.discovery import discover_devices
from anchuan_sccii.exceptions import ScsiCommandError
from anchuan_sccii.profiles import DEFAULT_REGISTRY
from anchuan_sccii.protocol.biometric import detect_finger, verify_auth_status


def _cmd_discover(args: argparse.Namespace) -> int:
    vid = _parse_usb_hex_id(args.vid, flag_name="--vid")
    pid = _parse_usb_hex_id(args.pid, flag_name="--pid") if args.pid is not None else None
    devices = discover_devices(vid=vid, pid=pid, transport_mode=args.transport)
    if args.json:
        print(json.dumps([d.to_dict() for d in devices], indent=2))
        return 0 if devices else 1

    if not devices:
        pid_desc = f"PID 0x{pid.upper()}" if pid is not None else "any PID"
        print(f"No Anchuan SCCII USB Key (VID 0x{vid.upper()}, {pid_desc}) found via {args.transport} discovery.")
        return 1

    for idx, dev in enumerate(devices, start=1):
        print(f"Device #{idx}: USB {dev.usb_bus_id} (VID 0x{dev.vid.upper()}, PID 0x{dev.pid.upper()})")
        rescan_desc = f" (rescan: {dev.rescan_path})" if dev.rescan_path else ""
        print(f"  SCSI Host      : {dev.scsi_host}{rescan_desc}")
        print(f"  SG Driver      : {'LOADED' if dev.sg_module_loaded else 'NOT LOADED'}")
        print(f"  Control Device : {dev.control_device or 'N/A'}")
        for lun in dev.luns:
            print(
                f"    LUN {lun.lun} [{lun.role:13s}] scsi={lun.scsi_id} "
                f"block={lun.block_device or '-':10s} sg={lun.sg_device or '-'}"
            )
        if dev.needs_sg_module:
            print(
                "  Action Needed  : Load the 'sg' kernel module and install udev rules for non-root access:\n"
                "                   sudo modprobe sg\n"
                "                   echo sg | sudo tee /etc/modules-load.d/sg.conf\n"
                "                   sudo cp udev/70-anchuan-sccii.rules /etc/udev/rules.d/ && "
                "sudo udevadm control --reload-rules && sudo udevadm trigger"
            )
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    connected = _connect_from_args(args)
    transport = connected.transport
    try:
        fw = connected.get_firmware_version()
        profile = DEFAULT_REGISTRY.match(
            vid=int(_parse_usb_hex_id(args.vid, flag_name="--vid"), 16),
            pid=int(_parse_usb_hex_id(args.pid, flag_name="--pid"), 16) if args.pid is not None else None,
            firmware=fw.version,
            inquiry_vendor=connected.inquiry.vendor,
        )
        lun = connected.get_disk_lun()
        sd_state_hex: str | None = None
        privdisk_unlocked: bool | None = None
        try:
            sd_state = connected.get_sd_state()
            sd_state_hex = f"0x{sd_state.raw_byte:02x}"
            privdisk_unlocked = sd_state.is_unlocked
        except ScsiCommandError:
            pass
        try:
            sn_hex = connected.get_serial_number().hex()
        except ScsiCommandError:
            sn_hex = ""
        fp = detect_finger(transport)
        vrf = verify_auth_status(transport)
        result = {
            "device": transport.device_path,
            "profile": profile.profile_id,
            "vendor": connected.inquiry.vendor,
            "product": connected.inquiry.product,
            "revision": connected.inquiry.revision,
            "pdt": f"0x{connected.inquiry.peripheral_device_type:02x}",
            "removable": connected.inquiry.removable,
            "firmware_version": fw.version,
            "lun": lun,
            "serial_hex": sn_hex,
            "sd_state": sd_state_hex,
            "privdisk_unlocked": privdisk_unlocked,
            "finger_present": fp.finger_present,
            "auth_verified": vrf.ok,
            "vrf_status_byte": f"0x{vrf.status:02x}",
        }
    finally:
        connected.disconnect()

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Device    : {result['device']}")
        print(f"Profile   : {result['profile']}")
        print(f"INQUIRY   : {result['vendor']} / {result['product']} (Rev {result['revision']}, PDT {result['pdt']})")
        print(f"Firmware  : {result['firmware_version']}")
        print(f"LUN       : {result['lun']}")
        print(f"Serial    : {result['serial_hex']}")
        if privdisk_unlocked is None:
            print("SDState   : UNSUPPORTED")
        else:
            print(f"SDState   : {'UNLOCKED' if privdisk_unlocked else 'LOCKED'} ({sd_state_hex})")
        print(f"Finger    : {'PRESENT' if result['finger_present'] else 'NONE'}")
        print(f"VrfAuth   : {'VERIFIED' if result['auth_verified'] else 'LOCKED'} ({result['vrf_status_byte']})")
    return 0


def _cmd_spec(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps(PROTOCOL_SPEC_SUMMARY, indent=2))
        return 0

    print(f"=== {PROTOCOL_SPEC_SUMMARY['device']} (anchuan-ctl v{__version__}) ===")
    print(f"VID:PID        : {PROTOCOL_SPEC_SUMMARY['vid']}:{PROTOCOL_SPEC_SUMMARY['pid']}")
    print(f"USB Interface  : {PROTOCOL_SPEC_SUMMARY['usb_class']}")
    print(f"Windows IOCTL  : {PROTOCOL_SPEC_SUMMARY['windows_ioctl']}")
    print(f"Linux IOCTL    : {PROTOCOL_SPEC_SUMMARY['linux_ioctl']}")
    print(f"Default Timeout: {PROTOCOL_SPEC_SUMMARY['default_timeout_s']}s")
    print("\nRecovered Vendor SCSI Opcodes (CmdDll.dll & DiskImage.dll):")
    vendor_ops = PROTOCOL_SPEC_SUMMARY["vendor_opcodes"]
    assert isinstance(vendor_ops, dict)
    for op, desc in vendor_ops.items():
        if isinstance(desc, dict):
            print(f"  {op}:")
            for sub, sdesc in desc.items():
                print(f"    {op} {sub} -> {sdesc}")
        else:
            print(f"  {op} -> {desc}")
    return 0
