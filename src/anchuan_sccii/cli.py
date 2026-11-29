"""Command-line interface (`anchuan-ctl`) for Anchuan SCCII USB Key diagnostics and protocol tools."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from anchuan_sccii import __version__
from anchuan_sccii.exceptions import AnchuanError
from anchuan_sccii.protocol.pcap_parser import parse_usbpcap_file
from anchuan_sccii.session import DisconnectedDevice
from anchuan_sccii.transport import MockScsiTransport, ScsiTransport, create_platform_transport

PROTOCOL_SPEC_SUMMARY = {
    "device": "Anchuan SCCII USB Fingerprint Key / PrivDisk",
    "vid": "0xABCD",
    "pid": "0x1000",
    "usb_class": "0x08:0x06:0x50 (Mass Storage / SCSI / BOT)",
    "windows_ioctl": "0x0004D004 (IOCTL_SCSI_PASS_THROUGH, DEVICEIO.dll::sub_1720)",
    "linux_ioctl": "0x2285 (SG_IO on /dev/sg*)",
    "default_timeout_s": 45,
    "vendor_opcodes": {
        "0xF7": "SendCosCmd (16-byte CDB, 2-phase OUT->IN COS APDU tunnel, RVA 0x0033c0)",
        "0xF8": "ExecuteCmd (12-byte CDB, 2-phase OUT->512B IN tunnel, RVA 0x001a80)",
        "0xFB": {
            "0x10": "EnableHiddenDisk (RVA 0x001810)",
            "0x13": "SetVerifyMethod / SetVerifyMethod_ex (cdb[2]=0x55, cdb[6]=mode)",
            "0x21": "VerifyPassword (OUT sectors*512 B, RVA 0x0037d0)",
            "0x22": "CheckInSD (OUT sectors*512 B, RVA 0x001560)",
            "0x25": "LogoutSD (RVA 0x002860)",
            "0x40": "VerifyAdminPassword (OUT sectors*512 B, RVA 0x003770)",
            "0x42": "UnlockDisk (RVA 0x003700)",
            "0x44": "GetSDState (IN 1 B, RVA 0x002730)",
        },
        "0xFC": {
            "0x00": "GetFirmwareVer (IN 512 B, RVA 0x002210)",
            "0x02": "GetDiskLun (IN 1 B, RVA 0x002070)",
            "0x20": "GetDiskInfoTable (IN 512 B, RVA 0x002010)",
        },
    },
}


def _cmd_probe(args: argparse.Namespace) -> int:
    transport: ScsiTransport
    if args.mock:
        transport = MockScsiTransport(device_path=args.device)
    else:
        transport = create_platform_transport(args.device)

    connected = DisconnectedDevice().connect(transport)
    try:
        fw = connected.get_firmware_version()
        sd_state = connected.get_sd_state()
        lun = connected.get_disk_lun()
        result = {
            "device": args.device,
            "vendor": connected.inquiry.vendor,
            "product": connected.inquiry.product,
            "revision": connected.inquiry.revision,
            "pdt": f"0x{connected.inquiry.peripheral_device_type:02x}",
            "removable": connected.inquiry.removable,
            "firmware_version": fw.version,
            "lun": lun,
            "privdisk_unlocked": sd_state.is_unlocked,
            "sd_state_byte": f"0x{sd_state.raw_byte:02x}",
        }
    finally:
        connected.disconnect()

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Device    : {result['device']}")
        print(f"INQUIRY   : {result['vendor']} / {result['product']} (Rev {result['revision']}, PDT {result['pdt']})")
        print(f"Firmware  : {result['firmware_version']}")
        print(f"LUN       : {result['lun']}")
        print(f"PrivDisk  : {'UNLOCKED' if result['privdisk_unlocked'] else 'LOCKED'} ({result['sd_state_byte']})")
    return 0


def _cmd_parse_capture(args: argparse.Namespace) -> int:
    capture_path: Path = args.capture
    if not capture_path.is_file():
        print(f"Error: capture file not found: {capture_path}", file=sys.stderr)
        return 1

    transactions = parse_usbpcap_file(capture_path, include_standard=args.all)
    if args.json:
        print(json.dumps([tx.to_dict() for tx in transactions], indent=2))
        return 0

    vendor_count = 0
    for tx in transactions:
        if tx.is_vendor:
            vendor_count += 1
        print(
            f"[CBW @0x{tx.cbw_offset:08x}] tag=0x{tx.tag:08x} lun={tx.lun} dir={tx.direction:3s} "
            f"len={tx.transfer_length:6d} op=0x{tx.opcode:02x} ({tx.label}) cdb={tx.cdb.hex(' ')}"
        )
        if tx.csw_offset is not None and tx.csw_status is not None:
            print(
                f"  [CSW @0x{tx.csw_offset:08x}] tag=0x{tx.tag:08x} "
                f"status=0x{tx.csw_status:02x} residue={tx.csw_residue}"
            )

    print(f"\nSummary: {len(transactions)} transaction(s) shown ({vendor_count} vendor SCSI command(s)).")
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
    print("\nRecovered Vendor SCSI Opcodes (CmdDll.dll):")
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anchuan-ctl",
        description="Anchuan SCCII USB Fingerprint Key / PrivDisk userspace driver & RE CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    probe_p = subparsers.add_parser("probe", help="Read-only INQUIRY + firmware/SD state probe.")
    probe_p.add_argument("device", help=r"Device path (Linux: /dev/sg2, Windows: \\.\E:)")
    probe_p.add_argument("--mock", action="store_true", help="Use in-memory MockScsiTransport for offline testing.")
    probe_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    probe_p.set_defaults(func=_cmd_probe)

    parse_p = subparsers.add_parser("parse-capture", help="Decode USBPcap (.pcapng) CBW/CSW SCSI transactions.")
    parse_p.add_argument("capture", type=Path, help="Path to .pcapng or raw USB capture file.")
    parse_p.add_argument("--all", action="store_true", help="Include standard SCSI disk commands.")
    parse_p.add_argument("--json", action="store_true", help="Emit JSON array of transactions.")
    parse_p.set_defaults(func=_cmd_parse_capture)

    spec_p = subparsers.add_parser("spec", help="Print recovered hardware & SCSI protocol specification summary.")
    spec_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    spec_p.set_defaults(func=_cmd_spec)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except AnchuanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
