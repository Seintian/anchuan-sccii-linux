"""USBPcap capture decoding CLI command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from anchuan_sccii.protocol.pcap_parser import parse_usbpcap_file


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
