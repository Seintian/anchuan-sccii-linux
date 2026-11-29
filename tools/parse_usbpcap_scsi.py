#!/usr/bin/env python3
"""
Extract USB Mass Storage Bulk-Only Transport (BOT) Command Block Wrappers (CBW)
and Command Status Wrappers (CSW) from raw USBPcap (.pcapng) captures.

Filters out routine SCSI disk I/O (READ(10), WRITE(10), TEST UNIT READY, etc.)
so vendor-specific fingerprint / PrivDisk SCSI commands stand out immediately.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

CBW_SIG = b"USBC"
CSW_SIG = b"USBS"

STANDARD_NOISE_OPCODES = {
    0x00: "TEST UNIT READY",
    0x03: "REQUEST SENSE",
    0x12: "INQUIRY",
    0x1A: "MODE SENSE(6)",
    0x1E: "PREVENT ALLOW MEDIUM REMOVAL",
    0x23: "READ FORMAT CAPACITIES",
    0x25: "READ CAPACITY(10)",
    0x28: "READ(10)",
    0x2A: "WRITE(10)",
    0x35: "SYNCHRONIZE CACHE(10)",
    0x43: "READ TOC/PMA/ATIP",
    0x46: "GET CONFIGURATION",
    0x4A: "GET EVENT STATUS NOTIFICATION",
    0x5A: "MODE SENSE(10)",
}


def scan_cbw_csw(raw: bytes, show_all: bool = False) -> None:
    """Scan a pcapng or raw capture buffer for 31-byte USBC CBW and 13-byte USBS CSW structures."""
    pos = 0
    seen_tags: dict[int, tuple[int, int, bytes]] = {}
    vendor_count = 0

    while True:
        idx_cbw = raw.find(CBW_SIG, pos)
        idx_csw = raw.find(CSW_SIG, pos)
        candidates = [i for i in (idx_cbw, idx_csw) if i != -1]
        if not candidates:
            break
        idx = min(candidates)

        if idx == idx_cbw and idx + 31 <= len(raw):
            sig, tag, xfer_len, flags, lun, cb_len = struct.unpack_from("<4sIIBBB", raw, idx)
            if 1 <= cb_len <= 16 and (flags & 0x7F) == 0 and lun < 16:
                cdb = raw[idx + 15 : idx + 15 + cb_len]
                opcode = cdb[0]
                is_noise = opcode in STANDARD_NOISE_OPCODES
                if show_all or not is_noise:
                    direction = "IN " if (flags & 0x80) else "OUT"
                    label = STANDARD_NOISE_OPCODES.get(opcode, "VENDOR/UNKNOWN")
                    print(
                        f"[CBW @0x{idx:08x}] tag=0x{tag:08x} lun={lun} dir={direction} "
                        f"len={xfer_len:6d} op=0x{opcode:02x} ({label}) cdb={cdb.hex(' ')}"
                    )
                    seen_tags[tag] = (lun, opcode, cdb)
                    if not is_noise:
                        vendor_count += 1
            pos = idx + 4
        elif idx == idx_csw and idx + 13 <= len(raw):
            sig, tag, residue, status = struct.unpack_from("<4sIIB", raw, idx)
            if tag in seen_tags and status <= 2:
                print(f"  [CSW @0x{idx:08x}] tag=0x{tag:08x} status=0x{status:02x} residue={residue}")
                del seen_tags[tag]
            pos = idx + 4
        else:
            pos = idx + 4

    print(f"\nSummary: {vendor_count} non-standard / vendor SCSI CBW command(s) detected.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract vendor SCSI CBW/CSW packets from USBPcap captures.")
    parser.add_argument("capture", type=Path, help="Path to .pcapng or raw USB capture file")
    parser.add_argument("--all", action="store_true", help="Include standard SCSI disk commands (READ/WRITE/INQUIRY)")
    args = parser.parse_args()

    if not args.capture.is_file():
        print(f"File not found: {args.capture}", file=sys.stderr)
        return 1

    scan_cbw_csw(args.capture.read_bytes(), show_all=args.all)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
