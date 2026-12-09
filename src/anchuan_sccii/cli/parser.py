"""Declarative `argparse` CLI parser builder for `anchuan-ctl`."""

from __future__ import annotations

import argparse
from pathlib import Path

from anchuan_sccii import __version__
from anchuan_sccii.cli.commands.capture import _cmd_parse_capture
from anchuan_sccii.cli.commands.device import _cmd_discover, _cmd_probe, _cmd_spec
from anchuan_sccii.cli.commands.finger import _cmd_finger
from anchuan_sccii.cli.commands.security import _cmd_lock, _cmd_set_password, _cmd_unlock
from anchuan_sccii.discovery import ANCHUAN_VID
from anchuan_sccii.transport import DEFAULT_TIMEOUT_MS

_DEVICE_HELP = r"Device path (Linux: /dev/sg2 or 'auto', Windows: \\.\E:, PyUSB: usb://abcd:1000:2)"


def _add_discovery_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--vid",
        default=ANCHUAN_VID,
        help="USB Vendor ID in hex for auto-discovery (default: abcd).",
    )
    parser.add_argument(
        "--pid",
        default=None,
        help="Optional USB Product ID in hex for auto-discovery (default: match any PID under --vid).",
    )
    parser.add_argument(
        "--transport",
        choices=["auto", "native", "usb"],
        default="auto",
        help="Transport backend: auto (native with PyUSB fallback), native (SG_IO/SPTD), or usb (PyUSB BOT).",
    )


def _add_timeout_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_MS / 1000.0,
        help="SCSI command timeout in seconds (> 0, default: 45.0).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anchuan-ctl",
        description="Anchuan SCCII USB Fingerprint Key / PrivDisk userspace driver & RE CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    discover_p = subparsers.add_parser("discover", help="Discover attached Anchuan / AisinoChip USB Keys.")
    _add_discovery_options(discover_p)
    discover_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    discover_p.set_defaults(func=_cmd_discover)

    probe_p = subparsers.add_parser("probe", help="Read-only INQUIRY + firmware/SN/finger/auth probe.")
    probe_p.add_argument("device", help=_DEVICE_HELP)
    _add_discovery_options(probe_p)
    _add_timeout_option(probe_p)
    probe_p.add_argument("--mock", action="store_true", help="Use in-memory MockScsiTransport for offline testing.")
    probe_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    probe_p.set_defaults(func=_cmd_probe)

    finger_p = subparsers.add_parser("finger", help="Biometric sensor polling, verification, and slot management.")
    finger_p.add_argument(
        "action",
        choices=["detect", "auth-status", "verify", "list", "enroll-state", "delete", "rename", "enroll", "info"],
        help="Biometric action to run.",
    )
    finger_p.add_argument("device", help=_DEVICE_HELP)
    _add_discovery_options(finger_p)
    _add_timeout_option(finger_p)
    finger_p.add_argument("--mock", action="store_true", help="Use in-memory MockScsiTransport.")
    finger_p.add_argument("--poll", action="store_true", help="Poll until finger is detected or max-polls reached.")
    finger_p.add_argument("--max-polls", type=int, default=20, help="Maximum poll attempts when --poll is set.")
    finger_p.add_argument("--interval", type=float, default=0.25, help="Seconds between polls.")
    finger_p.add_argument(
        "--user-id", default="00000000", help="4-byte hex user_id for enroll/delete/rename (default: 00000000)."
    )
    finger_p.add_argument(
        "--finger-id", type=int, default=0, help="Fingerprint slot ID (0..9) for enroll/delete/rename."
    )
    finger_p.add_argument("--role", type=int, default=0, help="Role byte for enroll/rename (0=user, 1=admin).")
    finger_p.add_argument("--name", default="finger", help="Label (up to 16 UTF-8 bytes) for enroll/rename.")
    finger_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    finger_p.set_defaults(func=_cmd_finger)

    unlock_p = subparsers.add_parser("unlock", help="Authenticate and unlock PrivDisk (LUN 1).")
    unlock_p.add_argument("device", help=_DEVICE_HELP)
    _add_discovery_options(unlock_p)
    _add_timeout_option(unlock_p)
    unlock_p.add_argument(
        "--method",
        choices=["checkin", "password", "finger"],
        default="checkin",
        help="Auth strategy: checkin (3DES CalcTransKey + CheckInSD), password (direct 0xFB 0x21), or finger.",
    )
    unlock_p.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin (1 line) instead of interactive hidden prompt (CWE-214 safe).",
    )
    unlock_p.add_argument("--admin", action="store_true", help="Use VerifyAdminPassword (0xFB 0x40).")
    unlock_p.add_argument("--poll", action="store_true", help="Poll for finger presence when --method finger.")
    unlock_p.add_argument("--max-polls", type=int, default=20, help="Maximum poll attempts when --poll is set.")
    unlock_p.add_argument("--interval", type=float, default=0.25, help="Seconds between polls.")
    unlock_p.add_argument("--mock", action="store_true", help="Use in-memory MockScsiTransport.")
    unlock_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    unlock_p.set_defaults(func=_cmd_unlock)

    setpw_p = subparsers.add_parser("set-password", help="Update the device password via SetPassword (0xFB 0x23).")
    setpw_p.add_argument("device", help=_DEVICE_HELP)
    _add_discovery_options(setpw_p)
    _add_timeout_option(setpw_p)
    setpw_p.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read new password from stdin (1 line) instead of interactive hidden prompt.",
    )
    setpw_p.add_argument("--mock", action="store_true", help="Use in-memory MockScsiTransport.")
    setpw_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    setpw_p.set_defaults(func=_cmd_set_password)

    lock_p = subparsers.add_parser("lock", help="Lock PrivDisk via LogoutSD (0xFB 0x25).")
    lock_p.add_argument("device", help=_DEVICE_HELP)
    _add_discovery_options(lock_p)
    _add_timeout_option(lock_p)
    lock_p.add_argument("--mock", action="store_true", help="Use in-memory MockScsiTransport.")
    lock_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    lock_p.set_defaults(func=_cmd_lock)

    parse_p = subparsers.add_parser("parse-capture", help="Decode USBPcap (.pcapng) CBW/CSW SCSI transactions.")
    parse_p.add_argument("capture", type=Path, help="Path to .pcapng or raw USB capture file.")
    parse_p.add_argument("--all", action="store_true", help="Include standard SCSI disk commands.")
    parse_p.add_argument("--json", action="store_true", help="Emit JSON array of transactions.")
    parse_p.set_defaults(func=_cmd_parse_capture)

    spec_p = subparsers.add_parser("spec", help="Print recovered hardware & SCSI protocol specification summary.")
    spec_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    spec_p.set_defaults(func=_cmd_spec)

    return parser
