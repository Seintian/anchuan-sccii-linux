"""Shared CLI validators, secret input, and transport/session connection factories."""

from __future__ import annotations

import argparse
import getpass
import math
import sys

from anchuan_sccii.discovery import ANCHUAN_VID, resolve_control_device
from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.security import constant_time_equals
from anchuan_sccii.session import DEFAULT_HANDSHAKE_TIMEOUT_MS, ConnectedDevice, DisconnectedDevice
from anchuan_sccii.transport import DEFAULT_TIMEOUT_MS, MockScsiTransport, ScsiTransport, create_platform_transport


def _parse_usb_hex_id(value: str, *, flag_name: str) -> str:
    cleaned = value.strip().lower().removeprefix("0x")
    try:
        parsed = int(cleaned, 16)
    except ValueError as exc:
        raise ProtocolError(f"Invalid {flag_name} hex value {value!r}: expected 1..4 hex digits.") from exc
    if not (0 <= parsed <= 0xFFFF):
        raise ProtocolError(f"{flag_name} out of range (0x0000..0xFFFF): {value!r}.")
    return f"{parsed:04x}"


def _parse_timeout_ms(timeout_s: float) -> int:
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ProtocolError(f"--timeout must be a finite number > 0 seconds, got {timeout_s}.")
    return max(1, round(timeout_s * 1000))


def _read_secret(*, from_stdin: bool, prompt: str, confirm: bool = False) -> bytes:
    """Read a password securely from stdin (CWE-214 safe) or interactive hidden prompt."""
    if from_stdin:
        line = sys.stdin.readline()
        secret = line.rstrip("\r\n")
        if not secret:
            raise ProtocolError("Password read from stdin must not be empty.")
        return secret.encode("utf-8")

    secret = getpass.getpass(prompt)
    if not secret:
        raise ProtocolError("Password must not be empty.")
    if confirm:
        confirmed = getpass.getpass("Confirm password: ")
        if not constant_time_equals(secret, confirmed):
            raise ProtocolError("Passwords do not match.")
    return secret.encode("utf-8")


def _open_transport(
    device: str,
    *,
    mock: bool,
    vid: str = ANCHUAN_VID,
    pid: str | None = None,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    transport_mode: str = "auto",
) -> ScsiTransport:
    if mock:
        return MockScsiTransport(device_path=device, default_timeout_ms=timeout_ms)
    resolved = resolve_control_device(device, vid=vid, pid=pid, transport_mode=transport_mode)
    return create_platform_transport(resolved, timeout_ms=timeout_ms, transport_mode=transport_mode)


def _parse_user_id(raw_hex: str) -> bytes:
    cleaned = raw_hex.strip()
    try:
        uid = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ProtocolError(f"Invalid --user-id hex string {raw_hex!r}: expected 8 hex characters (4 bytes).") from exc
    if len(uid) != 4:
        raise ProtocolError(f"Invalid --user-id {raw_hex!r}: expected 4 bytes (8 hex characters), got {len(uid)}.")
    return uid


def _validate_poll_args(args: argparse.Namespace) -> None:
    if args.max_polls < 1:
        raise ProtocolError(f"--max-polls must be >= 1, got {args.max_polls}.")
    if not math.isfinite(args.interval) or args.interval < 0:
        raise ProtocolError(f"--interval must be a finite number >= 0, got {args.interval}.")


def _open_transport_from_args(args: argparse.Namespace) -> tuple[ScsiTransport, int]:
    vid = _parse_usb_hex_id(args.vid, flag_name="--vid")
    pid = _parse_usb_hex_id(args.pid, flag_name="--pid") if args.pid is not None else None
    timeout_ms = _parse_timeout_ms(args.timeout)
    handshake_ms = min(DEFAULT_HANDSHAKE_TIMEOUT_MS, timeout_ms)
    transport = _open_transport(
        args.device,
        mock=args.mock,
        vid=vid,
        pid=pid,
        timeout_ms=timeout_ms,
        transport_mode=args.transport,
    )
    return (transport, handshake_ms)


def _connect_from_args(args: argparse.Namespace) -> ConnectedDevice:
    vid = int(_parse_usb_hex_id(args.vid, flag_name="--vid"), 16)
    pid = int(_parse_usb_hex_id(args.pid, flag_name="--pid"), 16) if args.pid is not None else None
    transport, handshake_ms = _open_transport_from_args(args)
    return DisconnectedDevice().connect(transport, handshake_timeout_ms=handshake_ms, vid=vid, pid=pid)
