"""Authentication, password management, and PrivDisk lock/unlock CLI commands."""

from __future__ import annotations

import argparse
import json
import platform
import sys

from anchuan_sccii.cli.common import _connect_from_args, _read_secret, _validate_poll_args
from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.auth import (
    AuthStrategy,
    BiometricAuthStrategy,
    CheckInSdAuthStrategy,
    DirectPasswordAuthStrategy,
)
from anchuan_sccii.protocol.cdb import build_logout_sd, build_set_password, execute_scsi_command


def _cmd_unlock(args: argparse.Namespace) -> int:
    _validate_poll_args(args)
    method = args.method
    if args.admin and method == "finger":
        raise ProtocolError("--admin cannot be combined with --method finger.")
    if args.admin and method == "checkin":
        method = "password"

    pw_bytes: bytes | None = None
    if method != "finger":
        pw_bytes = _read_secret(from_stdin=args.password_stdin, prompt="Device password: ")

    connected = _connect_from_args(args)
    transport = connected.transport
    try:
        strategy: AuthStrategy
        if method == "finger":
            strategy = BiometricAuthStrategy(poll=args.poll, max_polls=args.max_polls, interval_s=args.interval)
        elif method == "password":
            assert pw_bytes is not None
            strategy = DirectPasswordAuthStrategy(password=pw_bytes, is_admin=args.admin)
        else:
            assert pw_bytes is not None
            strategy = CheckInSdAuthStrategy(password=pw_bytes, profile=connected.profile)

        auth = connected.authenticate(strategy)
        unlocked = auth.unlock_privdisk()
        unlocked.force_disconnect()
        if args.json:
            print(
                json.dumps(
                    {
                        "unlocked": True,
                        "device": transport.device_path,
                        "method": strategy.name,
                    },
                    indent=2,
                )
            )
        else:
            print(f"PrivDisk unlocked on {transport.device_path} via {strategy.name}.")
            if platform.system() == "Linux" and not args.mock:
                print(
                    "Tip: If LUN 1 does not auto-mount, run: "
                    "for h in /sys/class/scsi_host/host*/scan; do echo '- - -' | sudo tee $h; done"
                )
        return 0
    except Exception:
        if transport.is_open:
            transport.close()
        raise


def _cmd_set_password(args: argparse.Namespace) -> int:
    new_pw = _read_secret(from_stdin=args.password_stdin, prompt="New device password: ", confirm=True)
    connected = _connect_from_args(args)
    transport = connected.transport
    try:
        execute_scsi_command(transport, build_set_password(new_pw))
        if args.json:
            print(json.dumps({"password_updated": True, "device": transport.device_path}, indent=2))
        else:
            print(f"Device password updated on {transport.device_path}.")
        return 0
    finally:
        connected.disconnect()


def _cmd_lock(args: argparse.Namespace) -> int:
    connected = _connect_from_args(args)
    transport = connected.transport
    try:
        cmd = build_logout_sd()
        resp = transport.execute(cmd.cdb, direction=cmd.direction)
        if args.json:
            print(
                json.dumps(
                    {
                        "locked": resp.ok,
                        "device": transport.device_path,
                        "status": f"0x{resp.status:02x}",
                    },
                    indent=2,
                )
            )
            return 0 if resp.ok else 1
        if not resp.ok:
            print(f"Error: LogoutSD failed (status=0x{resp.status:02x})", file=sys.stderr)
            return 1
        print(f"PrivDisk locked (LogoutSD sent) on {transport.device_path}.")
        return 0
    finally:
        connected.disconnect()
