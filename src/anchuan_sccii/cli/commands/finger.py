"""Biometric sensor polling, verification, and slot-management CLI commands."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable

from anchuan_sccii.cli.common import _connect_from_args, _parse_user_id, _validate_poll_args
from anchuan_sccii.protocol.biometric import (
    delete_finger,
    detect_finger,
    enroll_finger_commit,
    enroll_finger_step,
    get_enroll_state,
    get_module_config,
    get_module_info,
    list_fingers,
    update_finger_info,
    verify_auth_status,
    verify_finger,
)
from anchuan_sccii.transport import ScsiTransport


def _finger_auth_status(transport: ScsiTransport, args: argparse.Namespace, _uid: bytes) -> int:
    vrf = verify_auth_status(transport)
    if args.json:
        print(json.dumps({"auth_verified": vrf.ok, "status": f"0x{vrf.status:02x}"}, indent=2))
    else:
        print(f"VrfAuth: {'VERIFIED' if vrf.ok else 'LOCKED'} (0x{vrf.status:02x})")
    return 0


def _finger_enroll_state(transport: ScsiTransport, args: argparse.Namespace, _uid: bytes) -> int:
    state = get_enroll_state(transport)
    if args.json:
        print(
            json.dumps(
                {
                    "has_enrolled_fingers": state.has_enrolled_fingers,
                    "flag": f"0x{state.raw_flag:02x}",
                    "status": f"0x{state.status:02x}",
                },
                indent=2,
            )
        )
    else:
        print(
            f"EnrollState: {'ENROLLED' if state.has_enrolled_fingers else 'NONE'} "
            f"(flag=0x{state.raw_flag:02x}, status=0x{state.status:02x})"
        )
    return 0


def _finger_list(transport: ScsiTransport, args: argparse.Namespace, _uid: bytes) -> int:
    records = list_fingers(transport)
    if args.json:
        print(json.dumps([{"finger_id": r.finger_id, "role": r.role, "name": r.name} for r in records], indent=2))
    else:
        if not records:
            print("No enrolled fingerprints.")
        for r in records:
            print(f"  slot={r.finger_id} role=0x{r.role:02x} name={r.name!r}")
    return 0


def _finger_verify(transport: ScsiTransport, args: argparse.Namespace, _uid: bytes) -> int:
    res = verify_finger(transport)
    if args.json:
        print(
            json.dumps(
                {"matched": res.matched, "user_id_hex": res.user_id.hex(), "status": f"0x{res.status:02x}"},
                indent=2,
            )
        )
    else:
        print(
            f"VerifyFinger: {'MATCH' if res.matched else 'NO_MATCH'} "
            f"(user_id={res.user_id.hex()}, status=0x{res.status:02x})"
        )
    return 0 if res.matched else 1


def _finger_delete(transport: ScsiTransport, args: argparse.Namespace, uid: bytes) -> int:
    resp = delete_finger(transport, uid, args.finger_id)
    if args.json:
        print(json.dumps({"deleted": resp.ok, "finger_id": args.finger_id, "status": f"0x{resp.status:02x}"}, indent=2))
    else:
        print(f"DeleteFinger(slot={args.finger_id}): {'OK' if resp.ok else 'FAILED'} (0x{resp.status:02x})")
    return 0 if resp.ok else 1


def _finger_rename(transport: ScsiTransport, args: argparse.Namespace, uid: bytes) -> int:
    resp = update_finger_info(transport, uid, args.finger_id, args.role, args.name)
    if args.json:
        print(
            json.dumps(
                {
                    "updated": resp.ok,
                    "finger_id": args.finger_id,
                    "role": args.role,
                    "name": args.name,
                    "status": f"0x{resp.status:02x}",
                },
                indent=2,
            )
        )
    else:
        print(
            f"RenameFinger(slot={args.finger_id}, name={args.name!r}): "
            f"{'OK' if resp.ok else 'FAILED'} (0x{resp.status:02x})"
        )
    return 0 if resp.ok else 1


def _finger_info(transport: ScsiTransport, args: argparse.Namespace, _uid: bytes) -> int:
    info_resp = get_module_info(transport)
    cfg = get_module_config(transport)
    info_text = info_resp.payload.rstrip(b"\x00").decode("ascii", errors="replace")
    if args.json:
        print(
            json.dumps(
                {
                    "module_info": info_text,
                    "module_info_hex": info_resp.payload.hex(),
                    "config_status": f"0x{cfg.status:02x}",
                    "field1_hex": cfg.field1_16b.hex(),
                    "field2_hex": cfg.field2_8b.hex(),
                    "field3_hex": cfg.field3_8b.hex(),
                    "field4_hex": cfg.field4_32b.hex(),
                },
                indent=2,
            )
        )
    else:
        print(f"ModuleInfo : {info_text or info_resp.payload.hex()} (status=0x{info_resp.status:02x})")
        print(
            f"ModuleCfg  : f1={cfg.field1_16b.hex()} f2={cfg.field2_8b.hex()} "
            f"f3={cfg.field3_8b.hex()} (status=0x{cfg.status:02x})"
        )
    return 0


def _finger_enroll(transport: ScsiTransport, args: argparse.Namespace, uid: bytes) -> int:
    steps_ok: list[dict[str, object]] = []
    for step in range(1, 7):
        if args.poll:
            detected = False
            for attempt in range(args.max_polls):
                if detect_finger(transport).finger_present:
                    detected = True
                    break
                if attempt + 1 < args.max_polls:
                    time.sleep(args.interval)
            if not detected:
                if args.json:
                    print(
                        json.dumps(
                            {
                                "enrolled": False,
                                "finger_id": args.finger_id,
                                "role": args.role,
                                "name": args.name,
                                "failed_step": step,
                                "error": f"Timed out waiting for finger on enrollment press {step}/6.",
                                "steps": steps_ok,
                            },
                            indent=2,
                        )
                    )
                else:
                    print(f"Error: Timed out waiting for finger on enrollment press {step}/6.", file=sys.stderr)
                return 1
        step_resp = enroll_finger_step(transport, uid, step)
        steps_ok.append({"step": step, "ok": step_resp.ok, "status": f"0x{step_resp.status:02x}"})
        if not args.json:
            print(f"[step {step}/6] EnrollStep: {'OK' if step_resp.ok else 'FAILED'} (0x{step_resp.status:02x})")
        if not step_resp.ok:
            if args.json:
                print(
                    json.dumps(
                        {
                            "enrolled": False,
                            "finger_id": args.finger_id,
                            "role": args.role,
                            "name": args.name,
                            "failed_step": step,
                            "steps": steps_ok,
                        },
                        indent=2,
                    )
                )
            return 1
    commit_resp = enroll_finger_commit(transport, uid, args.finger_id, args.role, args.name)
    if args.json:
        print(
            json.dumps(
                {
                    "enrolled": commit_resp.ok,
                    "finger_id": args.finger_id,
                    "role": args.role,
                    "name": args.name,
                    "commit_status": f"0x{commit_resp.status:02x}",
                    "steps": steps_ok,
                },
                indent=2,
            )
        )
    else:
        print(
            f"EnrollCommit(slot={args.finger_id}, name={args.name!r}): "
            f"{'OK' if commit_resp.ok else 'FAILED'} (0x{commit_resp.status:02x})"
        )
    return 0 if commit_resp.ok else 1


def _finger_detect(transport: ScsiTransport, args: argparse.Namespace, _uid: bytes) -> int:
    polls = args.max_polls if args.poll else 1
    for i in range(polls):
        fp = detect_finger(transport)
        if args.json:
            print(json.dumps({"poll": i + 1, "finger_present": fp.finger_present, "status": f"0x{fp.status:02x}"}))
        else:
            print(f"[poll {i + 1}] Finger: {'PRESENT' if fp.finger_present else 'NONE'} (status=0x{fp.status:02x})")
        if fp.finger_present and args.poll:
            return 0
        if i + 1 < polls:
            time.sleep(args.interval)
    return 1 if args.poll else 0


_FINGER_HANDLERS: dict[str, Callable[[ScsiTransport, argparse.Namespace, bytes], int]] = {
    "auth-status": _finger_auth_status,
    "enroll-state": _finger_enroll_state,
    "list": _finger_list,
    "verify": _finger_verify,
    "delete": _finger_delete,
    "rename": _finger_rename,
    "info": _finger_info,
    "enroll": _finger_enroll,
    "detect": _finger_detect,
}


def _cmd_finger(args: argparse.Namespace) -> int:
    _validate_poll_args(args)
    uid = _parse_user_id(args.user_id)
    connected = _connect_from_args(args)
    transport = connected.transport
    try:
        return _FINGER_HANDLERS[args.action](transport, args, uid)
    finally:
        connected.disconnect()
