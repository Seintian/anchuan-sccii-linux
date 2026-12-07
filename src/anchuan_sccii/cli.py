"""Command-line interface (`anchuan-ctl`) for Anchuan SCCII USB Key diagnostics and protocol tools."""

from __future__ import annotations

import argparse
import getpass
import json
import math
import platform
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from anchuan_sccii import __version__
from anchuan_sccii.discovery import (
    ANCHUAN_VID,
    discover_devices,
    resolve_control_device,
)
from anchuan_sccii.exceptions import AnchuanError, ProtocolError, ScsiCommandError
from anchuan_sccii.profiles import DEFAULT_REGISTRY
from anchuan_sccii.protocol.auth import (
    AuthStrategy,
    BiometricAuthStrategy,
    CheckInSdAuthStrategy,
    DirectPasswordAuthStrategy,
)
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
from anchuan_sccii.protocol.cdb import build_logout_sd, build_set_password, execute_scsi_command
from anchuan_sccii.protocol.pcap_parser import parse_usbpcap_file
from anchuan_sccii.session import DEFAULT_HANDSHAKE_TIMEOUT_MS, ConnectedDevice, DisconnectedDevice
from anchuan_sccii.transport import DEFAULT_TIMEOUT_MS, MockScsiTransport, ScsiTransport, create_platform_transport

PROTOCOL_SPEC_SUMMARY = {
    "device": "Anchuan SCCII USB Fingerprint Key / PrivDisk (AisinoChip UDisk Ver0.3.9.5_8064_ofilm)",
    "vid": "0xABCD",
    "pid": "0x1000",
    "usb_class": "0x08:0x06:0x50 (Mass Storage / SCSI / BOT)",
    "windows_ioctl": "0x0004D004 / 0x0004D014 (SCSI Pass-Through, DEVICEIO.dll / DiskImage.dll)",
    "linux_ioctl": "0x2285 (SG_IO on /dev/sg*)",
    "default_timeout_s": 45,
    "vendor_opcodes": {
        "0xF7": "SendCosCmd (16-byte CDB, 2-phase OUT->IN COS APDU tunnel, RVA 0x0033c0)",
        "0xF8": (
            "ExecuteCmd / ExecuteCmd_ext (12-byte CDB, 2-byte BE length header; "
            "0x02 DetectFinger, 0x03 VerifyFinger, 0x04 ListFingers, 0x05 UpdateFingerInfo, "
            "0x06 DeleteFinger, 0x07 EnrollStep, 0x08 EnrollCommit, 0x09 WriteUserNote, "
            "0x0A SetModuleConfig, 0x0B GetModuleConfig, 0x0C Reboot, 0x0D/0x0E Image, "
            "0x0F EnrollState, 0xAA VrfAuth, 0xAB GetAuthChallenge, 0xAC WriteAuthBlock, "
            "0xB0 PassThroughCMD, 0xFF GetModuleInfo)"
        ),
        "0xFB": {
            "0x10": "EnableHiddenDisk (RVA 0x001810)",
            "0x13": "SetVerifyMethod / SetVerifyMethod_ex (cdb[2]=0x55, cdb[6]=0x5A password / 0xA5 finger)",
            "0x21": "VerifyPassword (OUT sectors*512 B, RVA 0x0037d0)",
            "0x22": "CheckInSD (OUT sectors*512 B, 3DES(CalcTransKey), RVA 0x001560)",
            "0x23": "SetPassword (OUT sectors*512 B, RVA 0x003580)",
            "0x25": "LogoutSD (RVA 0x002860)",
            "0x26": "GetDataKey (IN sectors*512 B, RVA 0x001fb0)",
            "0x40": "VerifyAdminPassword (OUT sectors*512 B, RVA 0x003770)",
            "0x42": "UnlockDisk (RVA 0x003700)",
            "0x44": "GetSDState (IN 1 B, RVA 0x002730)",
            "0x46": "GetSeedKey (IN sectors*512 B, RVA 0x002780)",
        },
        "0xFC": {
            "0x00": "GetFirmwareVer (IN 512 B, RVA 0x002210)",
            "0x02": "GetDiskLun (IN 1 B, RVA 0x002070)",
            "0x04": "GetSN (IN 16 B, DiskImage.dll RVA 0x004be0)",
            "0x20": "GetDiskInfoTable (IN 512 B, RVA 0x002010)",
        },
    },
}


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
        if secret != confirmed:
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
    uid = _parse_user_id(args.user_id) if args.action in ("delete", "enroll", "rename") else b""

    connected = _connect_from_args(args)
    try:
        handler = _FINGER_HANDLERS[args.action]
        return handler(connected.transport, args, uid)
    finally:
        connected.disconnect()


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
    probe_p.add_argument(
        "device", help=r"Device path (Linux: /dev/sg2 or 'auto', Windows: \\.\E:, PyUSB: usb://abcd:1000:2)"
    )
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
    finger_p.add_argument(
        "device", help=r"Device path (Linux: /dev/sg2 or 'auto', Windows: \\.\E:, PyUSB: usb://abcd:1000:2)"
    )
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
    unlock_p.add_argument(
        "device", help=r"Device path (Linux: /dev/sg2 or 'auto', Windows: \\.\E:, PyUSB: usb://abcd:1000:2)"
    )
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
    setpw_p.add_argument(
        "device", help=r"Device path (Linux: /dev/sg2 or 'auto', Windows: \\.\E:, PyUSB: usb://abcd:1000:2)"
    )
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
    lock_p.add_argument(
        "device", help=r"Device path (Linux: /dev/sg2 or 'auto', Windows: \\.\E:, PyUSB: usb://abcd:1000:2)"
    )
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except AnchuanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"OS Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
