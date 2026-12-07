# `anchuan-ctl` — Comprehensive Command-Line Interface Reference

This document provides the complete operational specification for the `anchuan-ctl` userspace utility (package `anchuan-sccii-linux`, version `0.2.0`). All subcommands, flags, default values, exit codes, and underlying SCSI Command Descriptor Block (CDB) exchanges are documented directly from [src/anchuan_sccii/cli.py](../src/anchuan_sccii/cli.py). For system architecture, design patterns, platform requirements, and hardware quirks, consult [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Global Synopsis & Conventions

```text
anchuan-ctl [--version] <command> [arguments...]
```

| Global Option | Description |
|---|---|
| `-h`, `--help` | Display usage information for the root utility or a specific subcommand and exit with status `0`. |
| `--version` | Emit the installed `anchuan-ctl` version string and exit with status `0`. |

### 1.1 Device Targeting, Multi-PID Matching & Transport Selection

Subcommands that communicate with hardware accept a positional `device` operand alongside optional targeting and transport controls:

- **`auto`** *(Cross-Platform)*: Invokes the platform `DiscoveryStrategy` (`discover_devices`) to locate an attached Aisino / Anchuan USB Key matching `--vid` (default `abcd`) and optional `--pid` (default `None`, matching **any PID** under the manufacturer VID).
  - **Linux (`LinuxSysfsDiscovery`)**: Selects the control Logical Unit Number (`LUN 2`, virtual CD-ROM), preferring `/dev/sgX` and falling back to `/dev/srX` if the `sg` kernel module is absent.
  - **Windows (`WindowsDriveDiscovery`)**: Enumerates removable/CD-ROM logical drives via Win32 `GetLogicalDriveStringsW` / `GetDriveTypeW` and probes `INQUIRY` / `GetFirmwareVer`.
  - **macOS / Universal USB (`PyUsbDiscovery`)**: When `--transport usb` is selected (or on macOS when `pyusb` is installed via `uv sync --extra usb`), enumerates matching USB devices and returns a `usb://<vid>:<pid>:<lun>` target (appending `@<bus>-<addr>` automatically when multiple devices are attached).
- **Explicit OS Path or USB URI**:
  - Linux native: `/dev/sgX` (recommended for unprivileged vendor SCSI pass-through) or `/dev/srX` (requires `CAP_SYS_RAWIO`).
  - Windows native: `\\.\E:` (drive letter assigned to LUN 2) or `\\.\PHYSICALDRIVE<n>`.
  - Cross-platform `libusb` BOT URI: `usb://<vid>:<pid>[:<lun>][@<bus>-<addr>]` (e.g., `usb://abcd:1000:2` or `usb://abcd:1000:2@1-5`, default LUN `2`; requires `uv sync --extra usb`).
- **`--mock`**: Bypasses OS device nodes and instantiates the deterministic in-memory `MockScsiTransport` for offline testing and continuous integration.

#### Shared Hardware Subcommand Options (`probe`, `finger`, `unlock`, `set-password`, `lock`)

| Option | Kind / Default | Valid Values | Description |
|---|---|---|---|
| `--vid HEX` | `str` (`"abcd"`) | 4-digit hex USB Vendor ID (optional `0x` prefix) | Manufacturer Vendor ID filter used when resolving `auto` or running `discover`. |
| `--pid HEX` | `str` (`None`) | 4-digit hex USB Product ID (optional `0x` prefix) | Optional Product ID filter. When omitted (`None`), matches **all PIDs** under `--vid` (manufacturer-wide matching via `AISINO_FAMILY_GENERIC`). |
| `--transport MODE` | `str` (`"auto"`) | `auto` \| `native` \| `usb` | Transport backend selection: `auto` prefers OS native SCSI pass-through (`SG_IO` / `SPTD`) and falls back to `PyUsbBotTransport` where appropriate; `native` forces OS SCSI pass-through; `usb` forces `PyUsbBotTransport` (`libusb` via `pyusb`). |
| `--timeout SECONDS` | `float` (`45.0`) | positive float `SECONDS > 0.0` | Per-command SCSI timeout in seconds (forwarded as `default_timeout_ms`; initial connect handshake uses a fast 5-second fail-fast timeout). |

### 1.2 Process Exit Codes

| Exit Code | Semantics |
|---:|---|
| `0` | Operation completed successfully (e.g., probe succeeded, device discovered, fingerprint matched, or PrivDisk unlocked/locked). |
| `1` | Domain error (`AnchuanError`: transport, authentication, protocol, or state-transition failure), OS I/O error (`OSError`), unexpected internal error, missing target device/file, poll timeout (`finger detect --poll` or `finger enroll --poll`), or negative verification result (`VerifyFinger` non-match, `DeleteFinger`/`Enroll` failure, or empty `discover`). |
| `2` | Command-line argument parsing error (`argparse`). |
| `130` | Interrupted by user (`KeyboardInterrupt` / `SIGINT`). |

### 1.3 SCSI Status Bytes, Vendor Sense Codes & Biometric Return Codes

When the hardware rejects a command, `anchuan-ctl` reports the SCSI status byte (`status=0xXX`) and the 24-bit packed sense code (`sense=0xKKAAQQ` = `(SenseKey << 16) | (ASC << 8) | ASCQ`, matching `DEVICEIO.dll::sub_13a0`):

| Code | Layer | Interpretation & Diagnostic Meaning |
|---|---|---|
| `status=0x00`, `sense=0x000000` | SCSI | **GOOD** — Command succeeded with no error condition. |
| `status=0x02`, `sense=0x090100` | Anchuan Vendor (`SenseKey=0x09`, `ASC=0x01`) | **Credential Rejected / Command Unsupported on LUN** *(observed on live hardware)*: On `CheckInSD` (`0xFB 0x22`) or `VerifyPassword` (`0xFB 0x21`), indicates an **incorrect password or invalid cryptographic proof**. On `GetSDState` (`0xFB 0x44`) issued to LUN 2, indicates the query is unsupported on that LUN (handled gracefully as `SDState : UNSUPPORTED` by `probe`). |
| `status=0x02`, `sense=0x090200` | Anchuan Vendor (`SenseKey=0x09`, `ASC=0x02`) | **Invalid State Transition / Already Unlocked** *(observed on live hardware)*: Returned if `UnlockDisk` (`0xFB 0x42`) is sent when PrivDisk is already unlocked (e.g., after `CheckInSD(flag=0)` already unlocked LUN 1 in a single step). |
| `status=0x02`, `sense=0x023A00` | Standard SCSI (`NOT READY`) | **Medium Not Present** — Target LUN media is not ready or PrivDisk is hardware-locked (`0 B`). |
| `status=0x02`, `sense=0x052000` / `0x052400` / `0x052600` | Standard SCSI (`ILLEGAL REQUEST`) | **Invalid Opcode / Invalid CDB Field / Invalid Parameter List** — Malformed CDB or payload length (e.g., non-512-byte-aligned buffer). |
| `0xF8` body `status=0x00` | Biometric Tunnel (`ExecuteCmd_ext`) | **Success / Verified / Match** — Biometric subcommand succeeded (`VrfAuth` reports `VERIFIED`; `VerifyFinger` matched an enrolled template). |
| `0xF8` body `status != 0x00` | Biometric Tunnel (`ExecuteCmd_ext`) | **Locked / Non-Match / Sensor Error** — Biometric subcommand did not succeed (e.g., `VrfAuth` reports `LOCKED`; `VerifyFinger` did not match any enrolled finger). |

> **Interpreting Password Unlock Failures:** During `anchuan-ctl unlock auto --method checkin`, an error of the form `Device rejected CheckInSD credentials: CheckInSD failed (status=0x02, sense=0x090100)` unambiguously indicates that the token rejected the supplied password. By contrast, a transport error (`EPERM` / `EROFS` / `DeviceDisconnectedError`) indicates a host-side permission or USB connection issue rather than a wrong password.

---

## 2. Subcommand Reference

### 2.1 `discover` — Multi-Platform Device & LUN Topology Discovery

Enumerates attached Aisino / Anchuan USB Keys matching `--vid` (default `0xABCD`) and optional `--pid` (default: wildcard across all PIDs of the manufacturer family) via the active `DiscoveryStrategy` (`LinuxSysfsDiscovery`, `WindowsDriveDiscovery`, or `PyUsbDiscovery`). On Linux, maps all three SCSI LUNs (`public-disk`, `privdisk`, `cdrom-control`), verifies whether the `sg` kernel module is loaded, and reports the SCSI host rescan path.

```text
anchuan-ctl discover [--vid HEX] [--pid HEX] [--transport {auto,native,usb}] [--json]
```

| Option | Type / Default | Description |
|---|---|---|
| `--vid HEX` | `str` (`"abcd"`) | USB Vendor ID to match (4-digit hex, optional `0x` prefix). |
| `--pid HEX` | `str` (`None`) | Optional USB Product ID filter; omit to match all PIDs under `--vid`. |
| `--transport MODE` | `str` (`"auto"`) | Discovery strategy preference (`auto`, `native`, or `usb` via `pyusb`). |
| `--json` | flag (`false`) | Emit a JSON array of discovered `AnchuanDeviceInfo` records. |

- **Underlying I/O:** Read-only `sysfs` traversal (zero SCSI commands issued; requires no elevated privileges).
- **JSON Schema Fields:** `usb_bus_id`, `vid`, `pid`, `scsi_host`, `sg_module_loaded`, `control_device`, `needs_sg_module`, `rescan_path`, `luns[]` (`scsi_id`, `host`, `lun`, `scsi_type`, `role`, `vendor`, `model`, `block_device`, `sg_device`).
- **Diagnostics:** When `needs_sg_module` is `true`, the text output emits exact remediation instructions for loading `sg` and installing [udev/70-anchuan-sccii.rules](../udev/70-anchuan-sccii.rules).

---

### 2.2 `probe` — Non-Destructive Hardware & Biometric Telemetry Probe

Executes a strictly read-only diagnostic sequence against the target device to verify transport health, firmware identity, LUN index, hardware serial number, live capacitive sensor occupancy, and current authentication state.

```text
anchuan-ctl probe <device|auto>
    [--vid HEX] [--pid HEX] [--transport {auto,native,usb}] [--timeout SECONDS]
    [--mock] [--json]
```

| Operand / Option | Kind / Default | Valid Values & Placeholder Semantics | Description |
|---|---|---|---|
| `<device\|auto>` | positional (required) | `auto`, `/dev/sgX`, `/dev/srX`, `\\.\E:`, `\\.\PHYSICALDRIVE<n>`, `usb://<vid>:<pid>[:<lun>][@<bus>-<addr>]`, or placeholder with `--mock` | Target SCSI device node or USB BOT URI. |
| `--vid`, `--pid`, `--transport`, `--timeout` | shared options | see §1.1 | Device discovery filter, transport backend, and SCSI command timeout (`45.0` s default). |
| `--mock` | flag (`false`) | boolean switch | Execute against `MockScsiTransport`. |
| `--json` | flag (`false`) | boolean switch | Emit structured JSON output. |

- **Underlying SCSI Sequence:**
  1. `TEST UNIT READY` (`0x00`, 6-byte CDB)
  2. `INQUIRY` (`0x12`, 6-byte CDB, 36 B IN)
  3. `GetFirmwareVer` (`0xFC 0x00`, 12-byte CDB, 512 B IN)
  4. `GetDiskLun` (`0xFC 0x02`, 12-byte CDB, 1 B IN)
  5. `GetSDState` (`0xFB 0x44`, 12-byte CDB, 1 B IN; tolerated as `UNSUPPORTED` on LUN 2)
  6. `GetSN` (`0xFC 0x04`, 12-byte CDB, 16 B IN)
  7. `DetectFinger` (`0xF8` tunnel, sub-opcode `0x02`)
  8. `VrfAuth` (`0xF8` tunnel, sub-opcode `0xAA`)
- **JSON Fields:** `device`, `profile`, `vendor`, `product`, `revision`, `pdt`, `removable`, `firmware_version`, `lun`, `serial_hex`, `sd_state`, `privdisk_unlocked`, `finger_present`, `auth_verified`, `vrf_status_byte`.

---

### 2.3 `finger` — Biometric Sensor Diagnostics, Verification, and Slot Management

Provides full Linux userspace control over the integrated Match-on-Chip capacitive fingerprint subsystem via the two-phase `0xF8` (`ExecuteCmd_ext`) SCSI tunnel.

```text
anchuan-ctl finger <action> <device|auto>
    [--vid HEX] [--pid HEX] [--transport {auto,native,usb}] [--timeout SECONDS]
    [--mock] [--json]
    [--poll] [--max-polls N] [--interval SECONDS]
    [--user-id HEX8] [--finger-id SLOT] [--role ROLE] [--name LABEL]
```

#### Actions (`<action>`)

| Action | Sub-Opcode(s) | CDB Flag (`cdb[6]`) | Behavior & Semantics |
|---|---|---|---|
| `detect` | `0x02` (`DetectFinger`) | `0x00` | Queries live finger presence on the capacitive sensor. With `--poll`, repeats up to `--max-polls` times at `--interval` seconds until a finger is detected, exiting `0` on detection or `1` on poll timeout (matching `enroll --poll`). |
| `auth-status` | `0xAA` (`VrfAuth`) | `0x00` | Queries the biometric authentication state (`VERIFIED` when status byte == `0x00`, `LOCKED` otherwise). |
| `verify` | `0x03` (`VerifyFinger`) | `0x00` | Performs 1:N Match-on-Chip fingerprint verification and returns the matched 4-byte `user_id`. Exits `0` on match, `1` on non-match. |
| `list` | `0x04` (`ListFingers`) | `0x00` | Enumerates all enrolled fingerprint records (up to 10 slots), reporting `finger_id`, `role`, and UTF-8 `name` (16-byte fixed field). |
| `enroll-state` | `0x0F` (`GetEnrollState`) | `0x00` | Queries whether at least one fingerprint template is currently enrolled on the hardware module. |
| `info` | `0xFF` (`GetModuleInfo`), `0x0B` (`GetModuleConfig`) | `0x00` | Retrieves variable-length biometric module identification metadata and the 64-byte module configuration block (`field1_16b`, `field2_8b`, `field3_8b`, `field4_32b`). |
| `enroll` | `0x07` (`EnrollFingerStep` × 6), `0x08` (`EnrollFingerCommit`) | `0x57` (`'W'`) | Executes the full 6-press biometric template acquisition workflow (`step = 1..6`), optionally waiting for finger placement before each press (`--poll`), then commits the template to slot `--finger-id` with `--user-id`, `--role`, and `--name`. |
| `delete` | `0x06` (`DeleteFinger`) | `0x57` (`'W'`) | Permanently removes the enrolled fingerprint template at slot `--finger-id` for `--user-id`. |
| `rename` | `0x05` (`UpdateFingerInfo`) | `0x00` | Updates the role and UTF-8 label (`--name`) of an enrolled fingerprint slot (`--finger-id`, `--user-id`). |

#### Positional Operands & Options

| Operand / Option | Kind / Default | Applicable Actions | Valid Values & Placeholder Semantics | Description |
|---|---|---|---|---|
| `<action>` | positional (required) | — | `detect` \| `auth-status` \| `verify` \| `list` \| `enroll-state` \| `info` \| `enroll` \| `delete` \| `rename` | Biometric operation to execute. |
| `<device\|auto>` | positional (required) | all | `auto` (Linux `sysfs` auto-discovery), `/dev/sgX`, `/dev/srX`, `\\.\E:`, `\\.\PHYSICALDRIVE<n>`, or placeholder with `--mock` | Target SCSI device node. On Linux, `auto` automatically selects LUN 2's `/dev/sgX` node (or `/dev/srX` fallback). |
| `--mock` | flag (`false`) | all | boolean switch | Execute against `MockScsiTransport`. |
| `--json` | flag (`false`) | all | boolean switch | Emit structured JSON output. |
| `--poll` | flag (`false`) | `detect`, `enroll` | boolean switch | Poll `DetectFinger` (`0x02`) prior to reading/capturing until finger contact is detected. |
| `--max-polls N` | `int` (`20`) | `detect`, `enroll` | positive integer `N >= 1` | Maximum poll iterations when `--poll` is enabled. |
| `--interval SECONDS` | `float` (`0.25`) | `detect`, `enroll` | non-negative float `SECONDS >= 0.0` | Delay in seconds between consecutive poll iterations. |
| `--user-id HEX8` | `str` (`"00000000"`) | `enroll`, `delete`, `rename` | exactly 8 hexadecimal characters (4 bytes, e.g. `00000000`, `01000000`) | 4-byte user identifier passed in the `0xF8` payload. |
| `--finger-id SLOT` | `int` (`0`) | `enroll`, `delete`, `rename` | integer `0..9` (hardware maximum: 10 slots) | Target fingerprint template slot index. |
| `--role ROLE` | `int` (`0`) | `enroll`, `rename` | unsigned byte `0..255` (`0` = standard user, `1` = administrator) | Privilege role byte recorded in the slot header. |
| `--name LABEL` | `str` (`"finger"`) | `enroll`, `rename` | UTF-8 string (NUL-padded / truncated to 16 bytes) | Human-readable slot label stored on the device. |

#### JSON Output Schemas (`--json`)

| Action | JSON Structure & Fields |
|---|---|
| `detect` | One JSON object per poll iteration (newline-delimited JSON when `--poll` runs multiple iterations): `{"poll": int, "finger_present": bool, "status": "0x.."}`. |
| `auth-status` | `{"auth_verified": bool, "status": "0x.."}`. |
| `verify` | `{"matched": bool, "user_id_hex": str, "status": "0x.."}`. |
| `list` | JSON array of slot records: `[{"finger_id": int, "role": int, "name": str}, ...]`. |
| `enroll-state` | `{"has_enrolled_fingers": bool, "flag": "0x..", "status": "0x.."}`. |
| `info` | `{"module_info": str, "module_info_hex": str, "config_status": "0x..", "field1_hex": str, "field2_hex": str, "field3_hex": str, "field4_hex": str}`. |
| `enroll` | `{"enrolled": bool, "finger_id": int, "role": int, "name": str, "commit_status": "0x..", "steps": [{"step": int, "ok": bool, "status": "0x.."}, ...]}` (emitted on commit or step failure). |
| `delete` | `{"deleted": bool, "finger_id": int, "status": "0x.."}`. |
| `rename` | `{"updated": bool, "finger_id": int, "role": int, "name": str, "status": "0x.."}`. |

#### Representative Examples

```bash
anchuan-ctl finger list auto --json
anchuan-ctl finger info auto
anchuan-ctl finger detect auto --poll --max-polls 30 --interval 0.25
anchuan-ctl finger enroll auto --finger-id 1 --role 0 --name right_index --user-id 00000000 --poll
anchuan-ctl finger delete auto --finger-id 1 --user-id 00000000
```

---

### 2.4 `unlock` — Programmatic Authentication and PrivDisk Activation

Authenticates the session via a selectable **Strategy Pattern** (`AuthStrategy`) implementation and transitions the Type-State session pipeline (`DisconnectedDevice` → `ConnectedDevice` → `AuthenticatedDevice` → `UnlockedPrivDisk`) by issuing `UnlockDisk` (`0xFB 0x42`).

> **Hardware Note (Match-on-Chip Autonomous Unlock):** On the physical Anchuan SCCII hardware, placing an enrolled finger directly on the capacitive sensor unlocks `LUN 1` (`PrivDisk`) autonomously in firmware without invoking `anchuan-ctl unlock`. This subcommand is provided for password fallback, scripted biometric unlock, or re-enabling fingerprint verification mode.

```text
anchuan-ctl unlock <device|auto>
    [--method {checkin,password,finger}]
    [--password-stdin] [--admin]
    [--poll] [--max-polls N] [--interval SECONDS]
    [--vid HEX] [--pid HEX] [--transport {auto,native,usb}] [--timeout SECONDS]
    [--mock] [--json]
```

| Operand / Option | Kind / Default | Valid Values & Placeholder Semantics | Description |
|---|---|---|---|
| `<device\|auto>` | positional (required) | `auto` (Linux `sysfs` auto-discovery), `/dev/sgX`, `/dev/srX`, `\\.\E:`, `\\.\PHYSICALDRIVE<n>`, or placeholder with `--mock` | Target SCSI device node. |
| `--method` | `str` (`checkin`) | `checkin` \| `password` \| `finger` | Selects the authentication strategy (see table below). When `--admin` is specified alongside the default `checkin`, the CLI automatically selects `password` (`VerifyAdminPassword`). |
| `--password-stdin` | flag (`false`) | boolean switch (ignored for `--method finger`) | Reads a single-line password from `stdin` (CWE-214 safe; prevents secret exposure in `ps` / shell history). If omitted, prompts interactively via `getpass.getpass()` without terminal echo. |
| `--admin` | flag (`false`) | boolean switch | Authenticate with administrator privileges (`VerifyAdminPassword`, `0xFB 0x40`). Cannot be combined with `--method finger`. |
| `--poll` | flag (`false`) | boolean switch (`--method finger` only) | Poll `DetectFinger` before calling `VerifyFinger`. |
| `--max-polls N` | `int` (`20`) | positive integer `N >= 1` (`--method finger --poll`) | Maximum poll iterations when `--poll` is enabled. |
| `--interval SECONDS` | `float` (`0.25`) | non-negative float `SECONDS >= 0.0` (`--method finger --poll`) | Delay in seconds between poll attempts. |
| `--mock` | flag (`false`) | boolean switch | Execute against `MockScsiTransport`. |
| `--json` | flag (`false`) | boolean switch | Emit structured JSON output (`{"device": str, "method": str, "unlocked": bool}`). |

#### Authentication Strategies

| `--method` | Strategy Class | Wire Protocol Sequence |
|---|---|---|
| `checkin` *(default)* | `CheckInSdAuthStrategy` | `SetVerifyMethod(0x5A)` (`0xFB 0x13`) → `GetDataKey` (`0xFB 0x26`, 512 B IN) → `CalcTransKey` (iterative SHA-256) + 3-key 3DES-EDE-ECB proof → `CheckInSD` (`0xFB 0x22`, 512 B OUT, `flag=0` unlocks PrivDisk in a single step without a redundant `0xFB 0x42`). |

---

### 2.4b `set-password` — Update Device Password (`SetPassword`)

Updates the device password via `SetPassword` (`0xFB 0x23`). Reads the new password interactively with hidden confirmation (`getpass`) or from `stdin` via `--password-stdin` (CWE-214 safe).

```text
anchuan-ctl set-password <device|auto>
    [--password-stdin]
    [--vid HEX] [--pid HEX] [--transport {auto,native,usb}] [--timeout SECONDS]
    [--mock] [--json]
```
| `password` | `DirectPasswordAuthStrategy` | Sector-padded `VerifyPassword` (`0xFB 0x21`) or `VerifyAdminPassword` (`0xFB 0x40`, with `--admin`) → `UnlockDisk` (`0xFB 0x42`). |
| `finger` | `BiometricAuthStrategy` | `SetVerifyMethod_ex(0xA5)` (`0xFB 0x13 0x55`) → optional `DetectFinger` polling (`0xF8 0x02`) → `VerifyFinger` (`0xF8 0x03`) → `UnlockDisk` (`0xFB 0x42`). |

---

### 2.5 `lock` — Immediate Hardware PrivDisk Lock (`LogoutSD`)

Terminates the active PrivDisk session in hardware by issuing `LogoutSD` (`0xFB 0x25`), returning `LUN 1` to its locked (`0 B`) state without physically unplugging the USB device.

```text
anchuan-ctl lock <device|auto>
    [--vid HEX] [--pid HEX] [--transport {auto,native,usb}] [--timeout SECONDS]
    [--mock] [--json]
```

| Operand / Option | Kind / Default | Valid Values & Placeholder Semantics | Description |
|---|---|---|---|
| `<device\|auto>` | positional (required) | `auto` (Linux `sysfs` auto-discovery), `/dev/sgX`, `/dev/srX`, `\\.\E:`, `\\.\PHYSICALDRIVE<n>`, or placeholder with `--mock` | Target SCSI device node. |
| `--mock` | flag (`false`) | boolean switch | Execute against `MockScsiTransport`. |
| `--json` | flag (`false`) | boolean switch | Emit structured JSON output (`{"device": str, "locked": bool, "status": "0x.."}`). |

- **Operational Recommendation:** Unmount the PrivDisk filesystem (e.g., `udisksctl unmount -b /dev/sdc1`) prior to invoking `anchuan-ctl lock auto` to guarantee clean filesystem buffer flush.

---

### 2.6 `parse-capture` — USBPcap / BOT SCSI Transaction Decoder

Parses raw USB Mass Storage Bulk-Only Transport (BOT) packet captures (`.pcapng` or raw binary streams), extracts paired Command Block Wrappers (`USBC`, `0x43425355`) and Command Status Wrappers (`USBS`, `0x53425355`), and annotates recovered Anchuan vendor opcodes (`0xF7`, `0xF8`, `0xFB`, `0xFC`).

```text
anchuan-ctl parse-capture <capture> [--all] [--json]
```

| Operand / Option | Kind / Default | Valid Values & Placeholder Semantics | Description |
|---|---|---|---|
| `<capture>` | positional (required, `Path`) | path to an existing `.pcapng` or raw binary USB BOT capture file | Capture file to decode. |
| `--all` | flag (`false`) | boolean switch | Include standard SCSI disk commands (by default, only vendor-specific SCSI commands `>= 0xC0` are displayed). |
| `--json` | flag (`false`) | boolean switch | Emit a JSON array of decoded `ScsiTransaction` objects. |

- **JSON Schema Fields (per array element):** `cbw_offset`, `csw_offset`, `tag`, `lun`, `direction`, `transfer_length`, `opcode`, `label`, `is_vendor`, `cdb_hex`, `csw_status`, `csw_residue`.

---

### 2.7 `spec` — Protocol Specification Summary

Outputs a structured summary of the recovered hardware profile, transport IOCTLs, and vendor SCSI opcode tables derived from static binary analysis.

```text
anchuan-ctl spec [--json]
```

| Option | Type / Default | Description |
|---|---|---|
| `--json` | flag (`false`) | Emit the specification dictionary as formatted JSON. |

- **JSON Schema Fields:** `device`, `vid`, `pid`, `usb_class`, `windows_ioctl`, `linux_ioctl`, `default_timeout_s`, `vendor_opcodes` (`0xF7`, `0xF8`, `0xFB`, `0xFC`).
