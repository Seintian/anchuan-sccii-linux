# System Architecture, Platform Requirements & Engineering Specification

This document provides the formal architectural specification, platform compatibility matrix, capability inventory, hardware-quirk analysis, and resilience model for **`anchuan-sccii-linux`** (`anchuan-ctl`), an open-source, cross-platform userspace control plane and SCSI protocol toolkit for **Aisino / Anchuan SCCII** hardware-encrypted USB fingerprint keys and PrivDisk devices (Vendor ID `0xABCD`, reference Product ID `0x1000`, and manufacturer-family variants).

---

## 1. System Architecture & Design Patterns

The software architecture decouples hardware discovery, low-level OS SCSI transport, authentication protocol mechanics, device-profile parameterization, and session lifecycle invariants into composable, strongly typed modules under `src/anchuan_sccii/`.

```mermaid
flowchart TD
    CLI["anchuan-ctl CLI (cli/)"] --> DISC["DiscoveryStrategy (discovery/)"]
    CLI --> REG["DeviceProfileRegistry (profiles.py)"]
    CLI --> SESS["Linear Type-State Session Pipeline (session.py)"]
    CLI --> SEC["Security Primitives (security.py)"]

    DISC --> D1["LinuxSysfsDiscovery (discovery/linux.py)"]
    DISC --> D2["WindowsDriveDiscovery (Farm-parallel, discovery/windows.py)"]
    DISC --> D3["PyUsbDiscovery (discovery/pyusb.py)"]

    SESS --> AUTH["AuthStrategy (protocol/auth.py)"]
    SESS --> TRANS["ScsiTransport (transport/base.py)"]
    SESS --> PROTO["Protocol Layer (cdb.py, SP-box crypto.py, biometric.py, cos.py)"]

    AUTH --> A1["CheckInSdAuthStrategy"]
    AUTH --> A2["DirectPasswordAuthStrategy"]
    AUTH --> A3["BiometricAuthStrategy"]

    TRANS --> T1["LinuxSgIoTransport (SG_IO)"]
    TRANS --> T2["WindowsSptdTransport (SPTD)"]
    TRANS --> T3["PyUsbBotTransport (libusb BOT)"]
    TRANS --> T4["MockScsiTransport (Deterministic CI)"]
```

### 1.1 Linear Type-State Session Pipeline (`src/anchuan_sccii/session.py`)

To eliminate out-of-order SCSI command sequences (such as issuing `UnlockDisk` prior to authentication or reusing a closed handle) at both the static type-checking and runtime boundaries, device sessions are modeled as a **Linear Type-State Pipeline** (`DisconnectedDevice` → `ConnectedDevice` → `AuthenticatedDevice` → `UnlockedPrivDisk`):

```mermaid
stateDiagram-v2
    [*] --> DisconnectedDevice
    DisconnectedDevice --> ConnectedDevice : connect(transport) [5s handshake]
    ConnectedDevice --> AuthenticatedDevice : authenticate(AuthStrategy)
    ConnectedDevice --> DisconnectedDevice : disconnect()
    AuthenticatedDevice --> UnlockedPrivDisk : unlock_privdisk()
    AuthenticatedDevice --> DisconnectedDevice : disconnect() / force_disconnect()
    UnlockedPrivDisk --> ConnectedDevice : logout() / downgrade_to_connected()
    UnlockedPrivDisk --> DisconnectedDevice : disconnect() / force_disconnect() / DeviceDisconnectedError
```

- **Linearity Enforcement:** Each state instance holds a linear `_token` (`_SessionToken`). Any transition (`connect`, `authenticate`, `unlock_privdisk`, `logout`, `downgrade_to_connected`, `disconnect`, `force_disconnect`) consumes the source token; subsequent operations on a superseded state raise `InvalidDeviceStateError`.
- **Resource Lifetime Invariants:** `AuthenticatedDevice.disconnect()` and `UnlockedPrivDisk.disconnect()` execute `try ... finally` blocks that guarantee `self.transport.close()` is invoked even when `LogoutSD` (`0xFB 0x25`) fails due to hardware disconnect or bus reset. All transports and session states implement Python context manager semantics (`__enter__` / `__exit__`) to prevent file-descriptor leaks.
- **Hardware Auto-Lock Detection:** `UnlockedPrivDisk.ensure_unlocked()` probes `GetSDState` (`0xFB 0x44`) and, when the control LUN does not support `GetSDState` (e.g. LUN 2 returning `0x052000` / `0x090100`), falls back to `VrfAuth` (`0xF8 0xAA`). It raises `SessionExpiredError` on idle auto-lock (caller invokes `downgrade_to_connected()` to re-authenticate) or `DeviceDisconnectedError` on USB disconnect (caller invokes `force_disconnect()`).

### 1.2 Three-Axis Strategy Pattern

Runtime variability is isolated behind three orthogonal `typing.Protocol` / abstract strategy interfaces:

1. **Transport Axis — `ScsiTransport` (`src/anchuan_sccii/transport/`):**
   - `LinuxSgIoTransport` (`linux_sgio.py`): Issues Linux `SG_IO` (`0x2285`) ioctls against `/dev/sg*` (preferred) or `/dev/sr*` (with automatic `EROFS` → `O_RDONLY` fallback and actionable `EPERM` diagnostics).
   - `WindowsSptdTransport` (`windows_sptd.py`): Issues `IOCTL_SCSI_PASS_THROUGH_DIRECT` (`0x0004D014`) via `ctypes.WinDLL("kernel32", use_last_error=True)` with explicit 64-bit-safe `argtypes`/`restype` bindings (`c_void_p`, `c_wchar_p`, `c_uint32`, `c_int`) against `\\.\<Drive>:` or `\\.\PHYSICALDRIVE<n>`.
   - `PyUsbBotTransport` (`pyusb_bot.py`): Cross-platform USB Mass Storage Bulk-Only Transport (`USBC` 31-byte CBW → optional bulk DATA IN/OUT → `USBS` 13-byte CSW) over `libusb` via lazy-imported `pyusb`, addressed by `usb://<vid>:<pid>[:<lun>]`.
   - `MockScsiTransport` (`mock.py`): Deterministic in-memory SCSI target reproducing `INQUIRY`, `0xFC`, `0xFB`, `0xF8`, and `0xF7` state machines (including optional strict 3DES `CheckInSD` proof verification) for offline testing and CI.
2. **Authentication Axis — `AuthStrategy` (`src/anchuan_sccii/protocol/auth.py`):**
   - `CheckInSdAuthStrategy`: `SetVerifyMethod(0x5A)` → `GetDataKey` (`0xFB 0x26`) → `CalcTransKey` (iterative SHA-256) + 3-key 3DES-EDE-ECB proof → `CheckInSD` (`0xFB 0x22`). Parameterizable via `DeviceProfile` (`des_word_endian`, `checkin_flag`).
   - `DirectPasswordAuthStrategy`: Sector-padded `VerifyPassword` (`0xFB 0x21`) or `VerifyAdminPassword` (`0xFB 0x40`, administrator role).
   - `BiometricAuthStrategy`: `SetVerifyMethod_ex(0xA5)` (`0xFB 0x13 0x55`) → optional `DetectFinger` (`0xF8 0x02`) polling → 1:N `VerifyFinger` (`0xF8 0x03`).
3. **Discovery Axis — `DiscoveryStrategy` (`src/anchuan_sccii/discovery/`):**
   - `LinuxSysfsDiscovery`: Traverses `/sys/class/scsi_device` and parent USB descriptors to enumerate all LUNs (`public-disk`, `privdisk`, `cdrom-control`), detect `sg` module presence, and compute SCSI host rescan paths. Supports exact `(vid, pid)` or manufacturer-wide wildcard (`pid=None`).
   - `WindowsDriveDiscovery`: Enumerates logical drives via `GetLogicalDriveStringsW` / `GetDriveTypeW` (`DRIVE_REMOVABLE`, `DRIVE_CDROM`) and probes `INQUIRY` / `GetFirmwareVer` with a bounded timeout to locate Aisino/Anchuan control volumes.
   - `PyUsbDiscovery`: Cross-platform `usb.core.find(find_all=True, idVendor=...)` fallback for macOS, Linux, and Windows when `pyusb` is installed, producing `usb://<vid>:<pid>:<lun>` targets.

### 1.3 Manufacturer Device Profile & Capability Registry (`src/anchuan_sccii/profiles.py`)

To support the broader Aisino / Anchuan hardware family without hardcoding single-model assumptions, device-specific parameters are encapsulated in immutable dataclasses managed by `DeviceProfileRegistry`:

- **`DeviceCapabilities`:** Frozen specification of hardware limits and protocol quirks:
  - Biometric geometry & capacity: `max_enrolled_fingers` (`10`), `enroll_presses` (`6`), `image_width` (`160`), `image_height` (`160`).
  - Cryptographic & auth flags: `checkin_unlocks_privdisk` (`True`), `checkin_flag` (`0`), `des_word_endian` (`"little"` vs. `"big"`), `supports_get_sd_state_on_control_lun` (`False`).
  - LUN topology & timeouts: `public_lun` (`0`), `privdisk_lun` (`1`), `control_lun` (`2`), `handshake_timeout_ms` (`5_000`), `command_timeout_ms` (`45_000`).
- **`DeviceProfile`:** Associates `profile_id`, `manufacturer`, `model_name`, `vid`, optional `pid` (`None` = manufacturer wildcard), `firmware_prefixes`, `inquiry_vendors`, and `capabilities`.
- **Built-In Profiles & Resolution Precedence (`DEFAULT_REGISTRY.match(...)`):**
  1. Exact `(vid, pid)` match — e.g., `AISINO_SCCII_V1` (`0xABCD:0x1000`, firmware prefix `"AisinoChip"`).
  2. Firmware prefix match across registered profiles (preferring matching `vid` and specific `pid`).
  3. VID-only manufacturer wildcard match — `AISINO_FAMILY_GENERIC` (`vid=0xABCD`, `pid=None`), enabling out-of-the-box interoperability with other Aisino / Anchuan USB keys sharing VID `0xABCD`.
  4. Case-insensitive SCSI `INQUIRY` vendor string match (`inquiry_vendors`).
  5. Fallback to `AISINO_FAMILY_GENERIC` for unrecognized custom `--vid`/`--pid` combinations.

---

## 2. Platform Support Matrix & System Requirements

### 2.1 Runtime & Dependency Requirements

| Component | Requirement | Notes |
|---|---|---|
| **Python Runtime** | `>= 3.11` (tested on `3.11`, `3.12`, `3.13`, `3.14`) | Core package has **zero mandatory third-party runtime dependencies** (pure-Python FIPS 46-3 DES/3DES, `ctypes`/`fcntl` transports, `struct` BOT parser). |
| **Package Manager** | `uv` (recommended) or PEP 517 (`hatchling`) | Editable install: `uv sync --all-extras && uv tool install --editable .` (dynamic version sourced from `src/anchuan_sccii/__init__.py`). |
| **Optional `usb` Extra** | `pyusb >= 1.2.1, != 1.3.0` + system `libusb-1.0` | Required only for `PyUsbBotTransport` (`--transport usb` or `usb://<vid>:<pid>[:<lun>]`) and `PyUsbDiscovery` (macOS / universal fallback). Install via `uv sync --no-dev --extra usb`. |
| **Development Group (`[dependency-groups]`)** | `hypothesis >= 6.170`, `mypy >= 2.4`, `pytest >= 9.2`, `pytest-cov >= 7.1`, `ruff >= 0.17.6` | Unit, integration, property, and E2E suites enforcing **100% statement and branch coverage**, strict static typing (`mypy src tests tools`), linting, and formatting verification across Linux, Windows, and macOS CI. |

### 2.2 Operating System & Driver Matrix

| Platform | Primary Transport | Fallback Transport | Device Addressing | Driver / Privilege Requirements |
|---|---|---|---|---|
| **Linux** (Kernel `>= 5.x`; verified on `7.3`) | `LinuxSgIoTransport` (`SG_IO` `0x2285`) | `PyUsbBotTransport` (`usb://...`) | `auto`, `/dev/sgX` (preferred), `/dev/srX`, `usb://vid:pid[:lun]` | Load `sg` kernel module (`modprobe sg` + `/etc/modules-load.d/sg.conf`). Install `udev/70-anchuan-sccii.rules` to `/etc/udev/rules.d/`. The `70-` numeric prefix is mandatory so the rule evaluates **prior** to systemd's `73-seat-late.rules`, enabling `TAG+="uaccess"` seat ACLs without root. `GROUP="plugdev"` provides access in headless/SSH sessions. Rules match `idVendor=="abcd"` across all Aisino/Anchuan PIDs. |
| **Windows** (x86 / x64, Windows 10/11) | `WindowsSptdTransport` (`IOCTL_SCSI_PASS_THROUGH_DIRECT` `0x0004D014`) | `PyUsbBotTransport` (`usb://...`, requires WinUSB/libusb driver) | `auto`, `\\.\E:`, `\\.\PHYSICALDRIVE<n>` | Uses native `USBSTOR` class driver via `WinDLL("kernel32", use_last_error=True)`. Raw SCSI pass-through on physical drives or CD-ROM volumes may require an elevated Administrator console depending on Windows volume ACLs. |
| **macOS** (Apple Silicon / x86_64) | `PyUsbBotTransport` (`libusb-1.0` via `pyusb`) | — | `auto` (`--transport usb`), `usb://<vid>:<pid>[:<lun>]` | Requires `libusb` (`brew install libusb`) and `uv sync --extra usb`. Kernel mass-storage driver detachment may require elevated privileges (`sudo`) depending on macOS SIP/IOKit entitlements. |

---

## 3. Capabilities & Protocol Surface

All protocol layers are grounded in static x86 disassembly of `DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`, and `UserTool.exe` (see [PROTOCOL_SPEC.md](PROTOCOL_SPEC.md) and [FEATURE_MATRIX.md](FEATURE_MATRIX.md)):

| Capability Domain | Opcode Family | Implemented Surface |
|---|---|---|
| **Standard SCSI & Telemetry** | `0x00`, `0x12`, `0xFC` | `TEST UNIT READY` (`0x00`), `INQUIRY` (`0x12`), `GetFirmwareVer` (`0xFC 0x00`), `GetDiskLun` (`0xFC 0x02`), `GetSN` (`0xFC 0x04`), `GetDiskInfoTable` (`0xFC 0x20`). |
| **Authentication & PrivDisk Control** | `0xFB` | `EnableHiddenDisk` (`0x10`), `SetVerifyMethod` / `_ex` (`0x13`), `VerifyPassword` (`0x21`), `CheckInSD` (`0x22`, `CalcTransKey` + LE/BE-configurable 3DES-EDE-ECB), `SetPassword` (`0x23`), `LogoutSD` (`0x25`), `GetDataKey` (`0x26`), `VerifyAdminPassword` (`0x40`), `UnlockDisk` (`0x42`), `GetSDState` (`0x44`), `GetSeedKey` (`0x46`). |
| **Biometric Subsystem (`ExecuteCmd_ext`)** | `0xF8` | All **19** recovered sub-opcodes (`0x02`–`0x0F`, `0xAA`, `0xAB`, `0xAC`, `0xB0`, `0xFF`) with 2-byte big-endian length framing and `cdb[6]=0x57` write-flag support: sensor detection, 1:N verification, slot listing, 6-press enrollment, deletion, slot metadata update, 160×160 grayscale image capture, module config/info, auth status/challenge, inner pass-through, and device reboot. |
| **Smartcard / COS APDU Tunnel** | `0xF7` | Two-phase 16-byte CDB `SendCosCmd` tunnel with ISO 7816-4 `SW1/SW2` parser preserving trailing `SW2=0x00` for valid `SW1` status classes (`0x90`, `0x61..0x65`, `0x67..0x6F`). |
| **Offline Capture Analysis** | USB BOT | Stream parser (`pcap_parser.py`, `anchuan-ctl parse-capture`) pairing 31-byte `USBC` CBWs with 13-byte `USBS` CSWs via per-tag FIFO queues and classifying all vendor opcodes. |

---

## 4. Explicit Engineering Assumptions, Hardware Quirks & Non-Goals

### 4.1 Hardware Quirks & Protocol Anomalies (Observed on Live Hardware & Disassembly)

1. **USB 2.0 BOT Single-Command Serialization:** USB Mass Storage Bulk-Only Transport (`08:06:50`) strictly serializes CBW → DATA → CSW exchanges per logical unit. Concurrent `anchuan-ctl` invocations against the same device node will contend for the bulk endpoints and may trigger firmware command resets.
2. **Linux `cdrom_id` Probe Settling:** Upon USB attachment, `udev` invokes `cdrom_id` against LUN 2 (`/dev/sr0`). Issuing vendor `SG_IO` commands during the first ~1–2 seconds of enumeration can collide with kernel media probing; once settled, latency stabilizes at `0.2–0.4 ms` per CDB.
3. **Match-on-Chip Idle Auto-Lock & USB Reset Loops:** Firmware autonomously locks `LUN 1` (`PrivDisk`) after an idle timeout and may initiate a USB bus reset/re-enumeration. Callers must unmount `LUN 1` cleanly prior to prolonged inactivity and handle `SessionExpiredError` / `DeviceDisconnectedError` by re-discovering the control device.
4. **`DiskImage.dll::des_crypt` Little-Endian `uint32_t` Word Endianness:** Static disassembly of `DiskImage.dll::des_crypt` (`RVA 0x1940`) confirmed that the vendor firmware's DES implementation loads each 8-byte block as two **little-endian** 32-bit words (`<II`) rather than standard FIPS 46-3 big-endian (`>II`). `build_checkin_proof()` defaults to `des_word_endian="little"` (controlled by `DeviceCapabilities.des_word_endian`) while retaining `"big"` support for standard-endian firmware variants.
5. **`CheckInSD(flag=0)` Single-Step Unlock Semantics:** On `AISINO_SCCII_V1` firmware, `CheckInSD` with `flag=0` (`cdb[6]=0x01`) both authenticates the 3DES proof and unlocks `LUN 1` in a single transaction (`checkin_unlocks_privdisk=True`), whereas explicit `UnlockDisk` (`0xFB 0x42`) remains required for direct password and programmatic biometric paths.
6. **`GetSDState` (`0xFB 0x44`) on Control LUN 2:** On `AISINO_SCCII_V1`, issuing `GetSDState` to LUN 2 (CD-ROM control LUN) may return SCSI Check Condition / vendor sense `0x090100` (`supports_get_sd_state_on_control_lun=False`). Diagnostic probes (`anchuan-ctl probe`) therefore treat `GetSDState` non-fatally and rely on `VrfAuth` (`0xF8 0xAA`) as the primary cross-LUN authentication indicator.

### 4.2 Engineering Assumptions & Non-Goals

- **Interoperability Scope (Security & Ethical Non-Goal):** This project implements clean-room userspace interoperability with the device's documented authentication and management protocols. It does **not** weaken, extract, or bypass hardware cryptographic controls, firmware signature checks, or Match-on-Chip biometric verification.
- **No Kernel Driver Replacement:** On Linux and Windows, `anchuan-sccii-linux` operates strictly in userspace over standard OS SCSI pass-through (`SG_IO`, `SPTD`) or `libusb` BOT; it does not ship out-of-tree kernel modules.
- **Filesystem Agnosticism:** The driver manages hardware authentication and LUN exposure only. Partition mounting (`udisksctl`, `mount`) and optional software-layer encryption (e.g., companion tool [`privvault`](https://github.com/Seintian/privvault)) remain decoupled from the SCSI control plane.

---

## 5. Resilience, Error Handling & Performance Model

### 5.1 Bounded Timeouts & Fail-Fast Handshake

- **Fast Handshake (`5,000 ms`):** `DisconnectedDevice.connect()` enforces a short `handshake_timeout_ms = 5_000` (5 seconds) on initial `TEST UNIT READY` and `INQUIRY` exchanges so wedged or re-enumerating USB tokens fail fast rather than blocking for the full 45-second vendor timeout.
- **Configurable Command Timeout (`45,000 ms` default):** All operational transports (`LinuxSgIoTransport`, `WindowsSptdTransport`, `PyUsbBotTransport`, `MockScsiTransport`) accept `default_timeout_ms` (exposed in `anchuan-ctl` via `--timeout <seconds>`, matching `DEVICEIO.dll`'s 45-second `TimeOutValue = 0x2D` by default).

### 5.2 CLI Error Boundary & Exit Code Contract

`anchuan-ctl` (`src/anchuan_sccii/cli/`) enforces a strict zero-traceback boundary at `main()`:

| Exit Code | Condition |
|---:|---|
| `0` | Operation succeeded (probe OK, device(s) discovered, fingerprint matched, PrivDisk unlocked/locked). |
| `1` | Domain failure (`AnchuanError` hierarchy: `TransportError`, `ProtocolError`, `AuthenticationError`, `InvalidDeviceStateError`, `SessionExpiredError`, `DeviceDisconnectedError`), `OSError`, unexpected `Exception` (clean diagnostic message on `stderr`, no raw traceback), poll timeout (`finger detect --poll` / `finger enroll --poll`), or negative verification result. |
| `2` | Invalid CLI arguments (`argparse`). |
| `130` | Operator interruption (`KeyboardInterrupt` / `SIGINT`). |

### 5.3 Empirical Performance Model

Measured unprivileged on Linux kernel 7.3 (`/dev/sg3`, `AisinoChip UDisk Ver0.3.9.5_8064_ofilm`, USB 2.0 High-Speed):

| Operation | Measured Latency | Dominant Cost |
|---|---|---|
| Single vendor SCSI CDB (`SG_IO`) | `0.2–0.4 ms` | USB 2.0 BOT bulk round-trip (CBW + DATA + CSW) |
| Full `anchuan-ctl probe auto` (7+ SCSI CDBs) | `~110 ms` | Python interpreter startup (~95 ms) + `sysfs` scan + SCSI sequence (~3 ms) |
| `CalcTransKey` + 3DES-EDE-ECB proof | `< 2 ms` | Up to 256 iterative SHA-256 rounds (C-backed `hashlib`) + 4-block pure-Python 3DES |
