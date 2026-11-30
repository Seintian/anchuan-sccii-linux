# `anchuan-sccii-linux`

Reverse-engineering research repository and modular Linux userspace driver for the **Anchuan SCCII USB Fingerprint Key / PrivDisk** (`"安创SCCII USB Key开发"`, `VID 0xABCD`, `PID 0x1000`).

---

## 1. Abstract & Current Project State

This project provides an open-source, cross-platform userspace control plane and protocol toolkit enabling full Linux interoperability for Anchuan SCCII hardware-encrypted USB fingerprint drives, which originally ship exclusively with Windows x86 vendor binaries (`UserTool.exe`, `CmdDll.dll`, `DiskImage.dll`, `DEVICEIO.dll`).

### Maturity & Verification Summary

| Subsystem | Implementation Status | Verification Basis |
|---|---|---|
| **Static Protocol Recovery** | **Complete** (`0xF7`, `0xF8`, `0xFB`, `0xFC`) | Disassembly of `DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`, and `UserTool.exe` via REA (`rea-agents@6.10.1`), `pefile`, and `capstone` ([PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md)). |
| **Biometric Subsystem (`0xF8`)** | **Complete** (all 19 sub-opcodes implemented) | Static recovery of all 18 `UserTool.exe` `ExecuteCmd_ext` call sites (`0x00413d40..0x00414d74`) plus `DiskImage.dll::PassThroughCMD` (`0xB0`); `DetectFinger` (`0x02`) and `VrfAuth` (`0xAA`) verified on live Linux hardware ([FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md)). |
| **Cryptographic Auth (`CheckInSD`)** | **Complete** (`CalcTransKey` + FIPS 46-3 3DES-EDE-ECB) | Zero-dependency pure-Python implementation verified against NIST FIPS 46-3 known-answer vectors and `MockScsiTransport` proof checks. |
| **Linux `SG_IO` Transport & `sysfs` Discovery** | **Verified on Live Hardware** | Verified unprivileged on Linux kernel 7.3 (`/dev/sg3`, `AisinoChip UDisk Ver0.3.9.5_8064_ofilm`, `0.2–0.4 ms` per SCSI command, `111 ms` end-to-end `probe auto`). Includes `EROFS` read-only fallback for `/dev/sr*` and actionable `EPERM` diagnostics. |
| **Session Pipeline & Design Patterns** | **Production-Grade** | Linear **Type-State Pipeline** (`DisconnectedDevice` → `ConnectedDevice` → `AuthenticatedDevice` → `UnlockedPrivDisk`) with hardware idle auto-lock recovery (`SessionExpiredError`) and **Strategy Pattern** for both `ScsiTransport` and `AuthStrategy`. |
| **Automated Quality Assurance** | **57 tests passing, 92%+ coverage** | Unit, integration, and E2E suites verified via `pytest`, `ruff check`, and `ruff format --check` in CI. |

---

## 2. Confirmed Hardware & Protocol Profile

| Property | Specification |
|---|---|
| **USB VID : PID (Revision)** | `0xABCD : 0x1000` (`Rev 0x0100`) |
| **USB Interface Descriptor** | Class `0x08` (Mass Storage) / SubClass `0x06` (SCSI Transparent) / Protocol `0x50` (Bulk-Only Transport) |
| **Firmware Identity (Observed)** | `AisinoChip UDisk Ver0.3.9.5_8064_ofilm` |
| **Windows Native Transport** | `DEVICEIO.dll::SendDeviceCmd` → `IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`, 45 s timeout) / `IOCTL_SCSI_PASS_THROUGH_DIRECT` (`0x0004D014`) |
| **Linux Userspace Transport** | `SG_IO` (`0x2285`) on `/dev/sg*` (non-root via `udev` `TAG+="uaccess"`) |
| **Vendor SCSI Opcode Families** | `0xF7` (`SendCosCmd`, 16 B CDB), `0xF8` (`ExecuteCmd` / `ExecuteCmd_ext`, 12 B CDB), `0xFB` (Auth & PrivDisk control), `0xFC` (Device, LUN, Serial, Firmware info) |
| **Multi-LUN Topology** | **LUN 0**: Public Flash / **LUN 1**: Hardware-gated PrivDisk (`0 B` when locked) / **LUN 2**: Virtual CD-ROM (`UserTool`, primary control LUN) |

See [docs/PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md) for disassembly-verified CDB byte tables, stack offsets, and RVAs.

---

## 3. Software Architecture

```text
anchuan-sccii-linux/
├── src/anchuan_sccii/
│   ├── transport/          # Strategy Pattern: ScsiTransport, LinuxSgIoTransport, WindowsSptdTransport, MockScsiTransport
│   ├── protocol/
│   │   ├── cdb.py          # Typed SCSI CDB builders, response parsers, and CalcTransKey (SHA-256)
│   │   ├── crypto.py       # Pure-Python FIPS 46-3 DES / 3DES-EDE-ECB & CheckInSD proof builder
│   │   ├── auth.py         # Strategy Pattern: CheckInSdAuthStrategy, DirectPasswordAuthStrategy, BiometricAuthStrategy
│   │   ├── biometric.py    # Complete 19-opcode 0xF8 ExecuteCmd_ext biometric protocol layer
│   │   ├── cos.py          # Two-phase 0xF7 COS APDU and 0xF8 vendor command tunnels
│   │   └── pcap_parser.py  # USBPcap / BOT CBW-CSW SCSI transaction decoder
│   ├── discovery.py        # Linux sysfs multi-LUN device discovery and 'auto' target resolution
│   ├── session.py          # Linear Type-State session pipeline with idle auto-lock handling
│   ├── exceptions.py       # Domain exception hierarchy (Transport, Protocol, Auth, State, SessionExpired)
│   └── cli.py              # `anchuan-ctl` CLI entrypoint
├── tests/
│   ├── unit/               # CDB, FIPS 46-3 crypto, auth strategies, biometric, COS, sysfs discovery, SG_IO, session states
│   ├── integration/        # Full session lifecycle & synthetic .pcapng decoding
│   └── e2e/                # Complete `anchuan-ctl` CLI invocations
├── docs/
│   ├── CLI_REFERENCE.md    # Exhaustive specification of all `anchuan-ctl` commands, flags, and JSON schemas
│   ├── LINUX_QUICKSTART.md # Persistent Linux deployment guide (`sg` module, `udev`, userspace mounting)
│   ├── PROTOCOL_SPEC.md    # Disassembly-verified SCSI protocol specification
│   ├── FEATURE_MATRIX.md   # Hardware capability & 0xF8 biometric sub-opcode matrix
│   ├── BINARY_ANALYSIS.md  # REA & capstone static analysis of vendor binaries
│   ├── HARDWARE_DISCOVERY.md
│   ├── CAPTURE_GUIDE.md
│   └── TECHNICAL_BRIEFING.md
├── tools/                  # Thin compatibility wrappers (`scsi_probe.py`, `parse_usbpcap_scsi.py`) delegating to `anchuan-ctl`
└── udev/
    └── 70-anchuan-sccii.rules
```

---

## 4. Command-Line Interface Summary (`anchuan-ctl`)

All functionality is exposed through the `anchuan-ctl` CLI. Refer to **[docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)** for complete flag definitions, wire sequences, exit codes, and JSON schemas.

| Command | Summary |
|---|---|
| `anchuan-ctl discover [--json]` | Scans Linux `sysfs` for attached Anchuan SCCII keys, maps all three LUNs, verifies `sg` driver availability, and identifies the control device. |
| `anchuan-ctl probe <device\|auto> [--mock] [--json]` | Executes a read-only hardware probe (`INQUIRY`, firmware version, LUN, serial number, sensor occupancy, and auth status). |
| `anchuan-ctl finger <action> <device\|auto> [...]` | Controls the biometric subsystem: `detect`, `auth-status`, `verify`, `list`, `enroll-state`, `info`, `enroll` (6-press workflow), and `delete`. |
| `anchuan-ctl unlock <device\|auto> [--method checkin\|password\|finger] [--json] [...]` | Authenticates via `CheckInSD` (3DES challenge-response), direct password (`--admin` supported), or fingerprint polling, then unlocks PrivDisk (`0xFB 0x42`). |
| `anchuan-ctl lock <device\|auto> [--mock] [--json]` | Issues `LogoutSD` (`0xFB 0x25`) to immediately lock PrivDisk back to `0 B`. |
| `anchuan-ctl parse-capture <file.pcapng> [--all] [--json]` | Decodes USB Mass Storage BOT CBW/CSW transactions from USBPcap captures, highlighting vendor SCSI opcodes by default. |
| `anchuan-ctl spec [--json]` | Prints the recovered hardware profile and vendor SCSI opcode summary. |

---

## 5. Installation & Verification

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Synchronize development environment
uv sync --all-extras

# Install `anchuan-ctl` globally in editable mode
uv tool install --editable .

# Execute static analysis, formatting check, and full test suite
uv run ruff format --check .
uv run ruff check .
uv run pytest -v --cov=anchuan_sccii
```

For permanent non-root Linux setup (`modprobe sg`, `/etc/modules-load.d/sg.conf`, `udev` rules, and `udisksctl` mounting), consult **[docs/LINUX_QUICKSTART.md](docs/LINUX_QUICKSTART.md)**.

---

## 6. Privacy, Security, and Companion Tooling

- `captures/` and `vendor/` are **gitignored**. Raw USB packet captures (which may contain biometric templates, credentials, or private disk sectors) and proprietary vendor binaries must never be committed to version control.
- This project implements interoperability with the device's documented authentication and management protocols; it does not weaken or bypass hardware cryptographic controls.
- For portable software-layer authenticated encryption of sensitive directories stored within PrivDisk, see the companion project **`privvault`** (`../privvault`).
