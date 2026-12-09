# `anchuan-sccii-linux`

[![CI](https://github.com/Seintian/anchuan-sccii-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/Seintian/anchuan-sccii-linux/actions/workflows/ci.yml)
[![Python 3.11–3.14](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13%20|%203.14-blue.svg)](pyproject.toml)
[![Coverage 100%](https://img.shields.io/badge/coverage-100%25-brightgreen.svg)](pyproject.toml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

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
| **Cross-Platform Transport & Discovery** | **Linux, Windows, macOS (`pyusb`)** | Verified unprivileged on Linux kernel 7.3 (`/dev/sg3`, `AisinoChip UDisk Ver0.3.9.5_8064_ofilm`, `0.2–0.4 ms` per SCSI command, `~110 ms` end-to-end `probe auto`). Supports Linux `SG_IO`, Windows 32/64-bit `SPTD`, and cross-platform `PyUsbBotTransport` (`usb://<vid>:<pid>[:<lun>]`) with multi-PID manufacturer discovery (all PIDs under VID `0xABCD` or custom `--vid`/`--pid`). |
| **Session Pipeline & Design Patterns** | **Production-Grade** | Linear **Type-State Pipeline** (`DisconnectedDevice` → `ConnectedDevice` → `AuthenticatedDevice` → `UnlockedPrivDisk`), **3-Axis Strategy Pattern** (`ScsiTransport`, `AuthStrategy`, `DiscoveryStrategy`), and **`DeviceProfileRegistry`** (`AISINO_SCCII_V1` + wildcard `AISINO_FAMILY_GENERIC`). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). |
| **Automated Quality Assurance** | **Verified in CI (Linux, Windows, macOS; Python 3.11–3.14)** | Unit, integration, property (`hypothesis`), and E2E suites verified via `pytest --cov=anchuan_sccii --cov-fail-under=100`, `mypy --strict src tests tools`, `ruff check`, `ruff format --check`, `uv build`, Dependency Review, and CodeQL in GitHub Actions. |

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
│   ├── transport/          # Strategy Pattern: ScsiTransport, LinuxSgIoTransport, WindowsSptdTransport, PyUsbBotTransport, MockScsiTransport
│   ├── protocol/
│   │   ├── cdb.py          # Typed SCSI CDB builders, response parsers, and CalcTransKey (SHA-256)
│   │   ├── crypto.py       # Data-oriented SP-box FIPS 46-3 DES / 3DES-EDE-ECB (branchless E-expansion, IP/FP tables) & CheckInSD proof builder
│   │   ├── auth.py         # Strategy Pattern: CheckInSdAuthStrategy, DirectPasswordAuthStrategy, BiometricAuthStrategy
│   │   ├── biometric.py    # Complete 19-opcode 0xF8 ExecuteCmd_ext biometric protocol layer
│   │   ├── cos.py          # Two-phase 0xF7 COS APDU and 0xF8 vendor command tunnels
│   │   └── pcap_parser.py  # Zero-copy mmap USBPcap / BOT CBW-CSW SCSI transaction decoder
│   ├── discovery/          # Strategy Pattern: LinuxSysfsDiscovery, Farm-parallel WindowsDriveDiscovery, PyUsbDiscovery
│   ├── cli/                # Modular `anchuan-ctl` CLI package (parser, common, spec, commands/{device,finger,security,capture})
│   ├── security.py         # Constant-time equality (`hmac.compare_digest`) & in-place memory zeroization (`SecureBuffer`, ctypes wiping)
│   ├── profiles.py         # DeviceProfileRegistry (AISINO_SCCII_V1, AISINO_FAMILY_GENERIC) & DeviceCapabilities
│   ├── session.py          # Linear Type-State session pipeline with fast 5s handshake & idle auto-lock handling
│   ├── exceptions.py       # Domain exception hierarchy (Transport, Protocol, Auth, State, SessionExpired)
│   └── __main__.py         # `python -m anchuan_sccii` entrypoint
├── tests/
│   ├── unit/               # CDB, FIPS 46-3 crypto, auth strategies, biometric, COS, discovery, transports, profiles, session states
│   ├── integration/        # Full session lifecycle & synthetic .pcapng decoding
│   └── e2e/                # Complete `anchuan-ctl` CLI invocations
├── docs/
│   ├── ARCHITECTURE.md     # Formal architecture, design patterns, platform matrix, hardware quirks & resilience model
│   ├── CLI_REFERENCE.md    # Exhaustive specification of all `anchuan-ctl` commands, flags, and JSON schemas
│   ├── LINUX_QUICKSTART.md # Persistent Linux deployment guide (`sg` module, `udev`, userspace mounting)
│   ├── PROTOCOL_SPEC.md    # Disassembly-verified SCSI protocol specification
│   ├── FEATURE_MATRIX.md   # Hardware capability & 0xF8 biometric sub-opcode matrix
│   ├── BINARY_ANALYSIS.md  # REA & capstone static analysis of vendor binaries
│   ├── HARDWARE_DISCOVERY.md
│   ├── CAPTURE_GUIDE.md
│   └── TECHNICAL_BRIEFING.md
├── tools/                  # Thin compatibility wrappers (`scsi_probe.py`, `parse_usbpcap_scsi.py`) delegating to `anchuan-ctl`
├── udev/
│   └── 70-anchuan-sccii.rules
├── .github/
│   ├── dependabot.yml      # Weekly uv & GitHub Actions updates with cooldowns and grouped minor/patch PRs
│   ├── SECURITY.md         # Supported versions, private disclosure policy, and supply-chain controls
│   └── workflows/          # CI (lint, 12-leg OS×Python matrix, Dependency Review, CI Gate), Dependabot Auto-Merge, Release
├── CHANGELOG.md
└── CONTRIBUTING.md
```

---

## 4. Command-Line Interface Summary (`anchuan-ctl`)

All functionality is exposed through the `anchuan-ctl` CLI. Refer to **[docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)** for complete flag definitions, wire sequences, exit codes, and JSON schemas.

| Command | Summary |
|---|---|
| `anchuan-ctl discover [--vid HEX] [--pid HEX] [--transport auto\|native\|usb] [--json]` | Enumerates attached Aisino / Anchuan USB keys across all PIDs under VID `0xABCD` (or custom `--vid`/`--pid`), maps LUNs, verifies `sg` driver availability, and identifies the control device. |
| `anchuan-ctl probe <device\|auto> [--vid HEX] [--pid HEX] [--transport auto\|native\|usb] [--timeout SEC] [--mock] [--json]` | Executes a read-only hardware probe (`INQUIRY`, firmware version, LUN, serial number, sensor occupancy, and auth status). |
| `anchuan-ctl finger <action> <device\|auto> [...]` | Controls the biometric subsystem: `detect`, `auth-status`, `verify`, `list`, `enroll-state`, `info`, `enroll` (6-press workflow), `rename`, and `delete`. Supports `--vid`, `--pid`, `--transport`, and `--timeout`. |
| `anchuan-ctl unlock <device\|auto> [--method checkin\|password\|finger] [--password-stdin] [--timeout SEC] [--json] [...]` | Authenticates via `CheckInSD` (3DES challenge-response), direct password (`--admin` supported), or fingerprint polling, then unlocks PrivDisk (`0xFB 0x42` when required). |
| `anchuan-ctl set-password <device\|auto> [--password-stdin] [--timeout SEC] [--mock] [--json]` | Updates the device password via `SetPassword` (`0xFB 0x23`) using hidden interactive confirmation or `--password-stdin`. |
| `anchuan-ctl lock <device\|auto> [--timeout SEC] [--mock] [--json]` | Issues `LogoutSD` (`0xFB 0x25`) to immediately lock PrivDisk back to `0 B`. |
| `anchuan-ctl parse-capture <file.pcapng> [--all] [--json]` | Decodes USB Mass Storage BOT CBW/CSW transactions from USBPcap captures, highlighting vendor SCSI opcodes by default. |
| `anchuan-ctl spec [--json]` | Prints the recovered hardware profile and vendor SCSI opcode summary. |

---

## 5. Installation & Verification

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Synchronize core + optional `usb` extra + `dev` dependency group
uv sync --all-extras
# Minimal install with optional pyusb BOT transport only (no dev group):
# uv sync --no-dev --extra usb

# Install `anchuan-ctl` globally in editable mode
uv tool install --editable .

# Execute lockfile check, formatting, linting, strict typing, 100% coverage gate, and package build
uv lock --check
uv run ruff format --check .
uv run ruff check .
uv run mypy src tests tools
uv run pytest -v --cov=anchuan_sccii --cov-fail-under=100
uv build
```

For permanent non-root Linux setup (`modprobe sg`, `/etc/modules-load.d/sg.conf`, `udev/70-anchuan-sccii.rules`, and `udisksctl` mounting), consult **[docs/LINUX_QUICKSTART.md](docs/LINUX_QUICKSTART.md)**. For the full design, platform support matrix, and hardware quirk analysis, consult **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## 6. Privacy, Security, and Companion Tooling

- `captures/` and `vendor/` are **gitignored**. Raw USB packet captures (which may contain biometric templates, credentials, or private disk sectors) and proprietary vendor binaries must never be committed to version control.
- This project implements interoperability with the device's documented authentication and management protocols; it does not weaken or bypass hardware cryptographic controls.
- For optional defense-in-depth software-layer encryption of directories stored inside PrivDisk, see the companion tool **[privvault](https://github.com/Seintian/privvault)** (`uv tool install git+https://github.com/Seintian/privvault`).
- Licensed under **GNU GPL v3.0 or later** ([LICENSE](LICENSE)). Raw fingerprint image capture (`0xF8 0x0D`/`0x0E`) is intentionally kept library-only (not exposed in the CLI) in alignment with ISO/IEC 24745 and NIST SP 800-63B biometric privacy guidelines.
- See [CHANGELOG.md](CHANGELOG.md) for release history, [CONTRIBUTING.md](CONTRIBUTING.md) for contributor guidelines, and [.github/SECURITY.md](.github/SECURITY.md) for vulnerability disclosure.
