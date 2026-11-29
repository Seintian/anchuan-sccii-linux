# anchuan-sccii-linux

Reverse-engineering workspace and modular Linux userspace driver for the **Anchuan SCCII USB Fingerprint Key / PrivDisk** (`"安创SCCII USB Key开发"`).

## Confirmed Hardware & Protocol Profile

| Property | Value |
|---|---|
| **VID : PID** | `0xABCD : 0x1000` (Rev `0x0100`) |
| **USB Class / SubClass / Protocol** | `0x08` (Mass Storage) / `0x06` (SCSI) / `0x50` (Bulk-Only Transport) |
| **Windows Transport (`DEVICEIO.dll`)** | `IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`, 45s timeout, `sub_1720`) |
| **Linux Transport** | `SG_IO` (`0x2285`) on `/dev/sg*` |
| **Recovered Vendor Opcodes (`CmdDll.dll`)** | `0xF7` (`SendCosCmd` 16B), `0xF8` (`ExecuteCmd` 12B), `0xFB` (Auth/PrivDisk), `0xFC` (Device/FW Info) |
| **LUN 0 / LUN 1 / LUN 2** | Public Flash / Hardware-gated PrivDisk / Virtual CD-ROM (`UserTool`) |

See [docs/PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md) for the complete disassembly-verified CDB byte tables and RVAs.

## Package Architecture

```
anchuan-sccii-linux/
├── src/anchuan_sccii/
│   ├── transport/          # Strategy Pattern: ScsiTransport, LinuxSgIoTransport, WindowsSptdTransport, MockScsiTransport
│   ├── protocol/           # Typed CDB builders (cdb.py), COS/ExecuteCmd tunnels (cos.py), USBPcap parser (pcap_parser.py)
│   ├── session.py          # Type-State pipeline: DisconnectedDevice -> ConnectedDevice -> AuthenticatedDevice -> UnlockedPrivDisk
│   ├── exceptions.py       # Domain exceptions (incl. SessionExpiredError / DeviceDisconnectedError)
│   └── cli.py              # `anchuan-ctl` CLI entrypoint
├── tests/
│   ├── unit/               # CDB builders, COS framing, CBW/CSW parser, type-state transitions
│   ├── integration/        # Full session lifecycle on MockScsiTransport & synthetic .pcapng decoding
│   └── e2e/                # `anchuan-ctl` CLI invocations
├── docs/
│   ├── PROTOCOL_SPEC.md    # Disassembly-verified SCSI protocol specification
│   ├── BINARY_ANALYSIS.md  # REA & capstone static analysis of DEVICEIO.dll & CmdDll.dll
│   ├── HARDWARE_DISCOVERY.md
│   ├── CAPTURE_GUIDE.md
│   └── TECHNICAL_BRIEFING.md
├── tools/                  # Thin compatibility wrappers delegating to `anchuan-ctl`
└── udev/
    └── 99-anchuan-sccii.rules
```

## Quick Start

```bash
# Install package + dev tools
uv sync --all-extras

# Print recovered protocol specification
uv run anchuan-ctl spec

# Read-only hardware probe (Linux / Windows / offline mock)
uv run anchuan-ctl probe /dev/sg2
uv run anchuan-ctl probe \\.\E:
uv run anchuan-ctl probe mock://demo --mock --json

# Decode USBPcap captures (vendor SCSI commands highlighted by default)
uv run anchuan-ctl parse-capture captures/01_init_status.pcapng --json

# Run lint & tests
uv run ruff check .
uv run pytest -v
```

## Privacy & Safety Notice

- `captures/` and `vendor/` are **gitignored**. Never commit raw USB captures (they may contain biometric templates, PINs, or private disk sectors) or copyrighted vendor binaries.
- For cross-platform software encryption of private folders inside PrivDisk (e.g., `protected/`), see the companion tool **`privvault`** (`../privvault`).
