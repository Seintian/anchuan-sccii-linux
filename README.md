# anchuan-sccii-linux

Reverse-engineering workspace and Linux userspace driver project for the **Anchuan SCCII USB Fingerprint Key / PrivDisk** (`"安创SCCII USB Key开发"`).

## Confirmed Hardware Profile

| Property | Value |
|---|---|
| **VID : PID** | `0xABCD : 0x1000` (Rev `0x0100`) |
| **USB Class / SubClass / Protocol** | `0x08` (Mass Storage) / `0x06` (SCSI) / `0x50` (Bulk-Only Transport) |
| **Transport Architecture** | **SCSI Pass-Through** (`DEVICEIO.dll::SendDeviceCmd` -> `CmdDll.dll::ExecuteCmd` & `SendCosCmd`) |
| **LUN 0** | Public USB Flash Drive |
| **LUN 1** | Hardware-gated PrivDisk (unlocked via fingerprint / password) |
| **LUN 2** | Read-only Virtual CD-ROM (`UserTool` Windows suite) |

## Repository Layout

```
anchuan-sccii-linux/
├── docs/
│   ├── TECHNICAL_BRIEFING.md   # Project scope & protocol architecture overview
│   ├── HARDWARE_DISCOVERY.md   # Windows PnP & Linux lsusb/lsscsi enumeration logs
│   ├── BINARY_ANALYSIS.md      # REA static analysis of DEVICEIO.dll & CmdDll.dll
│   ├── CAPTURE_GUIDE.md        # Wireshark/USBPcap & Linux usbmon capture guide
│   └── rea/                    # Retained REA JSON evidence artifacts
├── udev/
│   └── 99-anchuan-sccii.rules  # Linux non-root udev permissions for USB & /dev/sg*
├── tools/
│   ├── scsi_probe.py           # Cross-platform SCSI Pass-Through prober (SG_IO / SPTD)
│   └── parse_usbpcap_scsi.py   # USBPcap CBW/CSW vendor SCSI CDB extractor
├── captures/                   # Local .pcapng captures (gitignored for privacy)
└── vendor/                     # Local copies of vendor binaries for offline REA (gitignored)
```

## Quick Start

### 1. Run Static Analysis with REA

```bash
# Inspect exports/imports of vendor DLLs (example using REA CLI)
npx -y rea-agents@6.10.1 inspect-native-exports E:\DEVICEIO.dll --json
npx -y rea-agents@6.10.1 inspect-native-exports E:\CmdDll.dll --json
```

### 2. Test Read-Only SCSI INQUIRY

```bash
# On Linux (after installing udev/99-anchuan-sccii.rules):
uv run python tools/scsi_probe.py /dev/sg2

# On Windows (from an elevated terminal if needed):
uv run python tools/scsi_probe.py \\.\E:
```

### 3. Extract Vendor SCSI CDBs from USBPcap Captures

```bash
uv run python tools/parse_usbpcap_scsi.py captures/01_init_status.pcapng
```

## Privacy & Safety Notice

- `captures/` and `vendor/` are **gitignored**. Never commit raw USB captures (they may contain biometric templates, PINs, or private disk sectors) or copyrighted vendor binaries.
- For cross-platform software encryption of private folders inside PrivDisk (e.g., `protected/`), see the companion tool **`privvault`** (`../privvault`).
