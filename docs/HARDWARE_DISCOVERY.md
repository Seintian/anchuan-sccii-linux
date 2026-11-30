# Hardware Discovery & Enumeration Log

## 1. Windows 11 Host Enumeration (2026-11-29)

Captured via Windows PnP (`Get-PnpDevice`, `Get-PnpDeviceProperty`, `Win32_CDROMDrive`) with the USB token attached and PrivDisk unlocked.

### USB Device Descriptor Summary

| Field | Value |
|---|---|
| **Vendor ID (VID)** | `0xABCD` |
| **Product ID (PID)** | `0x1000` |
| **Revision (bcdDevice)** | `0x0100` (`REV_0100`) |
| **Serial Number** | `4B7D0C4B0103B3F4` |
| **Bus Reported Device Desc** | `USB Flash Disk` |
| **USB Interface Class** | `0x08` (Mass Storage) |
| **USB Interface SubClass** | `0x06` (SCSI Transparent Command Set) |
| **USB Interface Protocol** | `0x50` (Bulk-Only Transport / BOT) |
| **Windows Kernel Driver** | `USBSTOR` |
| **Transport Architecture** | **Architecture B: USB Mass Storage / SCSI Pass-Through** |

### Exposed Logical Units (LUNs)

The single USB Mass Storage interface exposes **3 LUNs**:

| LUN | Windows Device Class | Hardware/Instance ID | Volume Label | Purpose |
|---|---|---|---|---|
| **LUN 0** | `DiskDrive` | `USBSTOR\DISK&VEN_USB&PROD_FLASH_DRIVE&REV_1.00\4B7D0C4B0103B3F4&0` | *(Public partition)* | Always-visible public flash storage |
| **LUN 1** | `DiskDrive` | `USBSTOR\DISK&VEN_USB&PROD_FLASH_DRIVE&REV_1.00\4B7D0C4B0103B3F4&1` | `CHRIS-PRIV` | Hardware-gated PrivDisk (unlocked via fingerprint / password) |
| **LUN 2** | `CDROM` | `USBSTOR\CDROM&VEN_USB&PROD_FLASH_DRIVE&REV_1.00\4B7D0C4B0103B3F4&2` | `UserTool` | Read-only virtual CD-ROM hosting the Windows management suite |

### Virtual CD-ROM (`UserTool`) Inventory

| File | Size (bytes) | Last Modified | Role (Initial Assessment) |
|---|---:|---|---|
| `UserTool.exe` | 9,706,496 | 2021-01-13 | Windows GUI management panel |
| `DiskImage.dll` | 3,630,080 | 2020-12-22 | Disk image / partition management library |
| `CmdDll.dll` | 293,888 | 2019-12-16 | High-level fingerprint / PrivDisk command protocol library |
| `DEVICEIO.dll` | 163,840 | 2019-12-13 | Low-level USB/SCSI transport (`DeviceIoControl` / `IOCTL_SCSI_PASS_THROUGH`) |
| `Fingerprint encryption card reader manual_V2.pdf` | 611,819 | 2021-01-22 | Official user manual |
| `autorun.inf` | 68 | 2019-04-30 | Windows autorun metadata |
| `CD.ico` | 4,286 | 2019-04-30 | CD-ROM icon |

## 2. Linux Host Enumeration & Live Verification

Verified unprivileged on Linux kernel 7.3 with the `sg` kernel module loaded and `udev/70-anchuan-sccii.rules` installed (`anchuan-ctl discover` and `anchuan-ctl probe auto`):

| Property | Observed Linux Telemetry |
|---|---|
| **USB VID : PID** | `0xABCD : 0x1000` (`Rev 0x0100`) |
| **Control Node (LUN 2)** | `/dev/sg3` (backed by `/dev/sr0`, virtual CD-ROM `UserTool`) |
| **SCSI INQUIRY** | `USB / Flash Drive (Rev 1.00, PDT 0x05)` |
| **Firmware Version (`0xFC 0x00`)** | `AisinoChip UDisk Ver0.3.9.5_8064_ofilm` |
| **LUN 0 (`public-disk`)** | `/dev/sdb` — Unencrypted public flash partition |
| **LUN 1 (`privdisk`)** | `/dev/sdc` — `0 B` while locked; expands to full capacity (`49.9 G` on test unit) upon Match-on-Chip verification |
| **Measured `SG_IO` Latency** | `0.2–0.4 ms` per SCSI transaction; `~111 ms` end-to-end `anchuan-ctl probe auto` |

For manual diagnostic inspection on Linux hosts, standard kernel utilities may also be consulted:

```bash
lsusb -v -d abcd:1000
lsscsi -g
anchuan-ctl discover --json
```

## 3. Observed Hardware Idle Auto-Lock & Reset Behavior

- **Idle Auto-Lock**: After a period of inactivity, the firmware autonomously locks PrivDisk (`LUN 1`) and may momentarily disconnect/re-enumerate on the USB bus (including `LUN 2`).
- **Recovery Requirement**: The user must touch the fingerprint sensor again (or re-authenticate via `VerifyPassword` + `UnlockDisk`) for `LUN 1` to become mountable again.
- **Linux Driver Implication**: Always unmount `LUN 1` cleanly before idle timeout or handle unexpected `ENODEV`/`EIO` transport errors gracefully (`DeviceDisconnectedError` / `SessionExpiredError`).
