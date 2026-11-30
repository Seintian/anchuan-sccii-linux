# Static Binary Analysis (REA & Disassembly)

Performed using **REA** (`rea-agents@6.10.1`), `pefile`, and `capstone` against the read-only vendor binaries on the device's embedded `UserTool` virtual CD-ROM (`LUN 2`).

## 1. Architecture Confirmation

Static export/import inspection confirms a layered Windows x86 stack:

```
UserTool.exe (GUI Panel & 18 ExecuteCmd_ext biometric call sites)
   ├── DiskImage.dll (Biometric framing ExecuteCmd_ext, CalcTransKey/des_crypt, GetSN, TransferData)
   └── CmdDll.dll (74 exported high-level protocol & COS/PrivDisk functions)
          └── DEVICEIO.dll (4 exported low-level DeviceIoControl / SCSI Pass-Through functions)
                 └── Windows USBSTOR driver -> USB Mass Storage BOT (VID 0xABCD, PID 0x1000)
```

Because `DEVICEIO.dll` has only **4 exports** and imports `CreateFileA` + `DeviceIoControl` + `GetLogicalDriveStringsA` from `KERNEL32.dll`, porting the transport layer to Linux reduces to replacing `SendDeviceCmd` with Linux `SG_IO` ioctl calls on `/dev/sg*` (or `libusb` Bulk-Only Transport CBW/CSW packets).

## 2. `DEVICEIO.dll` Exports & Imports

Evidence: [rea_deviceio_exports.json](rea/rea_deviceio_exports.json), [rea_deviceio_imports.json](rea/rea_deviceio_imports.json)

| Ordinal | Export | Purpose (Inferred) |
|---:|---|---|
| 1 | `CloseDevcHandle` | Close Win32 device handle (`CloseHandle`) |
| 2 | `InitDiskByName` | Open specific drive/device path via `CreateFileA` |
| 3 | `InitDisks` | Enumerate logical drives (`GetLogicalDriveStringsA`) and probe for the USB Key |
| 4 | `SendDeviceCmd` | Execute a SCSI Pass-Through CDB via `DeviceIoControl` |

Key `KERNEL32.dll` imports: `CreateFileA`, `DeviceIoControl`, `GetLogicalDriveStringsA`, `CloseHandle`, `FlushFileBuffers`.

## 3. `CmdDll.dll` Key Exports (74 Total)

Evidence: [rea_cmddll_exports.json](rea/rea_cmddll_exports.json)

### Device Discovery & Status
- `InitUSBDisks`, `InitUSBDiskByName`, `CloseUSBDisk`, `ClosePhyDeviceHandle`, `GetPhysicalHandel`
- `TestReady`, `GetFirmwareVer`, `GetDiskInfoTable`, `GetDiskLun`, `GetDiskType`, `GetDiskTotalSize`, `GetLogicCapacity`, `GetFlashID`

### SCSI / COS (Chip Operating System) Command Tunneling
- `ExecuteCmd` — Core SCSI command dispatcher
- `SendCosCmd` — Tunnels ISO 7816-4 / Smart Card COS APDU commands over SCSI to the secure element / cryptographic controller.

### PrivDisk & Biometric / Password Authentication
- `UnlockDisk` — Unlock the hardware-gated PrivDisk (`LUN 1`)
- `EnableHiddenDisk` — Mount/enable hidden partition
- `LogoutSD` — Lock / log out of the secure disk
- `GetSDState`, `CheckInSD`, `MarkSd` — Query / manage secure disk state
- `SetVerifyMethod`, `SetVerifyMethod_ex` — Switch/configure verification mode (fingerprint vs. password)
- `VerifyPassword`, `VerifyAdminPassword`, `SetPassword`, `SetAdminPassword`
- `GetPublicKey`, `GetSeedKey`, `GetDataKey`, `GetUserInfo`, `WriteUserInfo`

## 4. Deep Static Disassembly Findings (`pefile` + `capstone`)

Full disassembly of `DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`, and `UserTool.exe` (x86 PE32, `ImageBase = 0x10000000` for DLLs, `0x00400000` for `UserTool.exe`) recovered the exact low-level transport parameters, cryptographic key derivation, and vendor SCSI opcodes. See **[PROTOCOL_SPEC.md](PROTOCOL_SPEC.md)** and **[FEATURE_MATRIX.md](FEATURE_MATRIX.md)** for the complete byte-level specifications and RVAs.

### Key Verified Results
1. **`DEVICEIO.dll::SendDeviceCmd` (RVA `0x0012c0` -> `sub_1720` RVA `0x001720`)**:
   - Uses `DeviceIoControl` with **`IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`)**, `Length = 0x2C`, `SenseInfoLength = 0x18`, `TimeOutValue = 45s` (`0x2D`), `SenseInfoOffset = 0x30`, `DataBufferOffset = 0x50`, and a 132 KiB (`0x21000`) inline data buffer.
   - Evaluates sense status via `sub_13a0` (RVA `0x0013a0`): `(SenseKey << 16) | (ASC << 8) | ASCQ == 0`.
2. **`CmdDll.dll` & `DiskImage.dll` Vendor SCSI Opcode Families** (calling thunk `0x10004094 -> DEVICEIO.dll!SendDeviceCmd` or `DiskImage.dll::TransferData` at `0x004660`):
   - **`0xFC` (12-byte CDB)**: Device info queries — `GetFirmwareVer` (`FC 00`, 512 B IN), `GetDiskLun` (`FC 02`, 1 B IN), `GetSN` (`FC 04`, 16 B IN, `DiskImage.dll` RVA `0x004be0`), `GetDiskInfoTable` (`FC 20`, 512 B IN).
   - **`0xFB` (12-byte CDB)**: Auth & PrivDisk control — `EnableHiddenDisk` (`FB 10`), `SetVerifyMethod` (`FB 13 00 ... <mode>`), `SetVerifyMethod_ex` (`FB 13 55 ... <mode>`), `VerifyPassword` (`FB 21`, `sectors*512` OUT), `CheckInSD` (`FB 22`, 3DES-EDE-ECB proof derived via `DiskImage.dll::CalcTransKey`), `SetPassword` (`FB 23`, `sectors*512` OUT), `LogoutSD` (`FB 25`), `GetDataKey` (`FB 26`, `sectors*512` IN), `VerifyAdminPassword` (`FB 40`), `UnlockDisk` (`FB 42`), `GetSDState` (`FB 44`, 1 B IN), `GetSeedKey` (`FB 46`, `sectors*512` IN).
   - **`0xF8` (12-byte CDB)**: Two-phase `ExecuteCmd` / `ExecuteCmd_ext` tunnel (OUT `inLen` -> IN `512` B with 2-byte big-endian length prefix; `cdb[6] = 0x57` when `flag == 1`). Carries all 19 recovered biometric and module-management sub-opcodes (`0x02`–`0x0F`, `0xAA`, `0xAB`, `0xAC`, `0xB0`, `0xFF`).
   - **`0xF7` (16-byte CDB)**: Two-phase `SendCosCmd` APDU tunnel (OUT `cmdLen` -> IN `respLen`).

## 5. Remaining Dynamic Verification Items

`GetFirmwareVer` (`FC 00`), `GetDiskLun` (`FC 02`), `GetSN` (`FC 04`), `DetectFinger` (`0xF8 0x02`), and `VrfAuth` (`0xF8 0xAA`) have been validated on live Linux hardware (`AisinoChip UDisk Ver0.3.9.5_8064_ofilm`). The following optional wire-level confirmations remain:

1. **Cross-check write/enrollment exchanges with USBPcap / `usbmon`** (`captures/` + `anchuan-ctl parse-capture`) to confirm exact firmware status codes for `CheckInSD` (`FB 22`), `VerifyPassword` (`FB 21`), `ListFingers` (`0xF8 0x04`), `EnrollFingerStep`/`Commit` (`0xF8 0x07`/`0x08`), and `DeleteFinger` (`0xF8 0x06`).
2. **Validate `GetDiskInfoTable` (`FC 20`) and `GetModuleConfig` (`0xF8 0x0B`)** internal byte-field semantics against live device dumps.
