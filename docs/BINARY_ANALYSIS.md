# Initial Static Binary Analysis (REA)

Performed using **REA** (`rea-agents@6.10.1`) against the read-only vendor binaries on the stick's embedded `UserTool` virtual CD-ROM (`LUN 2`).

## 1. Architecture Confirmation

Static export/import inspection confirms a clean 3-layer Windows stack:

```
UserTool.exe (GUI Panel)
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
- `SendCosCmd` — Tunnels ISO 7816-4 / Smart Card COS APDU commands over SCSI to the secure element / fingerprint controller!

### PrivDisk & Biometric / Password Authentication
- `UnlockDisk` — Unlock the hardware-gated PrivDisk (`LUN 1`)
- `EnableHiddenDisk` — Mount/enable hidden partition
- `LogoutSD` — Lock / log out of the secure disk
- `GetSDState`, `CheckInSD`, `MarkSd` — Query / manage secure disk state
- `SetVerifyMethod`, `SetVerifyMethod_ex` — Switch/configure verification mode (fingerprint vs. password)
- `VerifyPassword`, `VerifyAdminPassword`, `SetPassword`, `SetAdminPassword`
- `GetPublicKey`, `GetSeedKey`, `GetDataKey`, `GetUserInfo`, `WriteUserInfo`

## 4. Deep Static Disassembly Findings (`pefile` + `capstone`)

Full disassembly of `DEVICEIO.dll` and `CmdDll.dll` (both x86 PE32, `ImageBase = 0x10000000`) recovered the exact low-level transport parameters and vendor SCSI opcodes. See **[PROTOCOL_SPEC.md](PROTOCOL_SPEC.md)** for the complete byte-level specification and RVAs.

### Key Verified Results
1. **`DEVICEIO.dll::SendDeviceCmd` (RVA `0x0012c0` -> `sub_1720` RVA `0x001720`)**:
   - Uses `DeviceIoControl` with **`IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`)**, `Length = 0x2C`, `SenseInfoLength = 0x18`, `TimeOutValue = 45s` (`0x2D`), `SenseInfoOffset = 0x30`, `DataBufferOffset = 0x50`, and a 132 KiB (`0x21000`) inline data buffer.
   - Evaluates sense status via `sub_13a0` (RVA `0x0013a0`): `(SenseKey << 16) | (ASC << 8) | ASCQ == 0`.
2. **`CmdDll.dll` Vendor SCSI Opcode Families** (all calling thunk `0x10004094 -> DEVICEIO.dll!SendDeviceCmd`):
   - **`0xFC` (12-byte CDB)**: Device info queries — `GetFirmwareVer` (`FC 00`, 512 B IN), `GetDiskLun` (`FC 02`, 1 B IN), `GetDiskInfoTable` (`FC 20`, 512 B IN).
   - **`0xFB` (12-byte CDB)**: Auth & PrivDisk control — `EnableHiddenDisk` (`FB 10`), `SetVerifyMethod` (`FB 13 00 ... <mode>`), `SetVerifyMethod_ex` (`FB 13 55 ... <mode>`), `VerifyPassword` (`FB 21`, `sectors*512` OUT), `CheckInSD` (`FB 22`), `LogoutSD` (`FB 25`), `VerifyAdminPassword` (`FB 40`), `UnlockDisk` (`FB 42`), `GetSDState` (`FB 44`, 1 B IN).
   - **`0xF8` (12-byte CDB)**: Two-phase `ExecuteCmd` tunnel (OUT `inLen` -> IN `512` B; `cdb[6] = 0x57` when `flag == 1`).
   - **`0xF7` (16-byte CDB)**: Two-phase `SendCosCmd` APDU tunnel (OUT `cmdLen` -> IN `respLen`).

## 5. Remaining Dynamic Verification Steps

1. **Cross-check with USBPcap** (`captures/` + `anchuan-ctl parse-capture`) to confirm the exact 512-byte credential payload format passed to `VerifyPassword` (`FB 21`) and the COS APDU bytes tunneled via `SendCosCmd` (`F7`) during fingerprint enrollment/verification.
2. **Validate `GetFirmwareVer` (`FC 00`) and `GetDiskInfoTable` (`FC 20`)** response field layouts against live hardware output.
