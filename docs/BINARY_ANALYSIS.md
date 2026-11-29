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

## 4. Next Deep-Dive Steps with REA

To recover the exact SCSI CDB byte layouts and `SendCosCmd` APDU framing without guessing:

1. **Decompile `DEVICEIO.dll::SendDeviceCmd`** (with REA + Ghidra/IDA/Kuna provider) to get the exact `SCSI_PASS_THROUGH_DIRECT` CDB length, timeout, and sense handling.
2. **Decompile `CmdDll.dll::ExecuteCmd`, `SendCosCmd`, `UnlockDisk`, `LogoutSD`, `GetSDState`, and `SetVerifyMethod_ex`** to extract the exact vendor SCSI opcodes and payload structs.
3. **Inspect `UserTool.exe`** for the fingerprint enrollment/verification UI callbacks (which likely call `SendCosCmd` or `UnlockDisk` and poll sensor state).
4. **Cross-check with USBPcap** (`captures/` + `tools/parse_usbpcap_scsi.py`) to verify every byte on the wire.
