# Anchuan SCCII USB Fingerprint Key — Feature & Discovery Matrix

This matrix tracks every hardware/software capability of the Anchuan SCCII USB Key (`VID 0xABCD`, `PID 0x1000`), its observed vendor binary mechanism, and what remains unknown pending analysis of `UserTool.exe` / the vendor PDF manual (when `E:` is awake) and live USBPcap captures.

## 1. Confirmed & Modeled Protocol Features (`DEVICEIO.dll` & `CmdDll.dll`)

| Feature / Capability | Vendor Export (RVA) | SCSI CDB / Framing | Linux Driver Status |
|---|---|---|---|
| Low-level SCSI Transport | `DEVICEIO.dll::SendDeviceCmd` (`0x0012c0` → `0x001720`) | `IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`, 45s timeout) | **Implemented** (`LinuxSgIoTransport` via `SG_IO` `0x2285`) |
| Device Discovery / Handshake | `DEVICEIO.dll::InitDiskByName` (`0x0014a0`), `CmdDll.dll::TestReady` (`0x0036a0`) | `0x00` (`TEST UNIT READY`) + `0x12` (`INQUIRY`, 36 B IN) | **Implemented** (`DisconnectedDevice.connect`) |
| Firmware Version Query | `CmdDll.dll::GetFirmwareVer` (`0x002210`) | `FC 00 ...` (12 B CDB, 512 B IN) | **Implemented** (`ConnectedDevice.get_firmware_version`) |
| LUN Query | `CmdDll.dll::GetDiskLun` (`0x002070`) | `FC 02 ...` (12 B CDB, 1 B IN) | **Implemented** (`ConnectedDevice.get_disk_lun`) |
| Disk Info Table | `CmdDll.dll::GetDiskInfoTable` (`0x002010`) | `FC 20 ...` (12 B CDB, 512 B IN) | **Implemented** (`ConnectedDevice.get_disk_info_table`) |
| Secure Disk State Poll | `CmdDll.dll::GetSDState` (`0x002730`) | `FB 44 ...` (12 B CDB, 1 B IN) | **Implemented** (`get_sd_state`, `ensure_unlocked`) |
| User / Admin Password Verify | `VerifyPassword` (`0x0037d0`), `VerifyAdminPassword` (`0x003770`) | `FB 21` / `FB 40` (12 B CDB, OUT `sectors * 512` B) | **Implemented** (`ConnectedDevice.authenticate`) |
| Verification Mode Config | `SetVerifyMethod` (`0x0035e0`), `SetVerifyMethod_ex` (`0x003640`) | `FB 13 00/55 ... <mode>` (12 B CDB, 1 B IN) | **Implemented** (exact mode enum values pending live capture) |
| PrivDisk Unlock / Enable | `UnlockDisk` (`0x003700`), `EnableHiddenDisk` (`0x001810`), `CheckInSD` (`0x001560`) | `FB 42` / `FB 10` / `FB 22` (12 B CDB) | **Implemented** (`AuthenticatedDevice.unlock_privdisk`) |
| PrivDisk Lock / Logout | `LogoutSD` (`0x002860`) | `FB 25 ...` (12 B CDB) | **Implemented** (`UnlockedPrivDisk.logout`) |
| Idle Auto-Lock / Disconnect Recovery | Observed hardware behavior + `GetSDState` (`FB 44`) | `SessionExpiredError` / `DeviceDisconnectedError` | **Implemented** (`ensure_unlocked`, `downgrade_to_connected`, `force_disconnect`) |
| COS APDU Tunnel | `CmdDll.dll::SendCosCmd` (`0x0033c0`) | `F7 00..00` (16 B CDB, 2-phase OUT → IN) | **Implemented** (`send_cos_cmd`, `CosApdu`) |
| Vendor Command Tunnel | `CmdDll.dll::ExecuteCmd` (`0x001a80`) | `F8 00..[57]..` (12 B CDB, 2-phase OUT → 512 B IN) | **Implemented** (`execute_vendor_cmd`) |

## 2. Remaining Unknowns in USB Fingerprint Recognition Context

These items were **not** hardcoded inside `DEVICEIO.dll` or `CmdDll.dll` (which act as generic transport/dispatch layers) and reside in **`UserTool.exe`**, **`DiskImage.dll`**, **`Fingerprint encryption card reader manual_V2.pdf`**, and live USBPcap wire traces:

| Unknown Area | Why It Matters for Linux Port | How to Resolve Next |
|---|---|---|
| **Biometric COS APDU Opcodes** (`Enroll`, `Verify`, `ListTemplates`, `Delete`, `Cancel`, `SensorPoll`) | Needed to drive fingerprint enrollment & verification natively on Linux (e.g., `libfprint` / CLI) | Disassemble `UserTool.exe` call sites to `CmdDll.dll!SendCosCmd` + capture USBPcap trace of enrollment & verification |
| **`SetVerifyMethod_ex` Mode Enum** | Determines exact integer values for Fingerprint-only vs Password-only vs Fingerprint+Password | Inspect `UserTool.exe` UI handlers calling `SetVerifyMethod_ex` + USBPcap |
| **Idle Auto-Lock Timeout Configuration** | Determines whether the idle disconnect/auto-lock timer is fixed in firmware or configurable via a COS/SCSI command | Inspect vendor manual PDF & `UserTool.exe` settings dialog |
| **Password Payload Encoding** (`FB 21` / `FB 40`) | Whether the 512-byte sector sent to `VerifyPassword` is raw ASCII, padded UTF-8, or hashed (e.g., SHA-256 / SM3 / challenge-response with `GetSeedKey`) | Disassemble `UserTool.exe` caller of `VerifyPassword` + USBPcap |
| **Partition Resize / Format (`DiskImage.dll`)** | Needed only if resizing public vs private partitions from Linux | Inspect `DiskImage.dll` exports once `E:` is awake |
| **Linux Live Enumeration (`lsusb -v`, `lsscsi -g`)** | Confirms exact `/dev/sg*` LUN mapping and whether Linux kernel requires a SCSI rescan (`echo 1 > /sys/class/scsi_device/.../rescan`) after `UnlockDisk` (`FB 42`) | Run on target Linux machine with stick inserted |
