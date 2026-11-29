# Anchuan SCCII USB Fingerprint Key — Feature & Discovery Matrix

Complete hardware/software capability matrix grounded in static disassembly of **`DEVICEIO.dll`**, **`CmdDll.dll`**, **`DiskImage.dll`**, **`UserTool.exe`**, and **`Fingerprint encryption card reader manual_V2.pdf`**.

## 1. Hardware Specifications (Vendor Manual V2 + PnP)

| Specification | Value | Source |
|---|---|---|
| **VID : PID** | `0xABCD : 0x1000` (Rev `0x0100`) | Windows PnP |
| **Hardware Architecture** | Fingerprint encryption TF (microSD) card reader with financial security chip | Manual §1, §2.3 & `DiskImage.dll::CheckTF`/`IsTFExsit` |
| **Max Enrolled Fingerprints** | **10** (Administrator + users) | Manual §1.2 |
| **Enrollment Press Count** | **6 presses** per finger | Manual §2.2 |
| **Default Initial Password** | `"456789"` | Manual §2.1 |
| **Raw Fingerprint Sensor Image** | `0x6400` = **25,600 bytes** (**160×160** 8-bit grayscale) | `DiskImage.dll::UpShowImage` (`0x47b0`) |
| **Transport Key Derivation** | **SHA-256** (`0x6a09e667`) + DES (`des_crypt`) | `DiskImage.dll::CalcTransKey` (`0x44d0`) & `des_crypt` (`0x1940`) |
| **Idle Auto-Lock** | PrivDisk (`LUN 1`) auto-locks / device stalls after idle timeout; re-touching finger re-mounts PrivDisk | Live hardware observation |

## 2. Confirmed SCSI CDB Commands (`DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`)

| Feature / Capability | Vendor Export (RVA) | SCSI CDB / Framing | Linux Driver Status |
|---|---|---|---|
| SCSI Pass-Through Transport | `DEVICEIO.dll::SendDeviceCmd` (`0x12c0` → `0x1720`) & `DiskImage.dll::TransferData` (`0x4660`) | `IOCTL_SCSI_PASS_THROUGH` (`0x4D004`) / `IOCTL_SCSI_PASS_THROUGH_DIRECT` (`0x4D014`) | **Implemented** (`LinuxSgIoTransport`, `SG_IO` `0x2285`) |
| Handshake (`TestReady` + `INQUIRY`) | `TestReady` (`0x36a0`), `InitDiskByName` (`0x14a0`) | `00 00 00 00 00 00` + `12 00 00 00 24 00` (36 B IN) | **Implemented** |
| Firmware Version | `CmdDll.dll::GetFirmwareVer` (`0x2210`) | `FC 00 ...` (12 B CDB, 512 B IN) | **Implemented** |
| LUN Query | `CmdDll.dll::GetDiskLun` (`0x2070`) | `FC 02 ...` (12 B CDB, 1 B IN) | **Implemented** |
| **Device Serial Number** | `DiskImage.dll::GetSN` (`0x4be0`) | **`FC 04 ...` (12 B CDB, 16 B IN)** | **Implemented** (`build_get_sn`) |
| Disk Info Table | `CmdDll.dll::GetDiskInfoTable` (`0x2010`) | `FC 20 ...` (12 B CDB, 512 B IN) | **Implemented** |
| Secure Disk State Poll | `CmdDll.dll::GetSDState` (`0x2730`) | `FB 44 ...` (12 B CDB, 1 B IN) | **Implemented** |
| User / Admin Password Verify | `VerifyPassword` (`0x37d0`), `VerifyAdminPassword` (`0x3770`) | `FB 21` / `FB 40` (OUT `sectors * 512` B) | **Implemented** |
| Verification Mode Config | `SetVerifyMethod` (`0x35e0`), `SetVerifyMethod_ex` (`0x3640`) | `FB 13 00/55 ... <mode>` (1 B IN) | **Implemented** |
| PrivDisk Unlock / Enable / Lock | `UnlockDisk` (`0x3700`), `EnableHiddenDisk` (`0x1810`), `LogoutSD` (`0x2860`) | `FB 42` / `FB 10` / `FB 25` | **Implemented** |
| COS APDU Tunnel | `CmdDll.dll::SendCosCmd` (`0x33c0`) | `F7 00..00` (16 B CDB, 2-phase OUT → IN) | **Implemented** |
| Biometric / Vendor Tunnel | `CmdDll.dll::ExecuteCmd` (`0x1a80`) + `DiskImage.dll::ExecuteCmd_ext` (`0x4010`) | `F8 00..[57]..` (12 B CDB, 2-byte BE length header in 512 B IN) | **Implemented** (`biometric.py`) |

## 3. Recovered `ExecuteCmd_ext` (`0xF8`) Biometric Sub-Opcode Table (`DiskImage.dll` + `UserTool.exe`)

All 18 `ExecuteCmd_ext` call sites in `UserTool.exe` (`0x00413d40..0x00414d40`) and all `DiskImage.dll` wrappers are now mapped:

| Sub-Opcode | Payload Len | `flag` (`cdb[6]`) | Source / Role | Status |
|---|---:|---:|---|---|
| `0x02` | 1 B | `0` | **`DetectFinger`** (`DiskImage.dll` `0x4730`, `UserTool.exe` `0x413ef0`) — Poll finger presence | **Implemented** (`detect_finger`) |
| `0x03` | 1 B | `0` | `UserTool.exe` `0x414c60` (paired with `0x04` during biometric capture/verify) | Mapped (payload confirmed; semantics via USBPcap) |
| `0x04` | 1 B | `0` | `UserTool.exe` `0x414920` (paired with `0x03`) | Mapped (payload confirmed; semantics via USBPcap) |
| `0x05` | 23 B (`0x17`) | `0` | `UserTool.exe` `0x414570` (22-byte user/slot query) | Mapped |
| `0x06` | 6 B | `0` | `UserTool.exe` `0x413e60` (5-byte parameter command) | Mapped |
| `0x07` | 6 B | `1` (`0x57`) | `UserTool.exe` `0x413f70` (5-byte write/commit command) | Mapped |
| `0x08` | 23 B (`0x17`) | `1` (`0x57`) | `UserTool.exe` `0x414400` (22-byte write/enroll slot entry) | Mapped |
| `0x09` | 133 B (`0x85`) | `0` | `UserTool.exe` `0x4144a0` (4-byte header + 128-byte string metadata) | Mapped |
| `0x0A` | 33 B (`0x21`) | `0` | `UserTool.exe` `0x414a70` (32-byte key/SHA-256 hash payload) | Mapped |
| `0x0B` | 1 B | `0` | `UserTool.exe` `0x414830` (1-byte query/control) | Mapped |
| `0x0C` | 7 B | `0` | **`Reboot`** (`DiskImage.dll` `0x4ad0`, `UserTool.exe` `0x4149e0`) — `0x0C` + `"123456"` | **Implemented** (`reboot_device`) |
| `0x0D` | 1 B | `0` | **`UpShowImage` Phase 1** (`DiskImage.dll` `0x47b0`) — Trigger/poll raw sensor image (80 ms loop) | **Implemented** (`capture_finger_image_poll`) |
| `0x0E` | 3 B | `0` | **`UpShowImage` Phase 2** (`DiskImage.dll` `0x47b0`) — Read 160×160 grayscale image chunks | **Implemented** (`read_finger_image_chunk`) |
| `0x0F` | 1 B | `0` | `UserTool.exe` `0x413dc0` (1-byte query) | Mapped |
| `0xAA` | 1 B | `0` | **`VrfAuth`** (`DiskImage.dll` `0x4b60`, `UserTool.exe` `0x414be0`) — Verify auth status | **Implemented** (`verify_auth_status`) |
| `0xAB` | 1 B | `0` | `UserTool.exe` `0x4146f0` (1-byte auth/status query) | Mapped |
| `0xAC` | 257 B (`0x101`) | `0` | `UserTool.exe` `0x414ce0` (256-byte data block transfer) | Mapped |
| `0xB0` | `1 + N` B | `0` | **`PassThroughCMD`** (`DiskImage.dll` `0x4a20`) — Inner pass-through command | **Implemented** (`pass_through_cmd`) |
| `0xFF` | 1 B | `0` | `UserTool.exe` `0x414780` (1-byte reset/status command) | Mapped |

## 4. Remaining Wire-Verification Items

With the complete static opcode table above, only **live wire confirmation** remains:
1. Capture a single clean Windows USBPcap session (`captures/`) of: fingerprint verify/unlock + list users + (optional) enroll/delete, and run `anchuan-ctl parse-capture` to confirm the exact byte values for `0x03`/`0x04`/`0x05`/`0x06`/`0x07`/`0x08`/`0x09`/`0x0A`.
2. Run `lsusb -v -d abcd:1000` and `lsscsi -g` on Linux to confirm `/dev/sg*` LUN indexing and post-unlock SCSI rescan behavior.
