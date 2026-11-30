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
| **Idle Auto-Lock** | PrivDisk (`LUN 1`) autonomously locks and the device may stall after an idle timeout; subsequent biometric verification re-exposes PrivDisk | Live hardware observation |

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
| User / Admin Password Verify | `VerifyPassword` (`0x37d0`), `VerifyAdminPassword` (`0x3770`), `CheckInSD` (`0x1560`), `SetPassword` (`0x3580`) | `FB 21` / `FB 40` / `FB 22` / `FB 23` (OUT `sectors * 512` B) | **Implemented** (`cdb.py` + `calc_trans_key`) |
| Data / Seed Key Challenge | `GetDataKey` (`0x1fb0`), `GetSeedKey` (`0x2780`) | `FB 26` / `FB 46` (IN `sectors * 512` B) | **Implemented** (`build_get_data_key`, `build_get_seed_key`) |
| Verification Mode Config | `SetVerifyMethod` (`0x35e0`), `SetVerifyMethod_ex` (`0x3640`) | `FB 13 00/55 ... <mode>` (`0x5A`=pw, `0xA5`=fp, 1 B IN) | **Implemented** |
| PrivDisk Unlock / Enable / Lock | `UnlockDisk` (`0x3700`), `EnableHiddenDisk` (`0x1810`), `LogoutSD` (`0x2860`) | `FB 42` / `FB 10` / `FB 25` | **Implemented** |
| COS APDU Tunnel | `CmdDll.dll::SendCosCmd` (`0x33c0`) | `F7 00..00` (16 B CDB, 2-phase OUT → IN) | **Implemented** |
| Biometric / Vendor Tunnel | `CmdDll.dll::ExecuteCmd` (`0x1a80`) + `DiskImage.dll::ExecuteCmd_ext` (`0x4010`) | `F8 00..[57]..` (12 B CDB, 2-byte BE length header in 512 B IN) | **Implemented** (`biometric.py`) |

## 3. Recovered `ExecuteCmd_ext` (`0xF8`) Biometric Sub-Opcode Table (`DiskImage.dll` + `UserTool.exe`)

All 19 `ExecuteCmd_ext` sub-opcodes—covering all 18 call sites in `UserTool.exe` (`0x00413d40..0x00414d74`) plus `DiskImage.dll::PassThroughCMD` (`0xB0`, RVA `0x4a20`)—are decoded and implemented in `src/anchuan_sccii/protocol/biometric.py`:

| Sub-Opcode | Request Layout (`len`) | `flag` (`cdb[6]`) | Response Body `[status, ...]` | Source / Confirmed Role | Status |
|---|---:|---:|---|---|---|
| `0x02` | `[0x02]` (1 B) | `0` | `[status, present:u8]` | **`DetectFinger`** (`DiskImage.dll` `0x4730`, `UserTool.exe` `0x413ef0`) — Poll finger presence | **Implemented** (`detect_finger`) |
| `0x03` | `[0x03]` (1 B) | `0` | `[status, user_id:4B]` | **`VerifyFinger`** (`UserTool.exe` `0x414c60`, callers `0x405773`/`0x409dfe`) — 1:N fingerprint match | **Implemented** (`verify_finger`) |
| `0x04` | `[0x04]` (1 B) | `0` | `[status, rec[18]*N]` (`fid:u8, role:u8, name:16B`) | **`ListFingers`** (`UserTool.exe` `0x414920`, `0x40d97d`) — List enrolled fingerprint slots (max 10) | **Implemented** (`list_fingers`) |
| `0x05` | `[0x05, uid:4B, fid, role, name:16B]` (23 B) | `0` | `[status]` | **`UpdateFingerInfo`** (`UserTool.exe` `0x414570`, unused SDK wrapper) | **Implemented** (`update_finger_info`) |
| `0x06` | `[0x06, uid:4B, fid:u8]` (6 B) | `1` (`0x57`) | `[status]` | **`DeleteFinger`** (`UserTool.exe` `0x413e60`, callers `0x40bec7`/`0x40bf7d`) — Delete enrolled slot | **Implemented** (`delete_finger`) |
| `0x07` | `[0x07, uid:4B, step:u8]` (6 B, `1..6`) | `1` (`0x57`) | `[status]` | **`EnrollFingerStep`** (`UserTool.exe` `0x413f70`, callers `0x404de3`/`0x40d442`) — Capture enrollment press `1..6` | **Implemented** (`enroll_finger_step`) |
| `0x08` | `[0x08, uid:4B, fid, role, name:16B]` (23 B) | `1` (`0x57`) | `[status]` | **`EnrollFingerCommit`** (`UserTool.exe` `0x414400`, callers `0x405283`/`0x40d63e`) — Save enrolled template & label | **Implemented** (`enroll_finger_commit`) |
| `0x09` | `[0x09, uid:4B, text:128B]` (133 B) | `0` | `[status]` | **`WriteUserNote`** (`UserTool.exe` `0x4144a0`, unused SDK wrapper) — 128-byte string metadata | **Implemented** (`write_user_note`) |
| `0x0A` | `[0x0A, f1:16B, f2:8B, f3:8B]` (33 B) | `0` | `[status]` | **`SetModuleConfig`** (`UserTool.exe` `0x414a70`, unused SDK wrapper) — 32-byte (16+8+8) config write | **Implemented** (`set_module_config`) |
| `0x0B` | `[0x0B]` (1 B) | `0` | `[status, f1:16B, f2:8B, f3:8B, f4:32B]` (65 B) | **`GetModuleConfig`** (`UserTool.exe` `0x414830`, unused SDK wrapper) — 64-byte config read | **Implemented** (`get_module_config`) |
| `0x0C` | `[0x0C, "123456"]` (7 B) | `0` | `[status]` | **`Reboot`** (`DiskImage.dll` `0x4ad0`, `UserTool.exe` `0x4149e0`) — Reboot device | **Implemented** (`reboot_device`) |
| `0x0D` | `[0x0D]` (1 B) | `0` | `[status]` | **`UpShowImage` Phase 1** (`DiskImage.dll` `0x47b0`, `UserTool.exe` `0x413d40`) — Trigger/poll raw sensor image | **Implemented** (`capture_finger_image_poll`) |
| `0x0E` | `[0x0E, off_hi, off_lo]` (3 B) | `0` | `[status, pixels...]` | **`UpShowImage` Phase 2** (`DiskImage.dll` `0x47b0`, `UserTool.exe` `0x414b20`) — Read 160×160 grayscale image chunks | **Implemented** (`read_finger_image_chunk`) |
| `0x0F` | `[0x0F]` (1 B) | `0` | `[status, enrolled_flag:u8]` | **`GetEnrollState`** (`UserTool.exe` `0x413dc0`, caller `0x410e56`) — Query whether fingerprints are enrolled | **Implemented** (`get_enroll_state`) |
| `0xAA` | `[0xAA]` (1 B) | `0` | `[status]` | **`VrfAuth`** (`DiskImage.dll` `0x4b60`, `UserTool.exe` `0x414be0`) — Verify auth status | **Implemented** (`verify_auth_status`) |
| `0xAB` | `[0xAB]` (1 B) | `0` | `[status, challenge:16B]` | **`GetAuthChallenge`** (`UserTool.exe` `0x4146f0`, unused SDK wrapper) — 16-byte auth/status read | **Implemented** (`get_auth_challenge`) |
| `0xAC` | `[0xAC, block:256B]` (257 B) | `0` | `[status]` | **`WriteAuthBlock`** (`UserTool.exe` `0x414ce0`, unused SDK wrapper) — 256-byte block write | **Implemented** (`write_auth_block`) |
| `0xB0` | `[0xB0, inner...]` (`1 + N` B) | `0` | `[status, inner_resp...]` | **`PassThroughCMD`** (`DiskImage.dll` `0x4a20`) — Inner pass-through command | **Implemented** (`pass_through_cmd`) |
| `0xFF` | `[0xFF]` (1 B) | `0` | `[status, info_bytes...]` | **`GetModuleInfo`** (`UserTool.exe` `0x414780`, unused SDK wrapper) — Variable-length module info query | **Implemented** (`get_module_info`) |

## 4. Live Verification Status & Remaining Wire-Verification Items

### Completed Live Linux Hardware Verification
- **Linux `SG_IO` Transport & `sysfs` Discovery:** Verified unprivileged on Linux kernel 7.3 (`/dev/sg3`, `VID 0xABCD`, `PID 0x1000`, `AisinoChip UDisk Ver0.3.9.5_8064_ofilm`) with sub-millisecond per-command latency (`0.2–0.4 ms`) for `TestReady` (`0x00`), `INQUIRY` (`0x12`), `GetFirmwareVer` (`0xFC 0x00`), `GetDiskLun` (`0xFC 0x02`), `GetSN` (`0xFC 0x04`), `DetectFinger` (`0xF8 0x02`), and `VrfAuth` (`0xF8 0xAA`).
- **Hardware Lock State Semantics:** Confirmed that upon cold USB attachment, `LUN 1` (`privdisk`, `/dev/sdc`) reports `0 B` until authenticated, and transitions to full capacity (`49.9 G`) upon Match-on-Chip verification.

### Remaining Wire-Verification Items
With the static opcode table and Linux transport verified, the following optional wire-level confirmations remain:
1. Capture a clean USB traffic trace (`USBPcap` on Windows or `usbmon` on Linux into `captures/`) covering `CheckInSD` password unlock, `ListFingers` (`0x04`), `EnrollFingerStep`/`Commit` (`0x07`/`0x08`), and `DeleteFinger` (`0x06`), and inspect with `anchuan-ctl parse-capture` to cross-validate exact response status bytes on live firmware.
2. Validate `GetDiskInfoTable` (`0xFC 0x20`) and `GetModuleConfig` (`0xF8 0x0B`) internal byte-field semantics against live device dumps.
