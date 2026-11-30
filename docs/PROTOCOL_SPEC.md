# Anchuan SCCII USB Key — Recovered SCSI Protocol Specification

> **Source**: Read-only static x86 disassembly (`pefile` + `capstone`) of vendor binaries `DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`, and `UserTool.exe` from the device's read-only virtual CD-ROM (`LUN 2`).
> **Target Hardware**: Anchuan SCCII USB Fingerprint Key / PrivDisk (`VID 0xABCD`, `PID 0x1000`, USB Mass Storage BOT `08:06:50`).

---

## 1. Evidence & Confidence Taxonomy

Every claim in this specification is tagged with its verification level:

| Tag | Meaning |
|---|---|
| **[OBSERVED]** | Directly verified from x86 machine code instructions, immediate constants, stack offsets, and IAT calls in `DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`, or `UserTool.exe`. |
| **[INFERRED]** | Logical semantic interpretation derived from export names, parameter widths, and standard SCSI / ISO 7816-4 conventions; pending live USBPcap wire verification. |

---

## 2. Transport Layer (`DEVICEIO.dll`)

- **Binary**: `DEVICEIO.dll` — PE32 (x86, `0x014C`), `ImageBase = 0x10000000` **[OBSERVED]**.
- **Device Opening (`InitDiskByName`, ord 2, RVA `0x0014a0`)** **[OBSERVED]**:
  - Opens `\\.\<DriveLetter>:` (when char >= `'A'`) or `\\.\PHYSICALDRIVE<n>` (when char < `'A'`) via `KERNEL32.dll!CreateFileA` with:
    - `dwDesiredAccess = 0xC0000000` (`GENERIC_READ | GENERIC_WRITE`)
    - `dwShareMode = 0x00000003` (`FILE_SHARE_READ | FILE_SHARE_WRITE`)
    - `dwCreationDisposition = 3` (`OPEN_EXISTING`)
  - Immediately issues a 6-byte SCSI `INQUIRY` (`12 00 00 00 24 00`, 36 bytes `DATA_IN`) via internal helper `sub_1340` (RVA `0x001340`), storing Vendor (bytes `8..15`), Product (bytes `16..31`), and Revision (bytes `32..35`) into the `0xE8`-byte device context struct.

### 2.1 `SendDeviceCmd` Calling Convention & Dispatch

- **Export**: `SendDeviceCmd` (ord 4, RVA `0x0012c0`, `__stdcall`, `ret 0x1c` — 7 DWORD arguments) **[OBSERVED]**:
  ```c
  BOOL __stdcall SendDeviceCmd(
      void*          hDev,            // [esp+0x04] device context; Win32 HANDLE at [hDev+0x04]
      const uint8_t* pCdb,            // [esp+0x08] pointer to SCSI CDB bytes
      uint32_t       cdbLen,          // [esp+0x0C] CDB length (6, 12, or 16)
      uint32_t       dataLen,         // [esp+0x10] transfer byte count
      void*          pDataBuf,        // [esp+0x14] data buffer (IN or OUT)
      uint8_t        direction,       // [esp+0x18] 0=DATA_OUT, 1=DATA_IN, 2=UNSPECIFIED
      uint32_t*      pBytesReturned   // [esp+0x1C] optional output DWORD
  );
  ```
- Dispatches on global transport mode `[0x10009e88]`; the default Windows NT/2000+ path calls `sub_1720` (RVA `0x001720`) **[OBSERVED]**.

### 2.2 `DeviceIoControl` & `SCSI_PASS_THROUGH` Setup (`sub_1720`, RVA `0x001720`)

- **IOCTL Code**: `0x0004D004` = **`IOCTL_SCSI_PASS_THROUGH`** (at RVA `0x0017f9`) **[OBSERVED]**.
  - Note: On Windows, `IOCTL_SCSI_PASS_THROUGH_DIRECT` (`0x0004D014`) produces identical USB Mass Storage BOT CBW/CSW wire frames without the inline buffer copy limit. On Linux, `SG_IO` (`0x2285`) on `/dev/sg*` is the direct equivalent.
- **Stack Buffer Layout (`0x21050` bytes zeroed at `esp+0x18`)** **[OBSERVED]**:

| Offset | Field | Value Set by `sub_1720` |
|---:|---|---|
| `0x00` | `Length` (`uint16`) | `0x002C` (44 bytes, x86 `SCSI_PASS_THROUGH`) |
| `0x03` | `PathId` (`uint8`) | `0x00` |
| `0x04` | `TargetId` (`uint8`) | `0x00` |
| `0x05` | `Lun` (`uint8`) | `0x00` |
| `0x06` | `CdbLength` (`uint8`) | `cdbLen` (`6`, `12`, or `16`) |
| `0x07` | `SenseInfoLength` (`uint8`) | `0x18` (24 bytes) |
| `0x08` | `DataIn` (`uint8`) | `0` = `SCSI_IOCTL_DATA_OUT`, `1` = `SCSI_IOCTL_DATA_IN`, `2` = `SCSI_IOCTL_DATA_UNSPECIFIED` |
| `0x0C` | `DataTransferLength` (`uint32`) | `dataLen` |
| `0x10` | `TimeOutValue` (`uint32`) | `0x2D` (**45 seconds**) |
| `0x14` | `DataBufferOffset` (`uint32`) | `0x50` (80 bytes) |
| `0x18` | `SenseInfoOffset` (`uint32`) | `0x30` (48 bytes) |
| `0x1C` | `Cdb[16]` | `cdbLen` bytes copied from `pCdb` |
| `0x30` | `SenseBuf[32]` | Copied to `[hDev + 0x44]` after `DeviceIoControl` |
| `0x50` | `DataBuf[0x21000]` | Inline data buffer (up to 135,168 bytes / 132 KiB) |

- **Sense Evaluation (`sub_13a0`, RVA `0x0013a0`)** **[OBSERVED]**:
  - Reads `SenseKey = SenseBuf[2] & 0x0F`, `ASC = SenseBuf[12]`, `ASCQ = SenseBuf[13]`.
  - Computes `(SenseKey << 16) | (ASC << 8) | ASCQ`.
  - `sub_1720` returns `1` (success) **iff** `DeviceIoControl` returned non-zero **and** packed sense == `0x000000`.

---

## 3. Protocol Command Layer (`CmdDll.dll`)

- **Binary**: `CmdDll.dll` — PE32 (x86, `0x014C`), `ImageBase = 0x10000000` **[OBSERVED]**.
- **Transport Thunk**: All protocol exports call `0x10004094` (`jmp dword ptr [0x1003d008]` -> `DEVICEIO.dll!SendDeviceCmd`) **[OBSERVED]**.
- **Vendor Opcode Families**: Four vendor-specific SCSI opcodes were recovered: **`0xF7`**, **`0xF8`**, **`0xFB`**, and **`0xFC`**, plus standard SCSI **`0x00`** (`TEST UNIT READY`) and **`0x12`** (`INQUIRY`).

### 3.1 Recovered SCSI CDB Table

| Export | Ord | RVA | CDB Len | Dir | Data Len | CDB Byte Layout (Hex) | Confidence |
|---|---:|---|---:|---|---:|---|---|
| `TestReady` | 59 | `0x0036a0` | 6 | IN (0 B) | `0` | `00 00 00 00 00 00` | **[OBSERVED]** |
| `GetFirmwareVer` | 28 | `0x002210` | 12 | IN | `512` (`0x200`) | `FC 00 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `GetDiskLun` | 24 | `0x002070` | 12 | IN | `1` | `FC 02 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `GetSN` (`DiskImage.dll`) | 27 | `0x004be0` | 12 | IN | `16` | `FC 04 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `GetDiskInfoTable` | 23 | `0x002010` | 12 | IN | `512` (`0x200`) | `FC 20 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `EnableHiddenDisk` | 12 | `0x001810` | 12 | IN (0 B) | `0` | `FB 10 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `SetVerifyMethod` | 57 | `0x0035e0` | 12 | IN | `1` | `FB 13 00 00 00 00 <mode> 00 00 00 00 00` (`0x5A`=pw, `0xA5`=fp) | **[OBSERVED]** |
| `SetVerifyMethod_ex` | 58 | `0x003640` | 12 | IN | `1` | `FB 13 55 00 00 00 <mode> 00 00 00 00 00` (`0xA5`=fp) | **[OBSERVED]** |
| `VerifyPassword` | 63 | `0x0037d0` | 12 | OUT | `sectors * 512` | `FB 21 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `CheckInSD` | 7 | `0x001560` | 12 | OUT | `sectors * 512` | `FB 22 00 00 00 00 <1 if flag==0 else 0> 00 00 00 00 00` | **[OBSERVED]** |
| `SetPassword` | 56 | `0x003580` | 12 | OUT | `sectors * 512` | `FB 23 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `LogoutSD` | 39 | `0x002860` | 12 | IN (0 B) | `0` | `FB 25 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `GetDataKey` | 21 | `0x001fb0` | 12 | IN | `sectors * 512` | `FB 26 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `VerifyAdminPassword` | 62 | `0x003770` | 12 | OUT | `sectors * 512` | `FB 40 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `UnlockDisk` | 60 | `0x003700` | 12 | IN (0 B) | `0` | `FB 42 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `GetSDState` | 34 | `0x002730` | 12 | IN | `1` | `FB 44 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `GetSeedKey` | 35 | `0x002780` | 12 | IN | `sectors * 512` | `FB 46 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |
| `ExecuteCmd` | 17 | `0x001a80` | 12 | OUT -> IN | `inLen` -> `512` | `F8 00 00 00 00 00 <0x57\|0x00> 00 00 00 00 00` | **[OBSERVED]** |
| `SendCosCmd` | 51 | `0x0033c0` | 16 | OUT -> IN | `cmdLen` -> `respLen` | `F7 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00` | **[OBSERVED]** |

> **Note on zero-length commands**: `TestReady`, `EnableHiddenDisk`, `LogoutSD`, and `UnlockDisk` pass `direction = 1` (`DATA_IN`) with `dataLen = 0` and `pDataBuf = NULL` to `SendDeviceCmd` **[OBSERVED]**. On Linux `SG_IO`, `SG_DXFER_NONE` (`-1`) with `dxfer_len = 0` is used for zero-length transfers.

---

## 4. Two-Phase Tunneling Protocols

### 4.1 `SendCosCmd` — COS / Smartcard APDU Tunnel (Opcode `0xF7`, RVA `0x0033c0`) **[OBSERVED]**

`SendCosCmd` tunnels arbitrary Chip Operating System (COS) command/response payloads (e.g., ISO 7816-4 APDUs or biometric controller frames **[INFERRED]**) over two back-to-back 16-byte SCSI commands:

1. **Phase 1 — Command Write (`DATA_OUT`, `direction = 0`)**:
   - **CDB (16 bytes)**: `F7 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`
   - **Data Out**: `cmdLen` bytes (`uint16_t` parameter at `[ebp+0x14]`) from `pCmdBuf` (`[ebp+0x10]`).
   - If Phase 1 fails (`eax == 0`), `SendCosCmd` aborts and returns `-1` (`0xFFFFFFFF`).
2. **Phase 2 — Response Read (`DATA_IN`, `direction = 1`)**:
   - **CDB (16 bytes)**: identical `F7 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`
   - **Data In**: `respLen` bytes (`uint16_t` parameter at `[ebp+0x1C]`) into `pRespBuf` (`[ebp+0x18]`).
   - Returns `-1` on failure, non-zero (`1`) on success.

### 4.2 `ExecuteCmd` — General Command Tunnel (Opcode `0xF8`, RVA `0x001a80`) **[OBSERVED]**

`ExecuteCmd` uses a 12-byte CDB for a 2-phase write-then-read exchange:

1. **CDB Construction**:
   - `cdb[0] = 0xF8`, `cdb[1..5] = 0x00`
   - `cdb[6] = 0x57` (`'W'`) if `flag == 1` (`[ebp+0x1C] == 1`), else `0x00`
   - `cdb[7..11] = 0x00`
2. **Phase 1 — Write (`DATA_OUT`, `direction = 0`)**:
   - Sends `inLen` (`[ebp+0x10]`) bytes from `pInBuf` (`[ebp+0x0C]`).
3. **Phase 2 — Read (`DATA_IN`, `direction = 1`)**:
   - Sends the same 12-byte CDB and reads exactly `512` (`0x200`) bytes into an internal stack buffer, then copies all 512 bytes to `pOutBuf` (`[ebp+0x14]`) and writes `bytesReturned` to `*pOutLen` (`[ebp+0x18]`).
4. **`DiskImage.dll::ExecuteCmd_ext` Response Framing (RVA `0x004010`)** **[OBSERVED]**:
   - Wraps `ExecuteCmd` for biometric and module-management sub-opcodes (`0x02`–`0x0F`, `0xAA`, `0xAB`, `0xAC`, `0xB0`, `0xFF`; see [FEATURE_MATRIX.md](FEATURE_MATRIX.md) for the complete 19-opcode table).
   - The 512-byte Phase 2 response buffer begins with a **2-byte big-endian payload length prefix**: `resp_len = (buf[0] << 8) | buf[1]`, followed by `body = buf[2 : 2 + resp_len]`, where `body[0]` is the command status byte (`0x00` = success) and `body[1:]` carries sub-opcode-specific response fields.

---

## 5. Authentication & PrivDisk Lifecycle

### 5.1 Password Authentication, `CalcTransKey`, and `CheckInSD` **[OBSERVED]**

Recovered from `UserTool.exe` (`0x00406fb0..0x00407076`) and `DiskImage.dll` (`CalcTransKey` @ `0x100044d0`, `sub_100041b0`, `des_crypt` @ `0x10001940`):

1. **Select Password Mode**: `SetVerifyMethod(hDev, 0x5A, &status)` (`FB 13 00 00 00 00 5A ...`).
2. **Fetch 512-byte Challenge/Seed**: `GetDataKey(hDev, seed_512, sectors=1)` (`FB 26 ...`, 512 B IN).
3. **Derive 32-byte Transport Key (`CalcTransKey(password, seed_512, out_32, max_len=0x80)`)**:
   - `digest = SHA256(password_bytes + seed_512[0:512])`
   - `iterations = reduce(xor, digest)` (`0..255`, XOR of all 32 digest bytes)
   - Repeat `iterations` times: `digest = SHA256(password_bytes + digest)`
   - Output: `trans_key[0:32]`.
4. **Encrypt Proof Block (`des_crypt(buf, buf, key_24, blocks=4, encrypt=1, mode=2)`)**:
   - `mode = 2` is 3-key **3DES-EDE-ECB** (`K1 = trans_key[8:16]`, `K2 = trans_key[16:24]`, `K3 = trans_key[24:32]`).
   - **Endianness Quirk (`0x10001000` / `0x10001620`)**: `DiskImage.dll::des_crypt` casts each 8-byte key and 8-byte data block directly to x86 little-endian `uint32_t[2]` before indexing bits MSB-first (`0x80000000 >> (bit - 1)`), equivalent to byte-swapping every 4-byte word before and after standard FIPS 46-3 3DES-EDE-ECB.
   - Encrypts `trans_key[0:32]` (4 blocks of 8 bytes) in-place into `buf_512[0:32]` (leaving `buf_512[32:512]` from `GetDataKey`).
5. **Submit Credential**:
   - User login (`UserTool.exe` `0x0040b53b`): `CheckInSD(hDev, buf_512, sectors=1, flag=0)` (`FB 22 00 00 00 00 01 ...`, 512 B OUT) — **verified on live hardware to authenticate and unlock PrivDisk (`LUN 1`) in a single step** (a wrong password returns `status=0x02, sense=0x090100`; issuing a redundant `UnlockDisk` afterward returns `sense=0x090200`).
   - Default-password check (`UserTool.exe` `0x0040706b`): `CheckInSD(hDev, buf_512, sectors=1, flag=1)` (`FB 22 00 00 00 00 00 ...`, 512 B OUT).
   - Note: `VerifyPassword` (`FB 21`), `VerifyAdminPassword` (`FB 40`), `SetPassword` (`FB 23`), and `CheckInSD` (`FB 22`) all compute transfer length as `(uint16_t)sectorCount << 9` (`sectorCount * 512` bytes).

### 5.2 Verification Method & Secure Disk State

- **`SetVerifyMethod` (`FB 13 00 00 00 00 <mode> ...`)** & **`SetVerifyMethod_ex` (`FB 13 55 00 00 00 <mode> ...`)** **[OBSERVED]**:
  - `cdb[2] = 0x55` distinguishes the extended variant (`_ex`).
  - `cdb[6] = mode`: **`0x5A`** = password verification (`UserTool.exe` `0x00406fd7`), **`0xA5`** = fingerprint verification (`UserTool.exe` `0x0041238a` & `0x004123b5`).
  - Returns a 1-byte status payload.
- **`GetSDState` (`FB 44 ...`)** **[OBSERVED]**:
  - Reads 1 byte indicating Secure Disk (PrivDisk) state (e.g., locked vs. unlocked **[INFERRED]**).
- **`UnlockDisk` (`FB 42 ...`)** / **`EnableHiddenDisk` (`FB 10 ...`)** / **`LogoutSD` (`FB 25 ...`)** **[OBSERVED]**:
  - Zero-payload control commands toggling PrivDisk / hidden partition access after authentication **[INFERRED]**.

### 5.3 Hardware Idle Auto-Lock & Unexpected USB Disconnect **[OBSERVED ON HARDWARE]**

- **Observed Hardware Behavior**: After an idle period, the USB token firmware may autonomously lock PrivDisk (`LUN 1`) and/or reset its USB connection. Once auto-locked, `LUN 1` disappears / becomes unmountable until the user re-authenticates (placing an enrolled finger on the sensor or re-verifying password).
- **Firmware / `CmdDll.dll` Support**:
  - `CmdDll.dll` has **no** dedicated keepalive/heartbeat export; instead, `GetSDState` (`FB 44`, RVA `0x002730`) polls the live 1-byte lock state, and `TestReady` (`00`, RVA `0x0036a0`) checks media readiness **[OBSERVED]**.
  - On Linux, the userspace session layer (`anchuan_sccii.session.UnlockedPrivDisk.ensure_unlocked()`) polls `GetSDState` and raises `SessionExpiredError` (auto-lock) or `DeviceDisconnectedError` (USB reset), enabling deterministic state downgrade back to `ConnectedDevice` or `DisconnectedDevice` for clean re-authentication.

---

## 6. Cross-Platform Linux Mapping

| Windows (`DEVICEIO.dll`) | Linux (`SG_IO` on `/dev/sg*`) |
|---|---|
| `CreateFileA("\\\\.\\E:", GENERIC_READ\|WRITE, ...)` | `open("/dev/sgX", O_RDWR)` |
| `IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`) | `SG_IO` (`0x2285`) |
| `DataIn = 0` (`SCSI_IOCTL_DATA_OUT`) | `dxfer_direction = SG_DXFER_TO_DEV` (`-2`) |
| `DataIn = 1` (`SCSI_IOCTL_DATA_IN`) | `dxfer_direction = SG_DXFER_FROM_DEV` (`-3`) |
| `DataIn = 2` or `dataLen == 0` | `dxfer_direction = SG_DXFER_NONE` (`-1`) |
| `TimeOutValue = 45` (seconds) | `timeout = 45000` (milliseconds) |
| Sense check: `SenseBuf[2] & 0x0F`, `[12]`, `[13]` | Identical fixed-format SCSI sense buffer |
