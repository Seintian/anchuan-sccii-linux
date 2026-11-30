# Technical Briefing: Linux Interoperability & Protocol Analysis for USB Fingerprint & Cryptographic Token ("安创SCCII USB Key")

## 1. Context & Objective

- **Device Identifier String:** `"安创SCCII USB Key开发"` (Anchuan SCCII USB Key Development)
- **Hardware Type:** Composite USB security token / PrivDisk combining a cryptographic USB Key and an integrated fingerprint sensor.
- **Current Status:** Officially supported only on Windows via vendor binaries (`UserTool.exe`, `CmdDll.dll`, `DEVICEIO.dll`, `DiskImage.dll` on the embedded virtual CD-ROM); no official Linux driver or SDK is distributed by the vendor. Full Linux userspace interoperability is now implemented and hardware-verified in this repository (`anchuan-sccii-linux` v0.2.0, CLI `anchuan-ctl`).
- **Goal:** Implement Linux userspace support (for PrivDisk unlock, fingerprint management/authentication, and/or cryptographic operations) by identifying the USB/SCSI transport protocol and mapping commands to standard Linux frameworks (`SG_IO` / `libusb`, `libfprint`, `pcsc-lite`, etc.).

## 2. Hardware & Protocol Architecture Overview

Chinese commercial USB Keys with integrated fingerprint readers typically use one of the following USB transport architectures to avoid requiring custom kernel drivers on Windows ("driverless" / 免驱 design):

- **A. USB HID (Class `0x03`):** Commands encapsulated in 64-byte or 512-byte HID reports.
- **B. USB Mass Storage / SCSI Pass-Through (Class `0x08`):** The device enumerates as a USB Mass Storage device (with a virtual CD-ROM storing the Windows utility) and accepts custom vendor SCSI Command Descriptor Blocks (CDBs, e.g., opcodes `0xE0`–`0xFF`) to tunnel biometric / PrivDisk / APDU commands. **Confirmed for this device (`VID 0xABCD`, `PID 0x1000`, Class `0x08`, SubClass `0x06`, Protocol `0x50`).**
- **C. USB CCID (Class `0x0B`):** Standard smart card transport supported by `pcsc-lite`.
- **D. Vendor-Specific Bulk/Interrupt (Class `0xFF`):** Raw packet communication over `libusb`.

## 3. Biometric Sensor Operation Modes

- **Match-on-Chip (MoC):** The sensor and secure element capture, extract minutiae, store templates, and verify fingerprints inside the hardware. The host sends high-level control commands (Enroll, Verify, ListTemplates, Delete, Unlock PrivDisk) and receives status codes.
- **Host-Based Matching:** The sensor streams raw grayscale/capacitive image frames to the host for reconstruction and matching.

## 4. Target Linux Subsystems & Libraries

- **Low-Level SCSI / USB Access:** Linux `SG_IO` ioctl (`/dev/sg*`), `sg3_utils` (`sg_raw`), or `libusb-1.0` (`pyusb`).
- **Fingerprint Authentication:** `libfprint` / `fprintd` or standalone CLI / PAM module.
- **Cryptographic Operations:** `pcsc-lite`, OpenSC / GmSSL (if SKF/PKCS#11 is present).

## 5. Implementation Status & Future Work

1. **Completed — Static Binary Analysis:** Full disassembly of `DEVICEIO.dll`, `CmdDll.dll`, `DiskImage.dll`, and `UserTool.exe` via REA (`rea-agents@6.10.1`), `pefile`, and `capstone` recovered all four vendor SCSI opcode families (`0xF7`, `0xF8`, `0xFB`, `0xFC`), the `CalcTransKey` + FIPS 46-3 3DES-EDE-ECB authentication derivation, and all 19 `0xF8` (`ExecuteCmd_ext`) biometric sub-opcodes ([PROTOCOL_SPEC.md](PROTOCOL_SPEC.md), [FEATURE_MATRIX.md](FEATURE_MATRIX.md)).
2. **Completed — Linux Userspace Driver & CLI (`v0.2.0`):** Implemented as a modular Python package (`src/anchuan_sccii/`) exposing `anchuan-ctl` with Linux `SG_IO` transport, `sysfs` multi-LUN auto-discovery, a linear Type-State session pipeline, and unprivileged `udev` rules (`udev/70-anchuan-sccii.rules`), verified on live Linux kernel 7.3 hardware.
3. **Optional Wire-Level Validation:** Cross-validate remaining write/enrollment status bytes and `GetDiskInfoTable` (`0xFC 0x20`) / `GetModuleConfig` (`0xF8 0x0B`) internal field layouts against live `USBPcap` / `usbmon` captures (`anchuan-ctl parse-capture`).
4. **Future Ecosystem Integration:** Optional `libfprint` / `fprintd` driver or PAM module integration atop the verified `0xF8` biometric transport layer.
