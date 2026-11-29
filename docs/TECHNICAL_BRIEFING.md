# Technical Briefing: Linux Interoperability & Protocol Analysis for USB Fingerprint & Cryptographic Token ("安创SCCII USB Key")

## 1. Context & Objective

- **Device Identifier String:** `"安创SCCII USB Key开发"` (Anchuan SCCII USB Key Development)
- **Hardware Type:** Composite USB security token / PrivDisk combining a cryptographic USB Key and an integrated fingerprint sensor.
- **Current Status:** Works on Windows 11 via vendor utilities/drivers (`UserTool.exe`, `CmdDll.dll`, `DEVICEIO.dll`, `DiskImage.dll` on the embedded virtual CD-ROM); no official Linux driver or SDK is available from the vendor.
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

## 5. Implementation Roadmap

1. Complete static analysis of the vendor `UserTool` binaries (`DEVICEIO.dll`, `CmdDll.dll`, `UserTool.exe`) using REA to recover exact SCSI CDB layouts, opcodes, and command/response structures.
2. Correlate static findings with live USBPcap captures on Windows 11 (device init, fingerprint verify/unlock, enroll, lock) and Linux `lsusb -v -d abcd:1000` output.
3. Build a minimal Linux userspace prototype in Python (`tools/`) reproducing device detection, status query, fingerprint verification, and PrivDisk unlock over Linux `SG_IO`.
4. Package as a clean Linux CLI tool and/or `libfprint` / PAM integration.
