# Changelog

All notable changes to `anchuan-sccii-linux` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `anchuan_sccii.security` module providing constant-time secret comparison (`hmac.compare_digest`), `SecureBuffer`, and in-place `bytearray` / `ctypes` buffer zeroization.
- `python -m anchuan_sccii` and `python -m anchuan_sccii.cli` module entrypoints.

### Changed
- **Crypto**: Refactored pure-Python FIPS 46-3 DES/3DES to a data-oriented architecture with precomputed 8x64 fused SP-boxes, branchless O(1) E-expansion, byte-indexed `IP`/`FP` tables, LRU-cached subkeys, C-level `struct` 32-bit word swapping, and `SecureBuffer` wiping of `trans_key` intermediates.
- **Discovery**: Modularized `discovery.py` into `anchuan_sccii.discovery/{models,linux,windows,pyusb}` with bounded Farm task parallelism (`ThreadPoolExecutor`) for concurrent Windows drive SPTD probing.
- **CLI**: Modularized the 819-line `cli.py` into `anchuan_sccii.cli/{common,parser,spec,commands/{device,finger,security,capture}}`.
- **Transport & Protocol**: Centralized SCSI `execute()` argument validation in `transport.base`, added `finally:` ctypes buffer zeroization in `LinuxSgIoTransport` and `WindowsSptdTransport`, switched `MockScsiTransport` and CLI password confirmation to constant-time comparison, deduplicated 2-phase `cos.py` error handling, and adopted zero-copy `mmap` for `parse_usbpcap_file`.

## [0.2.0] - 2026-12-09

### Added
- Complete cross-platform userspace driver and `anchuan-ctl` CLI for Anchuan / AisinoChip SCCII USB Fingerprint Keys (`VID 0xABCD`).
- Full `0xF7` (`SendCosCmd`), `0xF8` (all 19 `ExecuteCmd_ext` biometric sub-opcodes), `0xFB` (auth & PrivDisk control), and `0xFC` (device/LUN/serial/firmware) SCSI protocol implementation.
- Zero-dependency pure-Python FIPS 46-3 DES / 3DES-EDE-ECB implementation and `CalcTransKey` (SHA-256) `CheckInSD` proof builder.
- Cross-platform transport layer: Linux `SG_IO` (`/dev/sg*`), Windows 32/64-bit `SPTD`, optional `pyusb` Bulk-Only Transport (`usb://<vid>:<pid>[:<lun>]`), and deterministic `MockScsiTransport`.
- Linear Type-State session pipeline (`DisconnectedDevice` -> `ConnectedDevice` -> `AuthenticatedDevice` -> `UnlockedPrivDisk`) with `DeviceProfileRegistry` (`AISINO_SCCII_V1` + wildcard `AISINO_FAMILY_GENERIC`).
- USBPcap / BOT CBW-CSW capture decoder (`anchuan-ctl parse-capture`).
- Linux non-root `udev` rules (`udev/70-anchuan-sccii.rules`) with `TAG+="uaccess"`.
- 100% statement and branch test coverage across Python 3.11–3.14 on Linux, Windows, and macOS (unit, integration, Hypothesis property, and E2E CLI suites).
- Automated supply-chain security: Dependabot (`uv` + `github-actions` with cooldowns and grouped minor/patch updates), hardened auto-merge workflow, GitHub Dependency Review, SHA-pinned Actions, CodeQL, Secret Scanning, and `SECURITY.md`.
- Dynamic Hatchling versioning and PEP 735 `[dependency-groups]` for clean distribution metadata.
- Tag-triggered GitHub Release workflow publishing wheel, sdist, and `SHA256SUMS.txt`.

[Unreleased]: https://github.com/Seintian/anchuan-sccii-linux/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Seintian/anchuan-sccii-linux/releases/tag/v0.2.0
