# Linux Deployment & Operational Guide

This guide describes the permanent, non-root Linux configuration and daily operational workflow for **Aisino / Anchuan SCCII** USB Fingerprint Keys and PrivDisk devices (Vendor ID `0xABCD`, reference Product ID `0x1000`, and manufacturer-family PIDs). For cross-platform requirements (Windows `SPTD`, macOS/`libusb` `PyUsbBotTransport`) and design details, consult [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Installation

Install the package and dependencies via [`uv`](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/Seintian/anchuan-sccii-linux.git
cd anchuan-sccii-linux
uv sync --all-extras
uv tool install --editable .
```

To enable the optional cross-platform `libusb` Bulk-Only Transport fallback (`--transport usb` / `usb://<vid>:<pid>[:<lun>]`), ensure `libusb-1.0` is installed and synchronize the `usb` extra (`uv sync --extra usb`, included in `--all-extras`).

---

## 2. Persistent Kernel Module (`sg`) & Non-Root `udev` Configuration

Modern Linux distributions (including Arch Linux and derivatives such as CachyOS) frequently omit the SCSI Generic (`sg`) kernel module from default boot configurations. Without `/dev/sg*` character nodes, the Linux block-layer SCSI filter (`scsi_verify_blk_ioctl`) rejects unprivileged vendor-specific opcodes (`0xF7`, `0xF8`, `0xFB`, `0xFC`) on `/dev/sr*` and `/dev/sd*` with `EPERM`.

Execute the following one-time configuration to enable persistent, unprivileged userspace access across reboots:

```bash
# Load the sg driver immediately and persist across reboots
sudo modprobe sg
echo sg | sudo tee /etc/modules-load.d/sg.conf

# Install udev rules granting session-scoped access (TAG+="uaccess") and plugdev group permissions for all Aisino/Anchuan devices (VID 0xABCD, any PID)
# Note: The 70- prefix ensures evaluation prior to systemd's 73-seat-late.rules so TAG+="uaccess" ACLs are applied.
sudo cp udev/70-anchuan-sccii.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

The provided rule file ([udev/70-anchuan-sccii.rules](../udev/70-anchuan-sccii.rules)) matches `idVendor=="abcd"` across all manufacturer PIDs and applies `MODE="0660"`, `GROUP="plugdev"`, and `TAG+="uaccess"` across three kernel subsystems:
- `scsi_generic` (`/dev/sg*`): Primary unprivileged `SG_IO` transport for all three LUNs.
- `usb`: Raw USB device node access for low-level diagnostics.
- `hidraw*`: Fallback rule if the device enumerates a HID interface in an alternate firmware mode.

On headless or remote SSH sessions where `systemd-logind` seat ACLs (`uaccess`) are inactive, add the target user account to the `plugdev` group (`sudo usermod -aG plugdev "$USER"`). *(If existing `/dev/sg*` nodes do not immediately reflect the updated ACL, disconnect and reconnect the USB device once.)*

---

## 3. Device Discovery & Multi-LUN Verification

Verify that the kernel exposes all three Logical Unit Numbers (LUNs) and that the control LUN (`LUN 2`) is mapped to a `/dev/sg*` node:

```bash
anchuan-ctl discover
```

Representative topology:
- **LUN 0** (`public-disk`, block `/dev/sdb`): Unencrypted public flash partition.
- **LUN 1** (`privdisk`, block `/dev/sdc`): Hardware-gated PrivDisk (`0 B` while locked; full capacity once authenticated).
- **LUN 2** (`cdrom-control`, block `/dev/sr0`, generic `/dev/sgX`): Virtual CD-ROM (`UserTool`) — automatically targeted when supplying `auto` to `anchuan-ctl`.

---

## 4. Live Hardware Probe & Biometric Verification

Execute a non-destructive read-only probe (typical execution time on settled hardware: `~110 ms` end-to-end, `0.2–0.4 ms` per SCSI transaction):

```bash
anchuan-ctl probe auto
anchuan-ctl probe auto --json
```

Verified hardware telemetry (`AisinoChip UDisk Ver0.3.9.5_8064_ofilm`):
- `INQUIRY  : USB / Flash Drive (Rev 1.00, PDT 0x05)`
- `Firmware : AisinoChip UDisk Ver0.3.9.5_8064_ofilm`
- `LUN      : 2`
- `Finger   : NONE` (or `PRESENT` during sensor contact)
- `VrfAuth  : VERIFIED` / `LOCKED`

Inspect biometric module metadata and enrolled slots:

```bash
anchuan-ctl finger info auto
anchuan-ctl finger list auto
anchuan-ctl finger detect auto --poll --max-polls 30 --interval 0.25
```

---

## 5. Unlocking, Mounting, and Locking PrivDisk (`LUN 1`)

### 5.1 Autonomous Match-on-Chip Fingerprint Unlock (Default)

Because biometric verification executes internally on the token's secure element (Match-on-Chip), placing an enrolled finger directly on the capacitive sensor unlocks `LUN 1` autonomously in hardware—transitioning `/dev/sdc` from `0 B` to its full partition size—without requiring any CLI invocation.

Once unlocked, mount the PrivDisk partition in userspace via `udisks2`:

```bash
udisksctl mount -b /dev/sdc1
```

If the kernel does not automatically re-read the partition table after hardware unlock, trigger a targeted SCSI host rescan using the `rescan` path reported by `anchuan-ctl discover`:

```bash
echo "- - -" | sudo tee /sys/class/scsi_host/<hostN>/scan
```

### 5.2 Programmatic Unlock & Immediate Lock via `anchuan-ctl`

For password fallback, scripted biometric verification, or immediate software locking without physically removing the device:

```bash
# Password fallback (CheckInSD: CalcTransKey + 3DES-EDE-ECB challenge-response)
anchuan-ctl unlock auto --method checkin

# Scripted fingerprint verification (forces mode 0xA5, polls sensor, verifies, unlocks)
anchuan-ctl unlock auto --method finger --poll

# Clean unmount followed by immediate hardware lock back to 0 B
udisksctl unmount -b /dev/sdc1
anchuan-ctl lock auto
```

For the complete specification of all CLI subcommands, multi-device `--vid`/`--pid` filters, `--timeout`, `--transport`, and JSON schemas, refer to [CLI_REFERENCE.md](CLI_REFERENCE.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 6. Software-Layer Encryption Inside PrivDisk ([`privvault`](https://github.com/Seintian/privvault))

For defense-in-depth software encryption of directories stored on PrivDisk (e.g., `protected/`):

```bash
uv tool install git+https://github.com/Seintian/privvault
privvault status /run/media/$USER/<PRIVDISK_LABEL>/protected
privvault decrypt /run/media/$USER/<PRIVDISK_LABEL>/protected
```
