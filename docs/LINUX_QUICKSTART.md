# Linux Deployment & Operational Guide

This guide describes the permanent, non-root Linux configuration and daily operational workflow for the **Anchuan SCCII USB Fingerprint Key / PrivDisk** (`VID 0xABCD`, `PID 0x1000`).

---

## 1. Installation

Install the package and development dependencies via [`uv`](https://docs.astral.sh/uv/):

```bash
git clone git@github.com:Seintian/anchuan-sccii-linux.git
cd anchuan-sccii-linux
uv sync --all-extras
uv tool install --editable .
```

---

## 2. Persistent Kernel Module (`sg`) & Non-Root `udev` Configuration

Modern Linux distributions (including Arch Linux and derivatives such as CachyOS) frequently omit the SCSI Generic (`sg`) kernel module from default boot configurations. Without `/dev/sg*` character nodes, the Linux block-layer SCSI filter (`scsi_verify_blk_ioctl`) rejects unprivileged vendor-specific opcodes (`0xF7`, `0xF8`, `0xFB`, `0xFC`) on `/dev/sr*` and `/dev/sd*` with `EPERM`.

Execute the following one-time configuration to enable persistent, unprivileged userspace access across reboots:

```bash
# Load the sg driver immediately and persist across reboots
sudo modprobe sg
echo sg | sudo tee /etc/modules-load.d/sg.conf

# Install udev rules granting session-scoped access (TAG+="uaccess") for VID 0xABCD, PID 0x1000
sudo cp udev/99-anchuan-sccii.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

*(If existing `/dev/sg*` nodes do not immediately reflect the updated ACL, disconnect and reconnect the USB device once.)*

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
echo "- - -" | sudo tee /sys/class/scsi_host/host1/scan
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

For the complete specification of all CLI subcommands and options, refer to [CLI_REFERENCE.md](CLI_REFERENCE.md).

---

## 6. Software-Layer Encryption Inside PrivDisk (`privvault`)

For defense-in-depth software encryption of directories stored on PrivDisk (e.g., `protected/`):

```bash
uv tool install --editable /home/chrst/repos/privvault
privvault status /run/media/$USER/CHRIS-PRIV/protected
privvault decrypt /run/media/$USER/CHRIS-PRIV/protected
```
