# Linux Quickstart & Testing Guide

Run these steps on your Linux machine when you plug in the Anchuan SCCII USB Key (`VID 0xABCD`, `PID 0x1000`).

## 1. Clone & Install

```bash
git clone git@github.com:Seintian/anchuan-sccii-linux.git
cd anchuan-sccii-linux
uv sync --all-extras
```

## 2. Enable the `sg` Kernel Module & Non-Root `udev` Permissions

Many modern Linux distributions (including Arch / CachyOS) do not load the SCSI Generic (`sg`) kernel module by default. Without `/dev/sg*`, the Linux block layer rejects unprivileged vendor SCSI opcodes (`0xF7`/`0xF8`/`0xFB`/`0xFC`) on `/dev/sr*` and `/dev/sd*` with `EPERM`.

```bash
# Load sg immediately and persist across reboots
sudo modprobe sg
echo sg | sudo tee /etc/modules-load.d/sg.conf

# Install non-root udev permissions
sudo cp udev/99-anchuan-sccii.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

*(Unplug and re-plug the USB stick if `/dev/sg*` does not immediately pick up `0660` / `uaccess` permissions.)*

## 3. Auto-Discover the Device & CD-ROM Control LUN

```bash
uv run anchuan-ctl discover
# Or inspect raw USB / SCSI topology:
lsusb -v -d abcd:1000
lsscsi -g
```

Look for the 3 LUNs of `USB Flash Drive` (`Rev 1.00`):
- **LUN 0** (`disk`): Public flash partition
- **LUN 1** (`disk`): PrivDisk (`CHRIS-PRIV`, gated by fingerprint/password)
- **LUN 2** (`cd/dvd`): Virtual CD-ROM (`UserTool`) — **automatically selected when passing `auto`!**

## 4. Run Live Read-Only Probe, Fingerprint Test, & Unlock

```bash
# Use 'auto' (or explicit /dev/sg2 from `anchuan-ctl discover`)
uv run anchuan-ctl probe auto
uv run anchuan-ctl probe auto --json
```

Expected output (verified against real hardware):
- `Firmware : AisinoChip UDisk Ver0.3.9.5_8064_ofilm`
- `LUN      : 2`
- `Finger   : NONE` (or `PRESENT` while touching sensor)
- `VrfAuth  : VERIFIED` / `LOCKED`

Test live fingerprint sensor detection, module info, or unlock:
```bash
uv run anchuan-ctl finger detect auto --poll --max-polls 30 --interval 0.25
uv run anchuan-ctl finger auth-status auto
uv run anchuan-ctl finger info auto
uv run anchuan-ctl finger list auto

# Unlock via CheckInSD (3DES CalcTransKey challenge-response), direct password, or fingerprint:
uv run anchuan-ctl unlock auto --method checkin
uv run anchuan-ctl unlock auto --method finger --poll
```

## 5. Mounting `CHRIS-PRIV` (LUN 1) After Touching Your Finger

Because the stick is Match-on-Chip, placing your enrolled finger directly on the sensor unlocks LUN 1 in hardware. If Linux does not automatically detect the newly unlocked block device, trigger a SCSI rescan:

```bash
lsblk -o NAME,SIZE,LABEL,FSTYPE,MOUNTPOINT
# If LUN 1 is not visible yet, rescan SCSI hosts:
for h in /sys/class/scsi_host/host*/scan; do echo "- - -" | sudo tee "$h"; done
```

## 6. Using `privvault` on Linux for `protected/`

```bash
git clone git@github.com:Seintian/privvault.git
cd privvault
uv tool install .
privvault status /mnt/chris-priv/protected
privvault decrypt /mnt/chris-priv/protected
```
