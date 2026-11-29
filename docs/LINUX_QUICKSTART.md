# Linux Quickstart & Testing Guide

Run these steps on your Linux machine when you plug in the Anchuan SCCII USB Key (`VID 0xABCD`, `PID 0x1000`).

## 1. Clone & Install

```bash
git clone git@github.com:Seintian/anchuan-sccii-linux.git
cd anchuan-sccii-linux
uv sync --all-extras
```

## 2. Install Non-Root `udev` Permissions

```bash
sudo cp udev/99-anchuan-sccii.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

*(Unplug and re-plug the USB stick so `/dev/sg*` picks up `0660` permissions for your user/group.)*

## 3. Identify the CD-ROM LUN (`/dev/sgX`)

```bash
lsusb -v -d abcd:1000
lsscsi -g
```

Look for the 3 LUNs of `USB Flash Drive` (`Rev 1.00`):
- **LUN 0** (`disk`): Public flash partition
- **LUN 1** (`disk`): PrivDisk (`CHRIS-PRIV`, gated by fingerprint/password)
- **LUN 2** (`cd/dvd`): Virtual CD-ROM (`UserTool`) — **use its `/dev/sgX` path below!**

## 4. Run Live Read-Only Probe & Fingerprint Sensor Test

```bash
# Replace /dev/sg2 with your LUN 2 cd/dvd sg node from `lsscsi -g`
uv run anchuan-ctl probe /dev/sg2
uv run anchuan-ctl probe /dev/sg2 --json
```

Expected output (verified against real hardware on Windows 11):
- `Firmware : AisinoChip UDisk Ver0.3.9.5_8064_ofilm`
- `LUN      : 2`
- `Finger   : NONE` (or `PRESENT` while touching sensor)
- `VrfAuth  : VERIFIED` / `LOCKED`

Test live fingerprint sensor detection:
```bash
uv run anchuan-ctl finger detect /dev/sg2 --poll --max-polls 30 --interval 0.25
uv run anchuan-ctl finger auth-status /dev/sg2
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
