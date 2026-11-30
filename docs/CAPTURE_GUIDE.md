# USB & SCSI Protocol Capture Guide

Because the Anchuan SCCII USB Key (`VID 0xABCD`, `PID 0x1000`) uses **USB Mass Storage Bulk-Only Transport (Class `0x08`, SubClass `0x06`, Protocol `0x50`)**, all vendor fingerprint and PrivDisk commands are tunneled inside **SCSI Command Block Wrappers (CBW, signature `0x43425355` / `"USBC"`)** and return status in **Command Status Wrappers (CSW, signature `0x53425355` / `"USBS"`)**.

## 1. Windows 11 Capture (Wireshark + USBPcap)

1. Install **Wireshark** (which includes **USBPcap** during installation).
2. Identify the USBPcap root hub where `VID_ABCD&PID_1000` is attached.
3. Start a Wireshark capture on that USBPcap interface and record **separate, clean `.pcapng` files** in `captures/` (which is gitignored to prevent accidental disclosure of sensitive artifacts):
   - `captures/01_init_status.pcapng` — Launch `UserTool.exe` and allow it to detect the USB token and query status/enrolled fingers.
   - `captures/02_verify_unlock.pcapng` — Trigger PrivDisk unlock via fingerprint (place an enrolled finger on the capacitive sensor).
   - `captures/03_verify_fail.pcapng` — Trigger fingerprint verification with a non-enrolled finger to observe mismatch status codes.
   - `captures/04_lock_privdisk.pcapng` — Lock/unmount PrivDisk via `UserTool.exe`.
   - `captures/05_enroll_optional.pcapng` — (Optional) Enroll a test fingerprint slot and delete it.

> [!CAUTION]
> Never commit `.pcapng` files to version control. Packet captures may contain sensitive biometric template data, credential hashes, or raw disk sectors from the PrivDisk volume.

## 2. Extracting Vendor SCSI CDBs from Captures

Use `anchuan-ctl parse-capture` to filter standard disk I/O (`READ(10)`, `WRITE(10)`, `TEST UNIT READY`) and emit **vendor-specific SCSI CDBs** (opcodes `>= 0xC0`):

```bash
anchuan-ctl parse-capture captures/01_init_status.pcapng
```

*(The legacy wrapper `uv run python tools/parse_usbpcap_scsi.py <capture>` delegates directly to `anchuan-ctl parse-capture`.)*

Alternatively, apply the following Wireshark display filter directly:

```
usbms && !(scsi_sbc.opcode == 0x28 || scsi_sbc.opcode == 0x2a || scsi.spc.opcode == 0x00)
```

## 3. Linux Enumeration & Live Capture (`usbmon`)

On Linux, install the `udev` rule first:

```bash
sudo cp udev/70-anchuan-sccii.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Inspect the device and its `/dev/sg*` nodes:

```bash
lsusb -v -d abcd:1000
lsscsi -g
```

To capture USB traffic on Linux during live driver testing:

```bash
sudo modprobe usbmon
sudo tshark -i usbmon<BUS> -w captures/linux_test.pcapng
```
