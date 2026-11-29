"""Deterministic in-memory mock SCSI device for offline unit & integration testing."""

from __future__ import annotations

from dataclasses import dataclass

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DEFAULT_TIMEOUT_MS, DataDirection, ScsiResponse

# SCSI Check Condition status + fixed-format sense helper
SCSI_STATUS_GOOD = 0x00
SCSI_STATUS_CHECK_CONDITION = 0x02


def _make_sense(sense_key: int, asc: int = 0x00, ascq: int = 0x00) -> bytes:
    buf = bytearray(18)
    buf[0] = 0x70  # Current error, fixed format
    buf[2] = sense_key & 0x0F
    buf[7] = 10  # Additional sense length
    buf[12] = asc & 0xFF
    buf[13] = ascq & 0xFF
    return bytes(buf)


@dataclass(frozen=True, slots=True)
class RecordedCommand:
    """Audit record of a SCSI command executed against MockScsiTransport."""

    cdb: bytes
    direction: DataDirection
    data_out: bytes
    data_in_len: int


class MockScsiTransport:
    """In-memory mock of the Anchuan SCCII USB Key implementing INQUIRY & vendor CDBs."""

    def __init__(
        self,
        *,
        device_path: str = "mock://anchuan-sccii",
        vendor: str = "ANCHUAN",
        product: str = "SCCII USB Key",
        revision: str = "1.00",
        firmware_version: str = "SCCII-FW-2.04",
        expected_password: bytes = b"secret123",
        lun: int = 1,
        ready: bool = True,
    ) -> None:
        self._device_path = device_path
        self._vendor = vendor
        self._product = product
        self._revision = revision
        self._firmware_version = firmware_version
        self._expected_password = expected_password
        self._lun = lun
        self.ready = ready

        self._is_open = False
        self.authenticated = False
        self.privdisk_unlocked = False
        self.hidden_disk_enabled = False
        self.verify_method: int = 0
        self._pending_cos_cmd: bytes = b""
        self._pending_exec_cmd: bytes = b""
        self.history: list[RecordedCommand] = []

    @property
    def device_path(self) -> str:
        return self._device_path

    @property
    def is_open(self) -> bool:
        return self._is_open

    def open(self) -> None:
        self._is_open = True

    def close(self) -> None:
        self._is_open = False

    def execute(
        self,
        cdb: bytes,
        direction: DataDirection = DataDirection.NONE,
        data_out: bytes = b"",
        data_in_len: int = 0,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> ScsiResponse:
        if not self._is_open:
            raise TransportError(f"Mock transport {self._device_path!r} is not open.")
        if not (1 <= len(cdb) <= 16):
            raise TransportError(f"Invalid CDB length: {len(cdb)}")

        self.history.append(RecordedCommand(cdb=cdb, direction=direction, data_out=data_out, data_in_len=data_in_len))
        opcode = cdb[0]

        if opcode == 0x00:  # TEST UNIT READY
            if self.ready:
                return ScsiResponse(status=SCSI_STATUS_GOOD)
            return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x02, 0x3A, 0x00))

        if opcode == 0x12:  # INQUIRY
            payload = self._build_inquiry()[: max(data_in_len, 36)]
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=payload[:data_in_len])

        if opcode == 0xFC:
            return self._handle_0xfc(cdb, data_in_len)

        if opcode == 0xFB:
            return self._handle_0xfb(cdb, direction, data_out, data_in_len)

        if opcode == 0xF7:
            return self._handle_0xf7_cos(direction, data_out, data_in_len)

        if opcode == 0xF8:
            return self._handle_0xf8_exec(direction, data_out, data_in_len)

        return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x20, 0x00))

    def _build_inquiry(self) -> bytes:
        buf = bytearray(36)
        buf[0] = 0x00  # Direct-access block device
        buf[1] = 0x80  # Removable media
        buf[2] = 0x02  # SCSI-2
        buf[3] = 0x02
        buf[4] = 31  # Additional length
        buf[8:16] = self._vendor.encode("ascii")[:8].ljust(8, b" ")
        buf[16:32] = self._product.encode("ascii")[:16].ljust(16, b" ")
        buf[32:36] = self._revision.encode("ascii")[:4].ljust(4, b" ")
        return bytes(buf)

    def _handle_0xfc(self, cdb: bytes, data_in_len: int) -> ScsiResponse:
        subcmd = cdb[1] if len(cdb) > 1 else 0
        if subcmd == 0x00:  # GetFirmwareVer (512 B)
            fw = self._firmware_version.encode("ascii").ljust(512, b"\x00")
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=fw[:data_in_len])
        if subcmd == 0x02:  # GetDiskLun (1 B)
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=bytes([self._lun])[:data_in_len])
        if subcmd == 0x04:  # DiskImage.dll::GetSN (16 B)
            sn = b"4B7D0C4B0103B3F4"[:16].ljust(16, b"\x00")
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=sn[:data_in_len])
        if subcmd == 0x20:  # GetDiskInfoTable (512 B)
            table = bytearray(512)
            table[0:4] = b"SCC2"
            table[4] = self._lun
            table[5] = 0x01 if self.privdisk_unlocked else 0x00
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=bytes(table)[:data_in_len])
        return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x24, 0x00))

    def _handle_0xfb(
        self,
        cdb: bytes,
        direction: DataDirection,
        data_out: bytes,
        data_in_len: int,
    ) -> ScsiResponse:
        subcmd = cdb[1] if len(cdb) > 1 else 0
        if subcmd == 0x10:  # EnableHiddenDisk
            if not self.authenticated:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x20, 0x01))
            self.hidden_disk_enabled = True
            return ScsiResponse(status=SCSI_STATUS_GOOD)

        if subcmd == 0x13:  # SetVerifyMethod / SetVerifyMethod_ex
            self.verify_method = cdb[6] if len(cdb) > 6 else 0
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=b"\x00"[:data_in_len])

        if subcmd in (0x21, 0x40):  # VerifyPassword / VerifyAdminPassword
            if direction != DataDirection.OUT or len(data_out) == 0 or len(data_out) % 512 != 0:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x26, 0x00))
            candidate = data_out.rstrip(b"\x00")
            if candidate == self._expected_password:
                self.authenticated = True
                return ScsiResponse(status=SCSI_STATUS_GOOD)
            self.authenticated = False
            return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x21, 0x00))

        if subcmd == 0x25:  # LogoutSD
            self.authenticated = False
            self.privdisk_unlocked = False
            self.hidden_disk_enabled = False
            return ScsiResponse(status=SCSI_STATUS_GOOD)

        if subcmd == 0x42:  # UnlockDisk
            if not self.authenticated:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x20, 0x02))
            self.privdisk_unlocked = True
            return ScsiResponse(status=SCSI_STATUS_GOOD)

        if subcmd == 0x44:  # GetSDState
            state_byte = 0x01 if self.privdisk_unlocked else 0x00
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=bytes([state_byte])[:data_in_len])

        return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x24, 0x00))

    def _handle_0xf7_cos(self, direction: DataDirection, data_out: bytes, data_in_len: int) -> ScsiResponse:
        if direction == DataDirection.OUT:
            self._pending_cos_cmd = data_out
            return ScsiResponse(status=SCSI_STATUS_GOOD)
        if direction == DataDirection.IN:
            # Return echoed command bytes + ISO 7816-4 SW1=0x90 SW2=0x00
            resp = (self._pending_cos_cmd + b"\x90\x00").ljust(data_in_len, b"\x00")[:data_in_len]
            self._pending_cos_cmd = b""
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=resp)
        return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x24, 0x00))

    def _handle_0xf8_exec(self, direction: DataDirection, data_out: bytes, data_in_len: int) -> ScsiResponse:
        if direction == DataDirection.OUT:
            self._pending_exec_cmd = data_out
            return ScsiResponse(status=SCSI_STATUS_GOOD)
        if direction == DataDirection.IN:
            cmd = self._pending_exec_cmd
            self._pending_exec_cmd = b""
            op = cmd[0] if cmd else -1
            if op == 0x02:  # DetectFinger -> [0x00, finger_present=1]
                body = b"\x00\x01"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op in (0x0C, 0x0D, 0xAA):  # Reboot / CaptureImage / VrfAuth -> [status=0]
                body = b"\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x0E:  # ReadImageChunk -> [status=0] + 256 B synthetic grayscale pixels
                body = b"\x00" + bytes(range(256))
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0xB0:  # PassThroughCMD -> [status=0] + inner echo
                body = b"\x00" + cmd[1:]
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            else:
                resp = (b"OK:" + cmd).ljust(data_in_len, b"\x00")[:data_in_len]
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=resp)
        return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x24, 0x00))
