"""Deterministic in-memory mock SCSI device for offline unit & integration testing."""

from __future__ import annotations

from dataclasses import dataclass
from types import TracebackType
from typing import Literal

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.security import constant_time_equals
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
        verify_checkin_proof: bool = False,
        des_word_endian: Literal["little", "big"] = "little",
        default_timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> None:
        self._device_path = device_path
        self._default_timeout_ms = default_timeout_ms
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
        # Default enrolled fingerprint slots: list of (finger_id, role, name_16b)
        self.enrolled_fingers: list[tuple[int, int, bytes]] = [
            (0, 1, b"admin_thumb".ljust(16, b"\x00")),
        ]
        self.matched_user_id: bytes = b"\x01\x00\x00\x00"
        self.module_config: bytes = bytes(range(64))
        self.data_key_seed: bytes = bytes([i & 0xFF for i in range(512)])
        self.verify_checkin_proof = verify_checkin_proof
        self.des_word_endian = des_word_endian
        self.finger_present = True
        self.finger_matches = True
        self.history: list[RecordedCommand] = []

    @property
    def device_path(self) -> str:
        return self._device_path

    @property
    def is_open(self) -> bool:
        return self._is_open

    def __enter__(self) -> MockScsiTransport:
        self.open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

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
        timeout_ms: int | None = None,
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
            if constant_time_equals(candidate, self._expected_password):
                self.authenticated = True
                return ScsiResponse(status=SCSI_STATUS_GOOD)
            self.authenticated = False
            return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x21, 0x00))

        if subcmd == 0x22:  # CheckInSD (512 B OUT)
            if direction != DataDirection.OUT or len(data_out) == 0 or len(data_out) % 512 != 0:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x26, 0x00))
            if self.verify_checkin_proof:
                from anchuan_sccii.protocol.crypto import build_checkin_proof

                expected = build_checkin_proof(
                    self._expected_password,
                    self.data_key_seed,
                    des_word_endian=self.des_word_endian,
                )
                if not constant_time_equals(data_out[:512], expected):
                    self.authenticated = False
                    return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x21, 0x00))
            self.authenticated = True
            # Mirror live hardware: CheckInSD(flag=0 -> cdb[6]==0x01) unlocks PrivDisk in one step
            if len(cdb) > 6 and cdb[6] == 0x01:
                self.privdisk_unlocked = True
            return ScsiResponse(status=SCSI_STATUS_GOOD)

        if subcmd == 0x23:  # SetPassword (512 B OUT)
            if direction != DataDirection.OUT or len(data_out) == 0 or len(data_out) % 512 != 0:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x26, 0x00))
            self._expected_password = data_out.rstrip(b"\x00")
            return ScsiResponse(status=SCSI_STATUS_GOOD)

        if subcmd == 0x25:  # LogoutSD
            self.authenticated = False
            self.privdisk_unlocked = False
            self.hidden_disk_enabled = False
            return ScsiResponse(status=SCSI_STATUS_GOOD)

        if subcmd in (0x26, 0x46):  # GetDataKey / GetSeedKey (sectors * 512 B IN)
            buf = (self.data_key_seed * ((data_in_len // 512) + 1))[:data_in_len]
            return ScsiResponse(status=SCSI_STATUS_GOOD, data=buf)

        if subcmd == 0x42:  # UnlockDisk
            if not self.authenticated:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x05, 0x20, 0x02))
            if self.privdisk_unlocked:
                return ScsiResponse(status=SCSI_STATUS_CHECK_CONDITION, sense=_make_sense(0x09, 0x02, 0x00))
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
            if op == 0x02:  # DetectFinger -> [0x00, finger_present]
                body = bytes([0x00, 0x01 if self.finger_present else 0x00])
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x03:  # VerifyFinger -> [status, user_id:4B]
                if self.finger_matches:
                    self.authenticated = True
                    body = b"\x00" + self.matched_user_id[:4].ljust(4, b"\x00")
                else:
                    body = b"\x01\x00\x00\x00\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x04:  # ListFingers -> [0x00, 18-byte records...]
                rec_bytes = b"".join(
                    bytes([fid, role]) + name[:16].ljust(16, b"\x00") for fid, role, name in self.enrolled_fingers
                )
                body = b"\x00" + rec_bytes
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x06:  # DeleteFinger -> remove finger_id if present
                if len(cmd) >= 6:
                    target_fid = cmd[5]
                    self.enrolled_fingers = [e for e in self.enrolled_fingers if e[0] != target_fid]
                body = b"\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x08:  # EnrollFingerCommit -> add/replace slot record
                if len(cmd) >= 23:
                    fid, role, name_16b = cmd[5], cmd[6], cmd[7:23]
                    self.enrolled_fingers = [e for e in self.enrolled_fingers if e[0] != fid]
                    self.enrolled_fingers.append((fid, role, name_16b))
                body = b"\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x0A:  # SetModuleConfig -> store first 32 bytes
                if len(cmd) >= 33:
                    self.module_config = cmd[1:33] + self.module_config[32:]
                body = b"\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x0B:  # GetModuleConfig -> [0x00, 64 B]
                body = b"\x00" + self.module_config[:64].ljust(64, b"\x00")
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x0F:  # GetEnrollState -> [0x00, 1 if enrolled else 0]
                body = bytes([0x00, 0x01 if self.enrolled_fingers else 0x00])
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0xAB:  # GetAuthChallenge -> [0x00, 16 B challenge]
                body = b"\x00" + bytes(range(16))
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0xFF:  # GetModuleInfo -> [0x00, info ASCII]
                body = b"\x00ANCHUAN-FP-MOD"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x05:  # UpdateFingerInfo -> update existing slot record
                if len(cmd) >= 23:
                    fid, role, name_16b = cmd[5], cmd[6], cmd[7:23]
                    self.enrolled_fingers = [(fid, role, name_16b) if e[0] == fid else e for e in self.enrolled_fingers]
                body = b"\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0x0C:  # Reboot -> reset session/unlock state
                self.authenticated = False
                self.privdisk_unlocked = False
                self.hidden_disk_enabled = False
                body = b"\x00"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op == 0xAA:  # VrfAuth -> [0x00] if authenticated else [0x01]
                body = b"\x00" if self.authenticated else b"\x01"
                resp = (len(body).to_bytes(2, "big") + body).ljust(data_in_len, b"\x00")[:data_in_len]
            elif op in (0x07, 0x09, 0x0D, 0xAC):  # Single-status-byte commands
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
