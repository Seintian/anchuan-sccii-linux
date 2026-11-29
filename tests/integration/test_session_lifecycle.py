"""Integration tests: full session lifecycle on MockScsiTransport and synthetic .pcapng decoding."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from anchuan_sccii.exceptions import AuthenticationError
from anchuan_sccii.protocol.cos import CosApdu
from anchuan_sccii.protocol.pcap_parser import CBW_SIGNATURE, CSW_SIGNATURE, parse_usbpcap_file
from anchuan_sccii.session import ConnectedDevice, DisconnectedDevice, UnlockedPrivDisk
from anchuan_sccii.transport.mock import MockScsiTransport


def test_full_session_lifecycle_on_mock() -> None:
    mock = MockScsiTransport(
        firmware_version="SCCII-FW-3.10",
        expected_password=b"my-pin-99",
        lun=1,
    )

    # 1. Connect
    connected = DisconnectedDevice().connect(mock, expected_vendor="ANCHUAN")
    assert isinstance(connected, ConnectedDevice)
    assert connected.inquiry.vendor == "ANCHUAN"
    assert connected.get_firmware_version().version == "SCCII-FW-3.10"
    assert connected.get_disk_lun() == 1
    assert connected.get_sd_state().is_unlocked is False
    assert connected.get_disk_info_table().startswith(b"SCC2")

    # 2. Failed authentication keeps ConnectedDevice usable
    with pytest.raises(AuthenticationError):
        connected.authenticate(b"wrong-pin")

    # 3. Successful authentication with verify_method
    authed = connected.authenticate(b"my-pin-99", verify_method=1)
    assert mock.verify_method == 1
    authed.enable_hidden_disk()
    assert mock.hidden_disk_enabled is True

    # 4. Unlock PrivDisk
    unlocked = authed.unlock_privdisk()
    assert isinstance(unlocked, UnlockedPrivDisk)
    assert unlocked.get_sd_state().is_unlocked is True

    # 5. Tunnel COS APDU & ExecuteCmd while unlocked
    cos_resp = unlocked.send_cos(CosApdu(cla=0x00, ins=0xB0, p1=0x00, p2=0x00, le=16))
    assert cos_resp.ok is True
    exec_data = unlocked.execute_vendor(b"STATUS", flag=0)
    assert exec_data.startswith(b"OK:STATUS")

    # 6. Logout & Disconnect
    back_to_connected = unlocked.logout()
    assert back_to_connected.get_sd_state().is_unlocked is False
    disconnected = back_to_connected.disconnect()
    assert isinstance(disconnected, DisconnectedDevice)
    assert mock.is_open is False


def test_synthetic_pcapng_file_decode(tmp_path: Path) -> None:
    capture = tmp_path / "synthetic.pcapng"
    # Minimal pcapng-like wrapper containing embedded USB BOT CBW + CSW frames
    cbw = struct.pack("<4sIIBBB", CBW_SIGNATURE, 0xDEADBEEF, 16, 0x00, 2, 16) + b"\xf7" + b"\x00" * 15
    csw = struct.pack("<4sIIB", CSW_SIGNATURE, 0xDEADBEEF, 0, 0)
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24 + cbw + b"\x00\xa4\x04\x00" + csw)

    txs = parse_usbpcap_file(capture)
    assert len(txs) == 1
    assert txs[0].opcode == 0xF7
    assert txs[0].label == "VENDOR:SendCosCmd(0xF7)"
    assert txs[0].csw_status == 0
