"""Unit tests for Manufacturer Device Profile Registry and CheckInSD endianness/profile support."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.profiles import (
    AISINO_FAMILY_GENERIC,
    AISINO_SCCII_V1,
    AISINO_VID,
    DEFAULT_REGISTRY,
    DeviceCapabilities,
    DeviceProfile,
    DeviceProfileRegistry,
)
from anchuan_sccii.protocol.auth import CheckInSdAuthStrategy
from anchuan_sccii.protocol.crypto import build_checkin_proof
from anchuan_sccii.session import DisconnectedDevice
from anchuan_sccii.transport.mock import MockScsiTransport


def test_device_capabilities_and_default_registry() -> None:
    caps = DeviceCapabilities()
    assert caps.max_enrolled_fingers == 10
    assert caps.enroll_presses == 6
    assert caps.image_size_bytes == 25_600
    assert caps.des_word_endian == "little"
    assert caps.checkin_flag == 0
    assert caps.handshake_timeout_ms == 5_000
    assert caps.command_timeout_ms == 45_000

    all_p = DEFAULT_REGISTRY.all_profiles()
    assert AISINO_SCCII_V1 in all_p
    assert AISINO_FAMILY_GENERIC in all_p


def test_registry_matching_precedence_and_custom_registration() -> None:
    custom_v2 = DeviceProfile(
        profile_id="aisino-v2-be",
        manufacturer="AisinoChip",
        model_name="Aisino V2 Big-Endian",
        vid=AISINO_VID,
        pid=0x2001,
        firmware_prefixes=("AisinoV2",),
        inquiry_vendors=("CUSTOMV2",),
        capabilities=DeviceCapabilities(des_word_endian="big", checkin_flag=1),
    )
    reg = DeviceProfileRegistry((AISINO_SCCII_V1, custom_v2, AISINO_FAMILY_GENERIC))

    # 1. Exact VID + PID match
    assert reg.match(vid=0xABCD, pid=0x1000) == AISINO_SCCII_V1
    assert reg.match(vid=0xABCD, pid=0x2001) == custom_v2

    # 2. Firmware prefix match (case-insensitive)
    assert reg.match(firmware="aisinov2-fw-1.0") == custom_v2
    assert reg.match(vid=0xABCD, firmware="AisinoChip UDisk Ver0.3") == AISINO_SCCII_V1
    # Firmware matches generic VID profile when no specific PID matches
    assert reg.match(vid=0xABCD, firmware="Anchuan-Generic-FW") == AISINO_FAMILY_GENERIC
    # Firmware matches a profile whose VID differs from requested vid -> falls back to fw_matches[0]
    assert reg.match(vid=0x9999, firmware="AisinoV2-Custom") == custom_v2
    # Empty registry / no inquiry_vendor fallback
    assert DeviceProfileRegistry().match() == AISINO_FAMILY_GENERIC

    # 3. Manufacturer VID wildcard match (unknown PID under VID 0xABCD)
    assert reg.match(vid=0xABCD, pid=0x9999) == AISINO_FAMILY_GENERIC

    # 4. Inquiry vendor match
    assert reg.match(inquiry_vendor="customv2-dev") == custom_v2
    assert reg.match(inquiry_vendor="ANCHUAN") == AISINO_SCCII_V1

    # 5. Safe fallback when nothing matches
    assert reg.match(vid=0x1234, pid=0x5678, firmware="UnknownFW", inquiry_vendor="OTHER") == AISINO_FAMILY_GENERIC

    # Re-registering with same profile_id replaces existing entry
    updated = DeviceProfile(
        profile_id="aisino-v2-be",
        manufacturer="AisinoChip",
        model_name="Updated V2",
        vid=AISINO_VID,
        pid=0x2001,
    )
    reg.register(updated)
    assert reg.match(vid=0xABCD, pid=0x2001).model_name == "Updated V2"


def test_build_checkin_proof_endianness_and_strategy_profile() -> None:
    seed = bytes([i & 0xFF for i in range(512)])
    proof_le = build_checkin_proof(b"456789", seed, des_word_endian="little")
    proof_be = build_checkin_proof(b"456789", seed, des_word_endian="big")
    assert len(proof_le) == 512
    assert len(proof_be) == 512
    assert proof_le[:32] != proof_be[:32]
    assert proof_le[32:] == seed[32:]
    assert proof_be[32:] == seed[32:]

    with pytest.raises(ProtocolError, match="des_word_endian"):
        build_checkin_proof(b"456789", seed, des_word_endian="middle")  # type: ignore[arg-type]

    # Strategy using a big-endian profile with checkin_flag=1 -> cdb[6] == 0x00
    be_profile = DeviceProfile(
        profile_id="be-test",
        manufacturer="Test",
        model_name="BE",
        vid=0xABCD,
        pid=0x2002,
        capabilities=DeviceCapabilities(des_word_endian="big", checkin_flag=1),
    )
    t = MockScsiTransport(expected_password=b"456789", verify_checkin_proof=False)
    conn = DisconnectedDevice().connect(t)
    auth = conn.authenticate(CheckInSdAuthStrategy(password=b"456789", profile=be_profile))
    checkin_cmds = [rec for rec in t.history if rec.cdb[:2] == b"\xfb\x22"]
    assert len(checkin_cmds) == 1
    assert checkin_cmds[0].cdb[6] == 0x00
    assert checkin_cmds[0].data_out == proof_be
    auth.disconnect()

    # Explicit flag=0 & des_word_endian="little" override profile capabilities -> cdb[6] == 0x01
    t2 = MockScsiTransport(expected_password=b"456789", verify_checkin_proof=True)
    conn2 = DisconnectedDevice().connect(t2)
    auth2 = conn2.authenticate(
        CheckInSdAuthStrategy(password=b"456789", profile=be_profile, flag=0, des_word_endian="little")
    )
    checkin_cmds2 = [rec for rec in t2.history if rec.cdb[:2] == b"\xfb\x22"]
    assert len(checkin_cmds2) == 1
    assert checkin_cmds2[0].cdb[6] == 0x01
    assert checkin_cmds2[0].data_out == proof_le
    auth2.disconnect()
