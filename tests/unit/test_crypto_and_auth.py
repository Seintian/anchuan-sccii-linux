"""Unit & integration tests for FIPS 46-3 DES/3DES-EDE-ECB crypto and AuthStrategy pipeline."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import AuthenticationError, DeviceDisconnectedError, ProtocolError
from anchuan_sccii.protocol.auth import (
    AuthStrategy,
    BiometricAuthStrategy,
    CheckInSdAuthStrategy,
    DirectPasswordAuthStrategy,
)
from anchuan_sccii.protocol.cdb import VERIFY_MODE_FINGERPRINT, VERIFY_MODE_PASSWORD, calc_trans_key
from anchuan_sccii.protocol.crypto import (
    build_checkin_proof,
    des_decrypt_block,
    des_encrypt_block,
    diskimage_tdes_ede_ecb_encrypt,
    tdes_ede_ecb_decrypt,
    tdes_ede_ecb_encrypt,
)
from anchuan_sccii.session import DisconnectedDevice
from anchuan_sccii.transport.mock import MockScsiTransport


def test_des_fips_46_3_known_answer_vector() -> None:
    """Verify FIPS 46-3 classic DES test vector."""
    key = bytes.fromhex("133457799BBCDFF1")
    plaintext = bytes.fromhex("0123456789ABCDEF")
    expected_ct = bytes.fromhex("85E813540F0AB405")

    ct = des_encrypt_block(plaintext, key)
    assert ct == expected_ct
    assert des_decrypt_block(ct, key) == plaintext


def test_tdes_ede_ecb_equivalence_and_roundtrip() -> None:
    """When K1 == K2 == K3, 3DES-EDE-ECB reduces to single DES; 3-key roundtrips cleanly."""
    k1 = bytes.fromhex("133457799BBCDFF1")
    pt = bytes.fromhex("0123456789ABCDEF")
    assert tdes_ede_ecb_encrypt(pt, k1 * 3) == des_encrypt_block(pt, k1)

    key_24 = bytes.fromhex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123")
    data = bytes(range(32))
    ct = tdes_ede_ecb_encrypt(data, key_24)
    assert ct != data
    assert len(ct) == 32
    assert tdes_ede_ecb_decrypt(ct, key_24) == data


def test_crypto_validation_errors() -> None:
    with pytest.raises(ProtocolError, match="8 bytes"):
        des_encrypt_block(b"1234567", b"12345678")
    with pytest.raises(ProtocolError, match="8 bytes"):
        des_encrypt_block(b"12345678", b"short")
    with pytest.raises(ProtocolError, match="24 bytes"):
        tdes_ede_ecb_encrypt(b"12345678", b"short")
    with pytest.raises(ProtocolError, match="multiple of 8"):
        tdes_ede_ecb_encrypt(b"12345", b"A" * 24)
    with pytest.raises(ProtocolError, match="24 bytes"):
        tdes_ede_ecb_decrypt(b"12345678", b"short")
    with pytest.raises(ProtocolError, match="multiple of 8"):
        tdes_ede_ecb_decrypt(b"", b"A" * 24)
    with pytest.raises(ProtocolError, match="512 bytes"):
        build_checkin_proof(b"456789", b"\x00" * 100)


def test_build_checkin_proof_layout() -> None:
    seed = bytes([i & 0xFF for i in range(512)])
    proof = build_checkin_proof(b"456789", seed)
    assert len(proof) == 512

    tk = calc_trans_key(b"456789", seed)
    expected_head = diskimage_tdes_ede_ecb_encrypt(tk, tk[8:32])
    assert proof[:32] == expected_head
    assert proof[32:] == seed[32:]


def test_checkin_sd_auth_strategy_success_and_rejection() -> None:
    transport = MockScsiTransport(expected_password=b"456789", verify_checkin_proof=True)
    connected = DisconnectedDevice().connect(transport)

    strategy = CheckInSdAuthStrategy(password=b"456789")
    assert isinstance(strategy, AuthStrategy)
    assert strategy.name == "checkin-sd"

    auth = connected.authenticate(strategy)
    assert transport.verify_method == VERIFY_MODE_PASSWORD
    assert transport.authenticated is True
    unlocked = auth.unlock_privdisk()
    assert unlocked.get_sd_state().is_unlocked is True
    unlocked.disconnect()

    # Wrong password must be rejected by MockScsiTransport proof check
    bad_transport = MockScsiTransport(expected_password=b"456789", verify_checkin_proof=True)
    bad_connected = DisconnectedDevice().connect(bad_transport)
    with pytest.raises(AuthenticationError, match="CheckInSD"):
        bad_connected.authenticate(CheckInSdAuthStrategy(password=b"wrong"))
    bad_connected.disconnect()


def test_direct_password_and_biometric_auth_strategies() -> None:
    transport = MockScsiTransport(expected_password=b"secret123")
    connected = DisconnectedDevice().connect(transport)
    direct = DirectPasswordAuthStrategy(password=b"secret123", is_admin=True, verify_method=VERIFY_MODE_PASSWORD)
    assert direct.name == "verify-admin-password"
    auth = connected.authenticate(direct)
    assert auth.is_admin is True
    auth.disconnect()

    bio_transport = MockScsiTransport()
    bio_connected = DisconnectedDevice().connect(bio_transport)
    bio = BiometricAuthStrategy(poll=True, max_polls=2, interval_s=0.0)
    assert bio.name == "biometric"
    bio_auth = bio_connected.authenticate(bio)
    assert bio_transport.verify_method == VERIFY_MODE_FINGERPRINT
    bio_auth.disconnect()


def test_biometric_auth_strategy_failure_and_timeout() -> None:
    transport = MockScsiTransport()
    transport.finger_present = False
    connected = DisconnectedDevice().connect(transport)
    with pytest.raises(AuthenticationError, match="Timed out"):
        connected.authenticate(BiometricAuthStrategy(poll=True, max_polls=2, interval_s=0.0))

    transport.finger_present = True
    transport.finger_matches = False
    with pytest.raises(AuthenticationError, match="Fingerprint verification failed"):
        connected.authenticate(BiometricAuthStrategy(poll=False, set_mode=False))

    transport.close()
    with pytest.raises(DeviceDisconnectedError):
        connected.authenticate(CheckInSdAuthStrategy(password=b"secret123"))


def test_auth_strategy_edge_cases_and_error_mapping() -> None:
    from anchuan_sccii.exceptions import TransportError
    from anchuan_sccii.transport.base import DataDirection, ScsiResponse

    # is_admin is read-only False on CheckInSdAuthStrategy and BiometricAuthStrategy
    assert CheckInSdAuthStrategy(password=b"pw").is_admin is False
    assert BiometricAuthStrategy().is_admin is False

    # Passwords must never leak into repr()
    assert "supersecret" not in repr(CheckInSdAuthStrategy(password=b"supersecret"))
    assert "supersecret" not in repr(DirectPasswordAuthStrategy(password=b"supersecret"))

    # Negative and non-finite interval_s rejected at construction
    for bad_interval in (-0.1, float("nan"), float("inf")):
        with pytest.raises(ProtocolError, match="poll interval"):
            BiometricAuthStrategy(interval_s=bad_interval)

    # DirectPasswordAuthStrategy uses extended=False for VERIFY_MODE_PASSWORD (0x5A)
    t = MockScsiTransport(expected_password=b"secret123")
    conn = DisconnectedDevice().connect(t)
    auth = conn.authenticate(
        DirectPasswordAuthStrategy(password=b"secret123", verify_method=VERIFY_MODE_PASSWORD),
    )
    set_vm_cmds = [rec for rec in t.history if rec.cdb[:2] == b"\xfb\x13"]
    assert len(set_vm_cmds) == 1
    assert set_vm_cmds[0].cdb[2] == 0x00
    auth.disconnect()

    # BiometricAuthStrategy wraps ScsiCommandError -> AuthenticationError
    class _ScsiFailBioTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[0] == 0xF8:
                return ScsiResponse(status=0x02, sense=b"\x70\x00\x05" + b"\x00" * 15)
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t_scsi = _ScsiFailBioTransport()
    c_scsi = DisconnectedDevice().connect(t_scsi)
    with pytest.raises(AuthenticationError, match="Biometric authentication failed"):
        c_scsi.authenticate(BiometricAuthStrategy(poll=False, set_mode=False))
    c_scsi.disconnect()

    # BiometricAuthStrategy wraps TransportError during 0xF8 -> DeviceDisconnectedError
    class _DropBioTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[0] == 0xF8:
                raise TransportError("USB unplugged")
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t_drop = _DropBioTransport()
    c_drop = DisconnectedDevice().connect(t_drop)
    with pytest.raises(DeviceDisconnectedError, match="USB unplugged"):
        c_drop.authenticate(BiometricAuthStrategy(poll=False, set_mode=False))
    c_drop.disconnect()

    # CheckInSdAuthStrategy rejects invalid des_word_endian at construction
    with pytest.raises(ProtocolError, match="des_word_endian"):
        CheckInSdAuthStrategy(password=b"pw", des_word_endian="middle")  # type: ignore[arg-type]

    # BiometricAuthStrategy re-raises DeviceDisconnectedError directly without re-wrapping
    class _AlreadyDisconnectedBioTransport(MockScsiTransport):
        def execute(
            self,
            cdb: bytes,
            direction: DataDirection = DataDirection.NONE,
            data_out: bytes = b"",
            data_in_len: int = 0,
            timeout_ms: int | None = None,
        ) -> ScsiResponse:
            if cdb[0] == 0xF8:
                raise DeviceDisconnectedError("already gone")
            return super().execute(
                cdb, direction=direction, data_out=data_out, data_in_len=data_in_len, timeout_ms=timeout_ms
            )

    t_gone = _AlreadyDisconnectedBioTransport()
    c_gone = DisconnectedDevice().connect(t_gone)
    with pytest.raises(DeviceDisconnectedError, match="already gone"):
        c_gone.authenticate(BiometricAuthStrategy(poll=False, set_mode=False))
    c_gone.disconnect()

    # ScsiCommandError.sense_code packs (sense_key, asc, ascq) into 24-bit integer
    from anchuan_sccii.exceptions import ScsiCommandError

    err = ScsiCommandError("fail", sense_key=0x05, asc=0x24, ascq=0x01)
    assert err.sense_code == 0x052401
