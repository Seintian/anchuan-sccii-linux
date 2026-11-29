"""Unit tests for Type-State session transitions, linear token safety, and auto-lock recovery."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import (
    DeviceDisconnectedError,
    InvalidDeviceStateError,
    ProtocolError,
    SessionExpiredError,
)
from anchuan_sccii.session import DisconnectedDevice
from anchuan_sccii.transport.mock import MockScsiTransport


def test_disconnected_rejects_invalid_transitions() -> None:
    dev = DisconnectedDevice()
    with pytest.raises(InvalidDeviceStateError):
        dev.authenticate(b"pw")
    with pytest.raises(InvalidDeviceStateError):
        dev.unlock_privdisk()
    with pytest.raises(InvalidDeviceStateError):
        dev.logout()


def test_connected_rejects_unlock_and_logout() -> None:
    mock = MockScsiTransport()
    connected = DisconnectedDevice().connect(mock, expected_vendor="ANCHUAN")
    try:
        with pytest.raises(InvalidDeviceStateError):
            connected.unlock_privdisk()
        with pytest.raises(InvalidDeviceStateError):
            connected.logout()
    finally:
        connected.disconnect()


def test_linear_token_prevents_stale_state_reuse() -> None:
    mock = MockScsiTransport(expected_password=b"pass")
    connected = DisconnectedDevice().connect(mock)
    authed = connected.authenticate(b"pass")

    # Stale ConnectedDevice handle must reject any further operations
    with pytest.raises(InvalidDeviceStateError):
        connected.get_sd_state()
    with pytest.raises(InvalidDeviceStateError):
        connected.disconnect()

    unlocked = authed.unlock_privdisk()
    with pytest.raises(InvalidDeviceStateError):
        authed.unlock_privdisk()
    with pytest.raises(InvalidDeviceStateError):
        unlocked.unlock_privdisk()

    unlocked.disconnect()


def test_vendor_mismatch_closes_transport() -> None:
    mock = MockScsiTransport(vendor="OTHER")
    with pytest.raises(ProtocolError):
        DisconnectedDevice().connect(mock, expected_vendor="ANCHUAN")
    assert mock.is_open is False


def test_hardware_idle_auto_lock_and_unexpected_disconnect() -> None:
    mock = MockScsiTransport(expected_password=b"pass")
    unlocked = DisconnectedDevice().connect(mock).authenticate(b"pass").unlock_privdisk()

    # Healthy unlocked state
    unlocked.ensure_unlocked()

    # Simulate firmware idle auto-lock
    mock.privdisk_unlocked = False
    mock.authenticated = False
    with pytest.raises(SessionExpiredError):
        unlocked.ensure_unlocked()

    # Clean downgrade back to ConnectedDevice for re-authentication
    connected = unlocked.downgrade_to_connected()
    re_unlocked = connected.authenticate(b"pass").unlock_privdisk()
    assert re_unlocked.get_sd_state().is_unlocked is True

    # Simulate sudden USB disconnect (transport closed underneath)
    mock.close()
    with pytest.raises(DeviceDisconnectedError):
        re_unlocked.ensure_unlocked()

    disconnected = re_unlocked.force_disconnect()
    assert isinstance(disconnected, DisconnectedDevice)
    assert mock.is_open is False
