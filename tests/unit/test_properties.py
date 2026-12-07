"""Property-based tests (QuickCheck / Hypothesis) for pure Sans-I/O protocol codecs and parsers.

Verifies mathematical round-trip invariants and crash-resistance across arbitrary byte streams
and URI inputs without relying on hand-crafted example vectors alone.
"""

from __future__ import annotations

import contextlib

from hypothesis import given
from hypothesis import strategies as st

from anchuan_sccii.exceptions import ProtocolError, TransportError
from anchuan_sccii.protocol.biometric import parse_execute_ext_frame, parse_finger_records
from anchuan_sccii.protocol.cdb import (
    calc_trans_key,
    parse_firmware_ver,
    parse_inquiry,
    parse_sd_state,
)
from anchuan_sccii.protocol.cos import parse_cos_response
from anchuan_sccii.protocol.crypto import (
    des_decrypt_block,
    des_encrypt_block,
    tdes_ede_ecb_decrypt,
    tdes_ede_ecb_encrypt,
)
from anchuan_sccii.protocol.pcap_parser import parse_usbpcap_bytes
from anchuan_sccii.transport.pyusb_bot import ParsedUsbUri, parse_usb_uri


@given(
    block=st.binary(min_size=8, max_size=8),
    key=st.binary(min_size=8, max_size=8),
)
def test_des_block_roundtrip_property(block: bytes, key: bytes) -> None:
    ct = des_encrypt_block(block, key)
    assert len(ct) == 8
    assert des_decrypt_block(ct, key) == block


@given(
    blocks=st.integers(min_value=1, max_value=8).flatmap(lambda n: st.binary(min_size=8 * n, max_size=8 * n)),
    key_24=st.binary(min_size=24, max_size=24),
)
def test_tdes_ede_ecb_roundtrip_property(blocks: bytes, key_24: bytes) -> None:
    ct = tdes_ede_ecb_encrypt(blocks, key_24)
    assert len(ct) == len(blocks)
    assert tdes_ede_ecb_decrypt(ct, key_24) == blocks


@given(
    password=st.binary(min_size=0, max_size=200),
    seed=st.binary(min_size=512, max_size=512),
)
def test_calc_trans_key_always_returns_32_bytes(password: bytes, seed: bytes) -> None:
    out = calc_trans_key(password, seed)
    assert len(out) == 32


@given(
    vid=st.integers(min_value=0, max_value=0xFFFF),
    pid=st.one_of(st.none(), st.integers(min_value=0, max_value=0xFFFF)),
    lun=st.integers(min_value=0, max_value=15),
    loc=st.one_of(
        st.none(),
        st.tuples(st.integers(min_value=0, max_value=255), st.integers(min_value=0, max_value=127)),
    ),
)
def test_parse_usb_uri_roundtrip_property(
    vid: int,
    pid: int | None,
    lun: int,
    loc: tuple[int, int] | None,
) -> None:
    pid_part = f"{pid:04x}" if pid is not None else "*"
    loc_part = f"@{loc[0]}-{loc[1]}" if loc is not None else ""
    uri = f"usb://{vid:04x}:{pid_part}:{lun}{loc_part}"
    parsed = parse_usb_uri(uri)
    expected_bus, expected_addr = loc if loc is not None else (None, None)
    assert parsed == ParsedUsbUri(vid=vid, pid=pid, lun=lun, bus=expected_bus, address=expected_addr)


@given(text=st.text(max_size=128))
def test_parse_usb_uri_crash_resistance(text: str) -> None:
    try:
        parsed = parse_usb_uri(text)
    except TransportError:
        return
    assert 0 <= parsed.vid <= 0xFFFF
    assert parsed.pid is None or 0 <= parsed.pid <= 0xFFFF
    assert 0 <= parsed.lun <= 15


@given(raw=st.binary(max_size=1024))
def test_protocol_parsers_crash_resistance(raw: bytes) -> None:
    # USBPcap scanner must never raise on arbitrary bytes
    txs = parse_usbpcap_bytes(raw, include_standard=True)
    assert isinstance(txs, list)

    # All binary parsers must either return a valid domain object or raise ProtocolError
    for parser in (
        parse_inquiry,
        parse_firmware_ver,
        parse_sd_state,
        parse_execute_ext_frame,
        parse_finger_records,
        parse_cos_response,
    ):
        with contextlib.suppress(ProtocolError):
            parser(raw)
