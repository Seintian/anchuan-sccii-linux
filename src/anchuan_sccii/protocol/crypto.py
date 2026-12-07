"""Pure-Python FIPS 46-3 DES / 3DES-EDE-ECB primitives for Anchuan CheckInSD auth.

Matches `DiskImage.dll::des_crypt` (`0x10001940`, mode=2 = 3-key 3DES-EDE-ECB)
and `UserTool.exe` (`0x00406fb0..0x00407076`) credential proof derivation:

1. `trans_key = calc_trans_key(password, seed_512)` (32 bytes)
2. `key_24 = trans_key[8:32]` (`K1 = [8:16]`, `K2 = [16:24]`, `K3 = [24:32]`)
3. `proof_32 = tdes_ede_ecb_encrypt(trans_key[0:32], key_24)` (4 blocks of 8 bytes)
4. `checkin_payload = proof_32 + seed_512[32:512]` (512 bytes)
"""

from __future__ import annotations

from typing import Literal

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.cdb import SECTOR_SIZE, calc_trans_key

# fmt: off
# FIPS 46-3 Standard DES Tables (1-indexed bit positions)
_IP: tuple[int, ...] = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

_FP: tuple[int, ...] = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
)

_E: tuple[int, ...] = (
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

_P: tuple[int, ...] = (
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
)

_PC1: tuple[int, ...] = (
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
)

_PC2: tuple[int, ...] = (
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

_SHIFTS: tuple[int, ...] = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)

_SBOX: tuple[tuple[int, ...], ...] = (
    (
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ),
    (
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ),
    (
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ),
    (
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ),
    (
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ),
    (
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ),
    (
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ),
    (
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ),
)
# fmt: on


def _permute(val: int, table: tuple[int, ...], in_bits: int) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((val >> (in_bits - pos)) & 1)
    return out


def _rol28(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (28 - shift))) & 0x0FFFFFFF


def _des_subkeys(key: bytes) -> list[int]:
    if len(key) != 8:
        raise ProtocolError(f"DES key must be exactly 8 bytes, got {len(key)}")
    k64 = int.from_bytes(key, "big")
    k56 = _permute(k64, _PC1, 64)
    c = (k56 >> 28) & 0x0FFFFFFF
    d = k56 & 0x0FFFFFFF
    subkeys: list[int] = []
    for shift in _SHIFTS:
        c = _rol28(c, shift)
        d = _rol28(d, shift)
        subkeys.append(_permute((c << 28) | d, _PC2, 56))
    return subkeys


def _feistel(r: int, subkey: int) -> int:
    expanded = _permute(r, _E, 32) ^ subkey
    s_out = 0
    for i in range(8):
        chunk = (expanded >> (42 - 6 * i)) & 0x3F
        row = ((chunk & 0x20) >> 4) | (chunk & 0x01)
        col = (chunk >> 1) & 0x0F
        s_out = (s_out << 4) | _SBOX[i][(row << 4) | col]
    return _permute(s_out, _P, 32)


def _des_crypt_block(block: bytes, subkeys: list[int]) -> bytes:
    if len(block) != 8:
        raise ProtocolError(f"DES block must be exactly 8 bytes, got {len(block)}")
    b64 = _permute(int.from_bytes(block, "big"), _IP, 64)
    left = (b64 >> 32) & 0xFFFFFFFF
    right = b64 & 0xFFFFFFFF
    for sk in subkeys:
        left, right = right, left ^ _feistel(right, sk)
    preoutput = (right << 32) | left
    return _permute(preoutput, _FP, 64).to_bytes(8, "big")


def des_encrypt_block(block: bytes, key: bytes) -> bytes:
    """Encrypt a single 8-byte block using FIPS 46-3 DES."""
    return _des_crypt_block(block, _des_subkeys(key))


def des_decrypt_block(block: bytes, key: bytes) -> bytes:
    """Decrypt a single 8-byte block using FIPS 46-3 DES."""
    return _des_crypt_block(block, _des_subkeys(key)[::-1])


def tdes_ede_ecb_encrypt(data: bytes, key_24: bytes) -> bytes:
    """Encrypt `data` (multiple of 8 bytes) with 3-key 3DES-EDE-ECB (`E_K3(D_K2(E_K1(x)))`)."""
    if len(key_24) != 24:
        raise ProtocolError(f"3DES-EDE key must be 24 bytes, got {len(key_24)}")
    if len(data) == 0 or len(data) % 8 != 0:
        raise ProtocolError(f"3DES-EDE-ECB data must be a non-empty multiple of 8 bytes, got {len(data)}")
    sk1 = _des_subkeys(key_24[0:8])
    sk2_dec = _des_subkeys(key_24[8:16])[::-1]
    sk3 = _des_subkeys(key_24[16:24])
    out = bytearray()
    for off in range(0, len(data), 8):
        blk = data[off : off + 8]
        blk = _des_crypt_block(blk, sk1)
        blk = _des_crypt_block(blk, sk2_dec)
        blk = _des_crypt_block(blk, sk3)
        out.extend(blk)
    return bytes(out)


def tdes_ede_ecb_decrypt(data: bytes, key_24: bytes) -> bytes:
    """Decrypt `data` (multiple of 8 bytes) with 3-key 3DES-EDE-ECB (`D_K1(E_K2(D_K3(x)))`)."""
    if len(key_24) != 24:
        raise ProtocolError(f"3DES-EDE key must be 24 bytes, got {len(key_24)}")
    if len(data) == 0 or len(data) % 8 != 0:
        raise ProtocolError(f"3DES-EDE-ECB data must be a non-empty multiple of 8 bytes, got {len(data)}")
    sk1_dec = _des_subkeys(key_24[0:8])[::-1]
    sk2 = _des_subkeys(key_24[8:16])
    sk3_dec = _des_subkeys(key_24[16:24])[::-1]
    out = bytearray()
    for off in range(0, len(data), 8):
        blk = data[off : off + 8]
        blk = _des_crypt_block(blk, sk3_dec)
        blk = _des_crypt_block(blk, sk2)
        blk = _des_crypt_block(blk, sk1_dec)
        out.extend(blk)
    return bytes(out)


def _swap_u32_words(data: bytes) -> bytes:
    """Byte-swap every 4-byte word to match DiskImage.dll's little-endian uint32_t DES word casts."""
    out = bytearray(len(data))
    for off in range(0, len(data), 4):
        out[off : off + 4] = data[off : off + 4][::-1]
    return bytes(out)


def diskimage_tdes_ede_ecb_encrypt(data: bytes, key_24: bytes) -> bytes:
    """3-key 3DES-EDE-ECB matching `DiskImage.dll::des_crypt` (RVA `0x1940`, mode=2, encrypt=1).

    `DiskImage.dll` casts 8-byte keys and 8-byte data blocks directly to little-endian
    x86 `uint32_t[2]` before indexing bits MSB-first (`0x80000000 >> (bit - 1)`),
    which is equivalent to byte-swapping each 32-bit word before and after standard
    FIPS 46-3 3DES-EDE-ECB.
    """
    swapped_data = _swap_u32_words(data)
    swapped_key = _swap_u32_words(key_24)
    return _swap_u32_words(tdes_ede_ecb_encrypt(swapped_data, swapped_key))


def build_checkin_proof(
    password: bytes,
    seed: bytes,
    *,
    max_len: int = 0x80,
    des_word_endian: Literal["little", "big"] = "little",
) -> bytes:
    """Build the 512-byte `CheckInSD` (`0xFB 0x22`) credential proof block.

    Matches `UserTool.exe` (`0x0040b4a5..0x0040b546`) and `DiskImage.dll::des_crypt`:
    - Derives 32-byte `trans_key = calc_trans_key(password, seed[:512])`
    - Encrypts `trans_key[0:32]` (4 x 8B blocks) using either `DiskImage.dll`
      little-endian-word 3DES-EDE-ECB (`des_word_endian="little"`) or standard
      big-endian FIPS 46-3 3DES-EDE-ECB (`des_word_endian="big"`) with `key_24 = trans_key[8:32]`
    - Returns `encrypted_32 + seed[32:512]` (512 bytes)
    """
    if len(seed) < SECTOR_SIZE:
        raise ProtocolError(f"CheckInSD seed must be at least {SECTOR_SIZE} bytes, got {len(seed)}")
    if des_word_endian not in ("little", "big"):
        raise ProtocolError(f"des_word_endian must be 'little' or 'big', got {des_word_endian!r}")
    trans_key = calc_trans_key(password, seed[:SECTOR_SIZE], max_len=max_len)
    if des_word_endian == "little":
        encrypted_32 = diskimage_tdes_ede_ecb_encrypt(trans_key, trans_key[8:32])
    else:
        encrypted_32 = tdes_ede_ecb_encrypt(trans_key, trans_key[8:32])
    return encrypted_32 + seed[32:SECTOR_SIZE]
