"""Manufacturer device profile and capability registry for Aisino / Anchuan USB keys."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

AISINO_VID = 0xABCD

DesWordEndian = Literal["little", "big"]


@dataclass(frozen=True, slots=True)
class DeviceCapabilities:
    """Hardware and firmware protocol capabilities for a device profile."""

    max_enrolled_fingers: int = 10
    enroll_presses: int = 6
    image_width: int = 160
    image_height: int = 160
    checkin_unlocks_privdisk: bool = True
    checkin_flag: int = 0
    des_word_endian: DesWordEndian = "little"
    supports_get_sd_state_on_control_lun: bool = False
    control_lun: int = 2
    privdisk_lun: int = 1
    public_lun: int = 0
    handshake_timeout_ms: int = 5_000
    command_timeout_ms: int = 45_000

    @property
    def image_size_bytes(self) -> int:
        """Total size in bytes of a raw 8-bit grayscale fingerprint sensor image."""
        return self.image_width * self.image_height


@dataclass(frozen=True, slots=True)
class DeviceProfile:
    """Descriptor binding USB/SCSI identity metadata to protocol capabilities."""

    profile_id: str
    manufacturer: str
    model_name: str
    vid: int
    pid: int | None
    firmware_prefixes: tuple[str, ...] = ()
    inquiry_vendors: tuple[str, ...] = ()
    capabilities: DeviceCapabilities = field(default_factory=DeviceCapabilities)


AISINO_SCCII_V1 = DeviceProfile(
    profile_id="aisino-sccii-v1",
    manufacturer="AisinoChip / Anchuan",
    model_name="Anchuan SCCII USB Fingerprint PrivDisk",
    vid=AISINO_VID,
    pid=0x1000,
    firmware_prefixes=("AisinoChip",),
    inquiry_vendors=("ANCHUAN", "AISINO"),
    capabilities=DeviceCapabilities(),
)

AISINO_FAMILY_GENERIC = DeviceProfile(
    profile_id="aisino-family-generic",
    manufacturer="AisinoChip / Anchuan",
    model_name="Aisino / Anchuan USB Security Key (Generic)",
    vid=AISINO_VID,
    pid=None,
    firmware_prefixes=("AisinoChip", "Aisino", "Anchuan"),
    inquiry_vendors=("ANCHUAN", "AISINO"),
    capabilities=DeviceCapabilities(),
)


class DeviceProfileRegistry:
    """Ordered registry resolving USB/SCSI device descriptors to a `DeviceProfile`."""

    def __init__(self, profiles: Iterable[DeviceProfile] = ()) -> None:
        self._profiles: dict[str, DeviceProfile] = {}
        for profile in profiles:
            self.register(profile)

    def register(self, profile: DeviceProfile) -> None:
        """Register or replace a device profile by its `profile_id`."""
        self._profiles[profile.profile_id] = profile

    def all_profiles(self) -> tuple[DeviceProfile, ...]:
        """Return all registered profiles in registration order."""
        return tuple(self._profiles.values())

    def match(
        self,
        *,
        vid: int | None = None,
        pid: int | None = None,
        firmware: str | None = None,
        inquiry_vendor: str | None = None,
    ) -> DeviceProfile:
        """Resolve the best-matching profile using deterministic precedence.

        Precedence:
        1. Exact `(vid, pid)` match.
        2. Case-insensitive `firmware` prefix match (preferring matching `vid` and specific `pid`).
        3. Manufacturer wildcard (`vid` match with `pid is None`).
        4. Case-insensitive `inquiry_vendor` match.
        5. Fallback to `AISINO_FAMILY_GENERIC`.
        """
        profiles = tuple(self._profiles.values())

        # 1. Exact VID + PID match
        if vid is not None and pid is not None:
            for profile in profiles:
                if profile.vid == vid and profile.pid == pid:
                    return profile

        # 2. Firmware prefix match
        if firmware:
            fw_lower = firmware.strip().lower()
            fw_matches = [
                p for p in profiles if any(fw_lower.startswith(prefix.lower()) for prefix in p.firmware_prefixes)
            ]
            if fw_matches:
                if vid is not None:
                    for p in fw_matches:
                        if p.vid == vid and p.pid is not None:
                            return p
                    for p in fw_matches:
                        if p.vid == vid:
                            return p
                return fw_matches[0]

        # 3. VID-only manufacturer wildcard match
        if vid is not None:
            for profile in profiles:
                if profile.vid == vid and profile.pid is None:
                    return profile

        # 4. SCSI INQUIRY vendor string match
        if inquiry_vendor:
            vendor_lower = inquiry_vendor.strip().lower()
            for profile in profiles:
                if any(
                    vendor_lower == v.lower() or vendor_lower.startswith(v.lower()) for v in profile.inquiry_vendors
                ):
                    return profile

        # 5. Safe fallback
        return AISINO_FAMILY_GENERIC


DEFAULT_REGISTRY = DeviceProfileRegistry((AISINO_SCCII_V1, AISINO_FAMILY_GENERIC))

__all__ = [
    "AISINO_FAMILY_GENERIC",
    "AISINO_SCCII_V1",
    "AISINO_VID",
    "DEFAULT_REGISTRY",
    "DesWordEndian",
    "DeviceCapabilities",
    "DeviceProfile",
    "DeviceProfileRegistry",
]
