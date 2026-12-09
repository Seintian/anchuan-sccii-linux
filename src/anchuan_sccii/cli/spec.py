"""Recovered hardware and vendor SCSI protocol specification summary for `anchuan-ctl spec`."""

from __future__ import annotations

PROTOCOL_SPEC_SUMMARY: dict[str, object] = {
    "device": "Anchuan SCCII USB Fingerprint Key / PrivDisk (AisinoChip UDisk Ver0.3.9.5_8064_ofilm)",
    "vid": "0xABCD",
    "pid": "0x1000",
    "usb_class": "0x08:0x06:0x50 (Mass Storage / SCSI / BOT)",
    "windows_ioctl": "0x0004D004 / 0x0004D014 (SCSI Pass-Through, DEVICEIO.dll / DiskImage.dll)",
    "linux_ioctl": "0x2285 (SG_IO on /dev/sg*)",
    "default_timeout_s": 45,
    "vendor_opcodes": {
        "0xF7": "SendCosCmd (16-byte CDB, 2-phase OUT->IN COS APDU tunnel, RVA 0x0033c0)",
        "0xF8": (
            "ExecuteCmd / ExecuteCmd_ext (12-byte CDB, 2-byte BE length header; "
            "0x02 DetectFinger, 0x03 VerifyFinger, 0x04 ListFingers, 0x05 UpdateFingerInfo, "
            "0x06 DeleteFinger, 0x07 EnrollStep, 0x08 EnrollCommit, 0x09 WriteUserNote, "
            "0x0A SetModuleConfig, 0x0B GetModuleConfig, 0x0C Reboot, 0x0D/0x0E Image, "
            "0x0F EnrollState, 0xAA VrfAuth, 0xAB GetAuthChallenge, 0xAC WriteAuthBlock, "
            "0xB0 PassThroughCMD, 0xFF GetModuleInfo)"
        ),
        "0xFB": {
            "0x10": "EnableHiddenDisk (RVA 0x001810)",
            "0x13": "SetVerifyMethod / SetVerifyMethod_ex (cdb[2]=0x55, cdb[6]=0x5A password / 0xA5 finger)",
            "0x21": "VerifyPassword (OUT sectors*512 B, RVA 0x0037d0)",
            "0x22": "CheckInSD (OUT sectors*512 B, 3DES(CalcTransKey), RVA 0x001560)",
            "0x23": "SetPassword (OUT sectors*512 B, RVA 0x003580)",
            "0x25": "LogoutSD (RVA 0x002860)",
            "0x26": "GetDataKey (IN sectors*512 B, RVA 0x001fb0)",
            "0x40": "VerifyAdminPassword (OUT sectors*512 B, RVA 0x003770)",
            "0x42": "UnlockDisk (RVA 0x003700)",
            "0x44": "GetSDState (IN 1 B, RVA 0x002730)",
            "0x46": "GetSeedKey (IN sectors*512 B, RVA 0x002780)",
        },
        "0xFC": {
            "0x00": "GetFirmwareVer (IN 512 B, RVA 0x002210)",
            "0x02": "GetDiskLun (IN 1 B, RVA 0x002070)",
            "0x04": "GetSN (IN 16 B, DiskImage.dll RVA 0x004be0)",
            "0x20": "GetDiskInfoTable (IN 512 B, RVA 0x002010)",
        },
    },
}
