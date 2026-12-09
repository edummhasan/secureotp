"""OTA secured command packet (3GPP TS 31.115 / ETSI TS 102 225 structure).

Layout of a command packet:
    CPL(2) CHL(1) SPI(2) KIc(1) KID(1) TAR(3) CNTR(5) PCNTR(1) RC/CC/DS(n) secured-data

In production this outer layer is built and secured by the mobile operator's
OTA platform with the operator's (or SecureOTP's security-domain) KIc/KID keys.
The reference implementation builds it in LAB MODE only: SPI = 0x0000 (no
ciphering, no checksum). That is safe here because the SecureOTP layer inside
(sop.py) is authenticated and encrypted end to end. Do not use lab mode on a
live network: configure the card's minimum security level and let the OTA
platform apply real KIc/KID protection.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

SECUREOTP_TAR = b"SOT"        # 0x534F54: application address of the SecureOTP applet (to be registered)
LAB_SPI = b"\x00\x00"


@dataclass
class CommandPacket:
    tar: bytes
    counter: int
    secured_data: bytes
    spi: bytes = LAB_SPI
    kic: int = 0
    kid: int = 0
    pcntr: int = 0
    rc_cc_ds: bytes = b""

    def encode(self) -> bytes:
        header = (self.spi + bytes([self.kic, self.kid]) + self.tar + self.counter.to_bytes(5, "big")
                  + bytes([self.pcntr]) + self.rc_cc_ds)
        body = bytes([len(header)]) + header + self.secured_data
        return struct.pack(">H", len(body)) + body

    @classmethod
    def decode(cls, data: bytes) -> "CommandPacket":
        (cpl,) = struct.unpack(">H", data[:2])
        body = data[2:2 + cpl]
        if len(body) != cpl:
            raise ValueError("truncated command packet")
        chl = body[0]
        h = body[1:1 + chl]
        spi, kic, kid, tar = h[0:2], h[2], h[3], h[4:7]
        counter = int.from_bytes(h[7:12], "big")
        pcntr = h[12]
        rc = h[13:chl]
        if spi != LAB_SPI:
            raise NotImplementedError("only lab-mode SPI 0x0000 is implemented in the reference")
        return cls(tar=tar, counter=counter, secured_data=body[1 + chl:], spi=spi, kic=kic, kid=kid,
                   pcntr=pcntr, rc_cc_ds=rc)


HEADER_OVERHEAD = 2 + 1 + 13     # CPL + CHL + header without checksum
