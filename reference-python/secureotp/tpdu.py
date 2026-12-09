"""SMS TPDUs (3GPP TS 23.040) and the SMS-PP data-download ENVELOPE (3GPP TS 31.111).

MT path:  platform -> SMS-DELIVER TPDU(s) with PID 0x7F, DCS 0xF6, UDH IEI 0x70
          -> the phone wraps each TPDU in ENVELOPE(SMS-PP DOWNLOAD) and sends it to the SIM.
MO path:  the applet issues SEND SHORT MESSAGE with an SMS-SUBMIT TPDU to the SecureOTP short code.

The virtual phone (phone.py) performs exactly the wrapping a real handset does, so
the same ENVELOPE bytes can later be sent to a real test SIM through a PC/SC reader.
"""
from __future__ import annotations

import datetime as dt
import itertools
from dataclasses import dataclass

PID_USIM_DATA_DOWNLOAD = 0x7F
DCS_8BIT_CLASS2 = 0xF6
DCS_8BIT = 0x04
IEI_CONCAT_8 = 0x00
IEI_CPI = 0x70            # command packet identifier (TS 31.115)
MAX_UD = 140

_ref = itertools.count(1)


# --------------------------------------------------------------- addresses
def encode_address(number: str) -> bytes:
    digits = number.lstrip("+")
    toa = 0x91 if number.startswith("+") else 0x81
    padded = digits + ("F" if len(digits) % 2 else "")
    semi = bytes(int(padded[i + 1], 16) << 4 | int(padded[i], 16) for i in range(0, len(padded), 2))
    return bytes([len(digits), toa]) + semi


def decode_address(data: bytes, offset: int) -> tuple[str, int]:
    n_digits, toa = data[offset], data[offset + 1]
    n_bytes = (n_digits + 1) // 2
    raw = data[offset + 2: offset + 2 + n_bytes]
    digits = "".join(f"{b & 0xF:X}{b >> 4:X}" for b in raw)[:n_digits]
    return ("+" if toa == 0x91 else "") + digits, offset + 2 + n_bytes


def encode_scts(t: dt.datetime) -> bytes:
    def sw(v: int) -> int:
        return ((v % 10) << 4) | (v // 10)
    return bytes([sw(t.year % 100), sw(t.month), sw(t.day), sw(t.hour), sw(t.minute), sw(t.second), 0x00])


# --------------------------------------------------------------- MT: SMS-DELIVER
@dataclass
class DeliverTpdu:
    originator: str
    user_data: bytes          # without UDH
    udh: bytes                # information elements, without the UDHL byte
    pid: int = PID_USIM_DATA_DOWNLOAD
    dcs: int = DCS_8BIT_CLASS2

    def encode(self, when: dt.datetime | None = None) -> bytes:
        when = when or dt.datetime(2026, 12, 6, 9, 0, 0)
        ud = (bytes([len(self.udh)]) + self.udh if self.udh else b"") + self.user_data
        if len(ud) > MAX_UD:
            raise ValueError("user data exceeds 140 bytes; split first")
        first = 0x04 | (0x40 if self.udh else 0x00)     # MTI=00 DELIVER, MMS=1, UDHI
        return (bytes([first]) + encode_address(self.originator) + bytes([self.pid, self.dcs])
                + encode_scts(when) + bytes([len(ud)]) + ud)

    @classmethod
    def decode(cls, data: bytes) -> "DeliverTpdu":
        first = data[0]
        if first & 0x03 != 0x00:
            raise ValueError("not an SMS-DELIVER")
        oa, off = decode_address(data, 1)
        pid, dcs = data[off], data[off + 1]
        off += 2 + 7
        udl = data[off]
        ud = data[off + 1: off + 1 + udl]
        udh = b""
        if first & 0x40:
            udh = ud[1:1 + ud[0]]
            ud = ud[1 + ud[0]:]
        return cls(oa, ud, udh, pid, dcs)

    def elements(self) -> dict[int, bytes]:
        out, i = {}, 0
        while i < len(self.udh):
            iei, ln = self.udh[i], self.udh[i + 1]
            out[iei] = self.udh[i + 2: i + 2 + ln]
            i += 2 + ln
        return out


def secured_packet_to_tpdus(originator: str, command_packet: bytes) -> list[bytes]:
    """Split a command packet over one or more SMS-DELIVER TPDUs (CPI in the first segment only)."""
    single_room = MAX_UD - 1 - 2                       # UDHL + IEI 70 + len 00
    if len(command_packet) <= single_room:
        return [DeliverTpdu(originator, command_packet, bytes([IEI_CPI, 0])).encode()]
    first_room = MAX_UD - 1 - 5 - 2                    # UDHL + concat IE + CPI IE
    next_room = MAX_UD - 1 - 5
    chunks = [command_packet[:first_room]]
    rest = command_packet[first_room:]
    while rest:
        chunks.append(rest[:next_room])
        rest = rest[next_room:]
    ref = next(_ref) & 0xFF
    out = []
    for i, chunk in enumerate(chunks, start=1):
        udh = bytes([IEI_CONCAT_8, 3, ref, len(chunks), i])
        if i == 1:
            udh += bytes([IEI_CPI, 0])
        out.append(DeliverTpdu(originator, chunk, udh).encode())
    return out


# --------------------------------------------------------------- MO: SMS-SUBMIT
_mr = itertools.count(1)


def submit_tpdus(destination: str, payload: bytes) -> list[bytes]:
    """SMS-SUBMIT TPDU(s) the applet hands to SEND SHORT MESSAGE (8-bit data, concatenated if needed)."""
    def one(ud_body: bytes, udh: bytes) -> bytes:
        ud = (bytes([len(udh)]) + udh if udh else b"") + ud_body
        first = 0x01 | (0x40 if udh else 0x00)          # MTI=01 SUBMIT, no VP
        return bytes([first, next(_mr) & 0xFF]) + encode_address(destination) + bytes([0x00, DCS_8BIT, len(ud)]) + ud

    if len(payload) <= MAX_UD:
        return [one(payload, b"")]
    room = MAX_UD - 1 - 5
    chunks = [payload[i:i + room] for i in range(0, len(payload), room)]
    ref = next(_ref) & 0xFF
    return [one(c, bytes([IEI_CONCAT_8, 3, ref, len(chunks), i + 1])) for i, c in enumerate(chunks)]


def parse_submit(data: bytes) -> tuple[str, bytes, dict[int, bytes]]:
    first = data[0]
    if first & 0x03 != 0x01:
        raise ValueError("not an SMS-SUBMIT")
    da, off = decode_address(data, 2)
    off += 2                      # PID, DCS
    udl = data[off]
    ud = data[off + 1: off + 1 + udl]
    ies: dict[int, bytes] = {}
    if first & 0x40:
        udh = ud[1:1 + ud[0]]
        i = 0
        while i < len(udh):
            ies[udh[i]] = udh[i + 2: i + 2 + udh[i + 1]]
            i += 2 + udh[i + 1]
        ud = ud[1 + ud[0]:]
    return da, ud, ies


# --------------------------------------------------------------- ENVELOPE
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n <= 0xFF:
        return bytes([0x81, n])
    raise ValueError("length too large")


def envelope_sms_pp_download(tpdu: bytes, smsc: str = "+8801700000000") -> bytes:
    """ENVELOPE (SMS-PP DOWNLOAD) APDU exactly as a handset sends it to the UICC (TS 31.111 7.1.1)."""
    addr = encode_address(smsc)[1:]           # TON/NPI + digits, without the digit count
    value = (b"\x82\x02\x83\x81"                # device identities: network -> UICC
             + b"\x86" + _ber_len(len(addr)) + addr
             + b"\x8B" + _ber_len(len(tpdu)) + tpdu)
    data = b"\xD1" + _ber_len(len(value)) + value
    if len(data) > 255:
        raise ValueError("ENVELOPE too long")
    return bytes([0x80, 0xC2, 0x00, 0x00, len(data)]) + data


def parse_envelope(apdu: bytes) -> bytes:
    """Return the SMS TPDU from an ENVELOPE(SMS-PP DOWNLOAD) APDU."""
    if apdu[:2] != b"\x80\xC2":
        raise ValueError("not an ENVELOPE")
    data = apdu[5:5 + apdu[4]]
    if data[0] != 0xD1:
        raise ValueError("not SMS-PP download")

    def read_len(buf: bytes, i: int) -> tuple[int, int]:
        return (buf[i + 1], i + 2) if buf[i] == 0x81 else (buf[i], i + 1)

    total, i = read_len(data, 1)
    end = i + total
    while i < end:
        tag = data[i]
        ln, j = read_len(data, i + 1)
        if tag & 0x7F == 0x0B:
            return data[j:j + ln]
        i = j + ln
    raise ValueError("no SMS TPDU in ENVELOPE")
