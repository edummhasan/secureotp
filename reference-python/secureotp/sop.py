"""SecureOTP Protocol (SOP) message formats. Runtime is protocol 2.0 (v0.5); v1 framing is kept for the frozen vectors.

Protocol 2.0 (version byte 0x02): keys on the SIM only.
  MT sealed   header || eph_pub(65) || AES-128-CCM(K, nonce, body, aad = header || eph_pub)
              K = HKDF(ECDH(eph, K_box of the slot), "SOTP v2 box" || eph_pub || box_pub, 16)
              Anyone with the slot's PUBLIC box key can seal (the platform, or the bank end to end);
              only the SIM can open.
  MT plain    ACTIVATE_SLOT: header || name_idx(2) || inst_pub(65) || inst_sig(64) || hint(4) || policy(1)
              (nothing secret; the institution signature covers every field, the catalog vouches for its key)
  MO          SLOT_PROOF:        header || sign_pub(65) || box_pub(65) || tag(16)
              HANDOVER_RESPONSE: header || decision(1) || sig(64)       (sig already binds counter and slot)
              FRAUD_REPORT:      header || body || sig(64) over "SOTP-MO-2" || sim_id || sid || ver || header || body
  No enrollment messages and no shared master: the first ACTIVATE_SLOT on a card also sets the PIN.
  OTP only: types 04, 05 and 11 (payment approval) are withdrawn; banks confirm payments in their own systems.

v1 description, for reference:

An SOP message is carried inside an OTA secured command packet (ota.py), inside
an SMS (tpdu.py). Layout:

  Encrypted message
    version(1) type(1) slot(1) counter(4) timestamp(4)   <- header, authenticated (AAD)
    [service_id(4) key_version(1)]                       <- ACTIVATE_SLOT only, also AAD
    ciphertext || tag(8)                                 <- AES-128-CCM under K_enc

  Plain (signed) message, enrollment only
    version(1) type(1) body

Nonce (13 bytes) = direction(1) || slot(1) || counter(4) || type(1) || 00*6
  direction 0x00 = platform -> SIM (MT), 0x01 = SIM -> platform (MO).
  MO messages reuse the counter of the MT message they answer, and the SIM
  answers each MT message at most once, so a nonce never repeats under a key.
"""
from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass, field
from enum import IntEnum

from . import crypto

VERSION = 0x01          # protocol 1.x framing (frozen vectors only)
VERSION2 = 0x02         # protocol 2.0, keys on the SIM only (runtime from v0.5)
DIR_MT = 0x00
DIR_MO = 0x01


class MsgType(IntEnum):
    ACTIVATE_SLOT = 0x01      # MT  institution-signed activation of a service record
    SLOT_PROOF = 0x02         # MO  proof of activation code + slot signing public key
    OTP_DELIVER = 0x03        # MT  encrypted OTP with amount and payee
    APPROVAL_REQUEST = 0x04   # MT  1.x only; withdrawn in 2.0 (OTP only)
    APPROVAL_RESPONSE = 0x05  # MO  1.x only; withdrawn in 2.0
    FRAUD_REPORT = 0x06       # MO  user pressed "Not me"
    ROTATE_KEY = 0x07         # MT  (spec only in v1 reference)
    REVOKE_SLOT = 0x08        # MT  delete a service record
    UNLOCK = 0x09             # MT  2.0: plain, bank-signed; lets the customer choose a new PIN after the bank re-verified them
    STATUS = 0x0A             # MO  acknowledgement / error code
    REGISTER_REQUEST = 0x0B   # MO  (1.3) plain "add this bank" from the SIM menu or SMS keyword; non-secret
    ENROLL_INIT = 0x0C        # MT  1.x only; withdrawn in 2.0 (no shared master)
    ENROLL_RESPONSE = 0x0D    # MO  1.x only; withdrawn in 2.0
    HANDOVER_REQUEST = 0x0E   # MT  "move this service to a new SIM / phone?" sent to the OLD endpoint
    HANDOVER_RESPONSE = 0x0F  # MO  old endpoint's signed approve / not-me
    SLOT_STATUS = 0x10        # MT  (v0.3) bank-confirmed outcome of a setup or move: ready / waiting / blocked ...
    APPROVAL_RESULT = 0x11    # MT  1.2-1.3 only; withdrawn in 2.0


MO_TYPES = {MsgType.SLOT_PROOF, MsgType.APPROVAL_RESPONSE, MsgType.FRAUD_REPORT,
            MsgType.STATUS, MsgType.REGISTER_REQUEST, MsgType.ENROLL_RESPONSE, MsgType.HANDOVER_RESPONSE}

# Endpoint kinds (where the keys live)
EP_SIM = 0x01        # SIM / eSIM applet (feature phones, Android, HarmonyOS, iPhone where STK works)
EP_APP = 0x02        # withdrawn in v0.5.1 (phone app dropped: keys on the SIM only); value reserved

PLAIN_TYPES = {MsgType.ENROLL_INIT, MsgType.ENROLL_RESPONSE, MsgType.REGISTER_REQUEST}

# Bank display policy (1.3): one byte after the account hint in ACTIVATE_SLOT. A customer setting can
# never go below what the bank allows. Absent = DEFAULT_POLICY.
POL_NO_PIN_SIGNIN = 0x01      # 1.3 only. Withdrawn in 2.0: every code needs the SecureOTP PIN; the bit is ignored
POL_BIOMETRIC = 0x02          # withdrawn in v0.5.1 (no app endpoint); ignored, value reserved
POL_DETAILS_ON_ALERT = 0x04   # customer may choose to show bank, amount and payee on the first alert
DEFAULT_POLICY = POL_DETAILS_ON_ALERT

# Where a REGISTER_REQUEST came from (1.3)
CH_SIM_MENU, CH_APP, CH_SMS_KEYWORD = 1, 2, 3   # CH_APP withdrawn in v0.5.1 (no phone app); value reserved


class Decision(IntEnum):
    APPROVE = 1
    REJECT = 2
    NOT_ME = 3


class SlotStatus(IntEnum):
    """Body of SLOT_STATUS (v0.3). The endpoint shows "ready" only after receiving READY or COOLING."""
    READY = 1                 # bank confirmed: service usable
    COOLING = 2               # bank confirmed after a SIM / phone change: large payments limited for a while
    WAITING_OLD_DEVICE = 3    # approve the move on the old phone, or use bank-assisted recovery
    BLOCKED = 4               # move refused ("I didn't request this" on the old phone, or by the bank)
    FAILED = 5                # setup code did not match
    MOVED = 6                 # sent to the OLD endpoint once the move is confirmed


class Outcome(IntEnum):
    """Body of APPROVAL_RESULT (v0.3): what the bank did with the customer's answer."""
    CONFIRMED = 1             # bank verified the signature and accepted the approval
    DECLINE_RECORDED = 2      # bank recorded the customer's decline
    EXPIRED = 3               # answer arrived after the request expired: nothing done
    REPORT_RECEIVED = 4       # "I didn't request this" received
    FAILED = 5                # bank could not accept the approval: nothing done


class Status(IntEnum):
    OK = 0x00
    BAD_TAG = 0x01
    REPLAY = 0x02
    UNKNOWN_SLOT = 0x03
    BAD_SIGNATURE = 0x04
    PIN_LOCKED = 0x05
    EXPIRED = 0x06
    TABLE_FULL = 0x07
    NOT_ENROLLED = 0x08


CURRENCY_BDT = 0x01
ENC_ASCII = 0x00
ENC_UCS2 = 0x01

HEADER_LEN = 11
ACTIVATE_EXT_LEN = 5


# ------------------------------------------------------------------ helpers
def nonce(direction: int, slot: int, counter: int, msg_type: int) -> bytes:
    return bytes([direction, slot]) + counter.to_bytes(4, "big") + bytes([msg_type]) + b"\x00" * 6


def otp_to_bcd(otp: str) -> tuple[int, bytes]:
    if not (otp.isdigit() and 4 <= len(otp) <= 8):
        raise ValueError("OTP must be 4 to 8 digits")
    nibbles = [int(c) for c in otp] + [0xF] * (8 - len(otp))
    return len(otp), bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, 8, 2))


def bcd_to_otp(digits: int, data: bytes) -> str:
    nibbles = []
    for b in data:
        nibbles += [b >> 4, b & 0xF]
    return "".join(str(n) for n in nibbles[:digits])


def encode_text(text: str) -> bytes:
    try:
        raw = text.encode("ascii")
        enc = ENC_ASCII
        limit = 24
    except UnicodeEncodeError:
        raw = text.encode("utf-16-be")   # UCS2 for Bangla
        enc = ENC_UCS2
        limit = 24                        # 12 Bangla characters
    if len(raw) > limit:
        raise ValueError(f"payee text too long ({len(raw)} bytes, max {limit})")
    return bytes([enc, len(raw)]) + raw


def decode_text(data: bytes, offset: int) -> tuple[str, int]:
    enc, length = data[offset], data[offset + 1]
    raw = data[offset + 2: offset + 2 + length]
    text = raw.decode("ascii") if enc == ENC_ASCII else raw.decode("utf-16-be")
    return text, offset + 2 + length


def encode_hint(hint: str) -> bytes:
    """Masked account hint, last 4 digits ("4821"), shown in setup prompts. Empty = none."""
    hint = hint[-4:] if hint else ""
    if hint and not hint.isdigit():
        raise ValueError("account hint must be digits")
    return hint.encode("ascii").rjust(4, b"\x00")


def decode_hint(data: bytes) -> str:
    return data.lstrip(b"\x00").decode("ascii")


# ------------------------------------------------------------------ bodies
@dataclass
class OtpBody:
    otp: str
    ttl_s: int
    amount_poisha: int
    payee: str
    reference: int
    currency: int = CURRENCY_BDT

    def encode(self) -> bytes:
        digits, bcd = otp_to_bcd(self.otp)
        return (bytes([digits]) + bcd + struct.pack(">HIB", self.ttl_s, self.amount_poisha, self.currency)
                + encode_text(self.payee) + struct.pack(">I", self.reference))

    @classmethod
    def decode(cls, data: bytes) -> "OtpBody":
        digits = data[0]
        otp = bcd_to_otp(digits, data[1:5])
        ttl, amount, currency = struct.unpack(">HIB", data[5:12])
        payee, off = decode_text(data, 12)
        (ref,) = struct.unpack(">I", data[off:off + 4])
        return cls(otp, ttl, amount, payee, ref, currency)


@dataclass
class ApprovalBody:
    ttl_s: int
    amount_poisha: int
    payee: str
    reference: int
    confirm_digits: int = 2          # digits of the amount the user must re-enter (0 = none)
    currency: int = CURRENCY_BDT

    def encode(self) -> bytes:
        return (struct.pack(">HIBB", self.ttl_s, self.amount_poisha, self.currency, self.confirm_digits)
                + encode_text(self.payee) + struct.pack(">I", self.reference))

    @classmethod
    def decode(cls, data: bytes) -> "ApprovalBody":
        ttl, amount, currency, confirm = struct.unpack(">HIBB", data[:8])
        payee, off = decode_text(data, 8)
        (ref,) = struct.unpack(">I", data[off:off + 4])
        return cls(ttl, amount, payee, ref, confirm, currency)


def approval_signing_message(sim_id: bytes, service_id: int, key_version: int, counter: int,
                             body: ApprovalBody, decision: int) -> bytes:
    """Exactly what the SIM signs for an approval (design doc 14.1, D1)."""
    return (crypto.CTX_APPROVE + sim_id + struct.pack(">IBI", service_id, key_version, counter)
            + struct.pack(">IIB", body.reference, body.amount_poisha, body.currency)
            + encode_text(body.payee) + bytes([decision]))


def activation_signing_message(sim_id: bytes, service_id: int, key_version: int, name_index: int, slot: int) -> bytes:
    """What the institution signs to activate a service record (design doc 14.1, D3)."""
    return crypto.CTX_ACTIVATE + sim_id + struct.pack(">IBHB", service_id, key_version, name_index, slot)


def handover_request_body(new_kind: int, new_endpoint_id: bytes, new_sign_pub: bytes, label: str) -> bytes:
    """Body of HANDOVER_REQUEST: what the user approves on the OLD endpoint."""
    return bytes([new_kind]) + new_endpoint_id + crypto.key_hash16(new_sign_pub) + encode_text(label)


def parse_handover_request(body: bytes) -> tuple[int, bytes, bytes, str]:
    label, _ = decode_text(body, 25)
    return body[0], body[1:9], body[9:25], label


def handover_signing_message(old_endpoint_id: bytes, service_id: int, key_version: int, counter: int,
                             request_body: bytes, decision: int) -> bytes:
    """What the OLD endpoint signs with its slot signing key to release a service to the new one."""
    return (crypto.CTX_HANDOVER + old_endpoint_id + struct.pack(">IBI", service_id, key_version, counter)
            + request_body[:25] + bytes([decision]))


def enroll_signing_message(enrollment_id: bytes, platform_eph_pub: bytes, context: bytes = b"") -> bytes:
    """context (v0.3, optional, 6 bytes) = name_index(2) || account hint(4): lets the first setup
    prompt name the bank and the masked account. It is covered by the platform root signature."""
    return crypto.CTX_ENROLL + enrollment_id + platform_eph_pub + context


def enroll_context(name_index: int, hint: str) -> bytes:
    return struct.pack(">H", name_index) + encode_hint(hint)


# ------------------------------------------------------------------ framing
@dataclass
class SopHeader:
    msg_type: int
    slot: int
    counter: int
    timestamp: int
    service_id: int | None = None      # ACTIVATE_SLOT only
    key_version: int | None = None     # ACTIVATE_SLOT only
    version: int = VERSION2

    def encode(self) -> bytes:
        out = struct.pack(">BBBII", self.version, self.msg_type, self.slot, self.counter, self.timestamp)
        if self.msg_type == MsgType.ACTIVATE_SLOT:
            out += struct.pack(">IB", self.service_id, self.key_version)
        return out

    @classmethod
    def decode(cls, data: bytes) -> tuple["SopHeader", int]:
        version, msg_type, slot, counter, ts = struct.unpack(">BBBII", data[:HEADER_LEN])
        if version not in (VERSION, VERSION2):
            raise ValueError(f"unsupported SOP version {version}")
        h = cls(msg_type, slot, counter, ts, version=version)
        off = HEADER_LEN
        if msg_type == MsgType.ACTIVATE_SLOT:
            h.service_id, h.key_version = struct.unpack(">IB", data[off:off + ACTIVATE_EXT_LEN])
            off += ACTIVATE_EXT_LEN
        return h, off


def seal(key: bytes, header: SopHeader, body: bytes) -> bytes:
    hdr = header.encode()
    direction = DIR_MO if header.msg_type in MO_TYPES else DIR_MT
    return hdr + crypto.ccm_encrypt(key, nonce(direction, header.slot, header.counter, header.msg_type), body, hdr)


# ------------------------------------------------------------------ protocol 2.0
EPH_LEN = 65


def box_seal(box_pub: bytes, header: SopHeader, body: bytes, eph=None, slot_psk: bytes | None = None) -> bytes:
    """Seal an MT message to the slot's public receiving key. Needs no secret of the recipient.
    With slot_psk (protocol 2.1, the runtime): hybrid, AES-256-CCM under a key that needs ECDH with box_pub AND the
    slot's pre-shared key. Without it: the 2.0 seal (AES-128), kept for the frozen 2.0 vectors."""
    eph = eph or crypto.new_private_key()
    eph_pub = crypto.pub_bytes(eph)
    hdr = header.encode()
    shared = crypto.ecdh(eph, box_pub)
    key = (crypto.box_key3(shared, slot_psk, eph_pub, box_pub) if slot_psk is not None
           else crypto.box_key(shared, eph_pub, box_pub))
    return hdr + eph_pub + crypto.ccm_encrypt(key, nonce(DIR_MT, header.slot, header.counter, header.msg_type),
                                              body, hdr + eph_pub)


def box_open(ecdh, box_pub: bytes, message: bytes, slot_psk: bytes | None = None) -> tuple[SopHeader, bytes | None]:
    """ecdh(peer_pub) -> shared secret, computed inside the SIM. slot_psk as for box_seal."""
    header, off = SopHeader.decode(message)
    hdr, eph_pub = message[:off], message[off:off + EPH_LEN]
    shared = ecdh(eph_pub)
    key = (crypto.box_key3(shared, slot_psk, eph_pub, box_pub) if slot_psk is not None
           else crypto.box_key(shared, eph_pub, box_pub))
    body = crypto.ccm_decrypt(key, nonce(DIR_MT, header.slot, header.counter, header.msg_type),
                              message[off + EPH_LEN:], hdr + eph_pub)
    return header, body


def with_mac(slot_psk: bytes, sim_id: bytes, message: bytes) -> bytes:
    """2.1: a plain MT message (ACTIVATE_SLOT, UNLOCK) or any MO message, with its 16-byte MAC appended."""
    return message + crypto.mac(slot_psk, sim_id, message)


def check_mac(slot_psk: bytes, sim_id: bytes, message_with_mac: bytes) -> bytes | None:
    """Strips and checks the MAC; None if it does not verify."""
    if len(message_with_mac) < crypto.MAC_LEN:
        return None
    m, tag = message_with_mac[:-crypto.MAC_LEN], message_with_mac[-crypto.MAC_LEN:]
    return m if hmac.compare_digest(tag, crypto.mac(slot_psk, sim_id, m)) else None


def plain(header: SopHeader, body: bytes) -> bytes:
    return header.encode() + body


def split(message: bytes) -> tuple[SopHeader, bytes]:
    header, off = SopHeader.decode(message)
    return header, message[off:]


def activation_signing_message2(sim_id: bytes, service_id: int, key_version: int, name_index: int, slot: int,
                                hint: str, policy: int) -> bytes:
    """2.0: what the institution signs. Covers the hint and policy too, because ACTIVATE_SLOT is no longer
    encrypted."""
    return (crypto.CTX_ACTIVATE2 + sim_id + struct.pack(">IBHB", service_id, key_version, name_index, slot)
            + encode_hint(hint) + bytes([policy]))


def slot_proof2_message(sim_id: bytes, service_id: int, key_version: int, sign_pub: bytes, box_pub: bytes) -> bytes:
    return crypto.CTX_SLOT_PROOF2 + sim_id + struct.pack(">IB", service_id, key_version) + sign_pub + box_pub


def unlock_signing_message(sim_id: bytes, slot: int, counter: int) -> bytes:
    """2.0: what the bank signs, after re-verifying the customer, to let a locked card take a new PIN."""
    return crypto.CTX_UNLOCK2 + sim_id + struct.pack(">BI", slot, counter)


def mo_signing_message(sim_id: bytes, service_id: int, key_version: int, header: bytes, body: bytes) -> bytes:
    return crypto.CTX_MO2 + sim_id + struct.pack(">IB", service_id, key_version) + header + body


def peek_header(message: bytes) -> SopHeader:
    return SopHeader.decode(message)[0]


def open_(key: bytes, message: bytes) -> tuple[SopHeader, bytes | None]:
    header, off = SopHeader.decode(message)
    hdr = message[:off]
    direction = DIR_MO if header.msg_type in MO_TYPES else DIR_MT
    body = crypto.ccm_decrypt(key, nonce(direction, header.slot, header.counter, header.msg_type), message[off:], hdr)
    return header, body


# Plain enrollment messages ------------------------------------------------------
def enroll_init(enrollment_id: bytes, platform_eph_pub: bytes, signature: bytes, context: bytes = b"") -> bytes:
    assert len(enrollment_id) == 8 and len(context) in (0, 6)
    return bytes([VERSION, MsgType.ENROLL_INIT]) + enrollment_id + platform_eph_pub + signature + context


def parse_enroll_init(message: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Returns (enrollment_id, platform_eph_pub, signature, context). context is b"" for a v0.2 message."""
    if message[:2] != bytes([VERSION, MsgType.ENROLL_INIT]) or len(message) not in (139, 145):
        raise ValueError("bad ENROLL_INIT")
    return message[2:10], message[10:75], message[75:139], message[139:]


def enroll_response(enrollment_id: bytes, sim_eph_pub: bytes, proof_tag: bytes) -> bytes:
    return bytes([VERSION, MsgType.ENROLL_RESPONSE]) + enrollment_id + sim_eph_pub + proof_tag


def parse_enroll_response(message: bytes) -> tuple[bytes, bytes, bytes]:
    if message[:2] != bytes([VERSION, MsgType.ENROLL_RESPONSE]) or len(message) != 2 + 8 + 65 + 16:
        raise ValueError("bad ENROLL_RESPONSE")
    return message[2:10], message[10:75], message[75:91]


def register_request(name_index: int, channel: int) -> bytes:
    """Plain on purpose: it only says "this number wants <bank>". A forged one is harmless, because the
    bank verifies the customer through its own channel and nothing completes without its setup code."""
    return bytes([VERSION, MsgType.REGISTER_REQUEST]) + struct.pack(">HB", name_index, channel)


def parse_register_request(message: bytes) -> tuple[int, int]:
    if message[:2] != bytes([VERSION, MsgType.REGISTER_REQUEST]) or len(message) != 5:
        raise ValueError("bad REGISTER_REQUEST")
    name_index, channel = struct.unpack(">HB", message[2:5])
    return name_index, channel


def message_type(message: bytes) -> int:
    return message[1]


# ------------------------------------------------------------------ bank's own wording (2.1, chosen per bank)
# BUILT_IN (recommended default): the SIM's own approved wording, one SMS per code.
# BANK_WORDING: the bank's own wording, signed by the bank, carried inside each code SMS (up to 3 SMS).
# Nothing is stored on the SIM ahead of time.
PH_CODE, PH_AMOUNT, PH_PAYEE = 1, 2, 3
WORDING_MAX_ASCII, WORDING_MAX_UCS2 = 160, 70
OTP_MAX_BUILT_IN = HEADER_LEN + EPH_LEN + 42 + 8
OTP_MAX_BANK_WORDING = OTP_MAX_BUILT_IN + 2 + WORDING_MAX_ASCII + 64
_PLACEHOLDERS = (("{code}", "\x01"), ("{amount}", "\x02"), ("{payee}", "\x03"))


def encode_wording(template: str) -> bytes:
    """enc(1) len(1) text. Up to 160 characters (ASCII) or 70 (Bangla, UCS2), each placeholder counting as one.
    {code} exactly once; {amount} and {payee} optional. The SIM always puts the bank's catalog name in front."""
    t = template
    for name, ch in _PLACEHOLDERS:
        t = t.replace(name, ch)
    if t.count(chr(PH_CODE)) != 1:
        raise ValueError("wording must contain {code} exactly once")
    if "{" in t or "}" in t:
        raise ValueError("unknown placeholder in wording")
    ascii_ = all(ord(c) < 0x80 for c in t)
    limit = WORDING_MAX_ASCII if ascii_ else WORDING_MAX_UCS2
    if len(t) > limit:
        raise ValueError(f"wording is {len(t)} characters, max {limit}")
    raw = t.encode("ascii") if ascii_ else t.encode("utf-16-be")
    return bytes([ENC_ASCII if ascii_ else ENC_UCS2, len(raw)]) + raw


def decode_wording(data: bytes) -> str:
    """The template back from enc(1) len(1) text, with {code}, {amount} and {payee}."""
    raw = data[2:2 + data[1]]
    t = raw.decode("ascii") if data[0] == ENC_ASCII else raw.decode("utf-16-be")
    for name, ch in _PLACEHOLDERS:
        t = t.replace(ch, name)
    return t


def wording_signing_message(sim_id: bytes, service_id: int, key_version: int, header: bytes,
                            body_and_wording: bytes) -> bytes:
    """What the bank signs: "SOTP-WORDING" || sim_id || sid || ver || header(11) || OTP body || wording."""
    return crypto.CTX_WORDING + sim_id + struct.pack(">IB", service_id, key_version) + header + body_and_wording


def otp_body_length(body: bytes) -> int:
    """Length of the OTP body proper; anything after it is the bank's wording and signature."""
    return 18 + body[13]


def check_wording(body: bytes) -> tuple[bytes, bytes, bytes] | None:
    """Split body || wording || sig(64) and check the wording's shape (not the signature).
    Returns (signed part, wording, signature) or None."""
    base = otp_body_length(body)
    if len(body) < base + 2 + 64:
        return None
    enc, wl = body[base], body[base + 1]
    if base + 2 + wl + 64 != len(body) or wl > WORDING_MAX_ASCII:
        return None
    if enc not in (ENC_ASCII, ENC_UCS2) or (enc == ENC_UCS2 and (wl % 2 or wl > 2 * WORDING_MAX_UCS2)):
        return None
    try:
        template = decode_wording(body[base:base + 2 + wl])
    except UnicodeDecodeError:
        return None
    if template.count("{code}") != 1:
        return None
    return body[:-64], body[base:base + 2 + wl], body[-64:]


def render_wording(bank_name: str, template: str, code: str, amount_text: str, payee: str) -> str:
    """The code screen as the SIM shows it for the bank's wording (tests and the bank's preview)."""
    c = code[:len(code) // 2] + " " + code[len(code) // 2:] if len(code) in (6, 8) else code
    return f"{bank_name}: " + template.replace("{code}", c).replace("{amount}", amount_text).replace("{payee}", payee)
