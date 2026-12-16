"""Behavioural model of the SecureOTP SIM applet (design doc sections 6.1-6.6).

This is a faithful Python model of what the Java Card applet does, used to test
the platform end to end before the real applet exists, and as the executable
specification the Java Card code must match. It receives the same ENVELOPE
(SMS-PP DOWNLOAD) APDUs a real handset sends to the SIM.

Protocol 2.0 (v0.5): every key of the customer lives here and nowhere else. The card derives each slot's
signing key and receiving ("box") key from its own card secret; only the public halves ever leave it.
Messages arrive by SMS-PP data download (TP-PID 7F, class 2), which the handset gives to the SIM and never
stores in its Messages inbox. Protocol 2.1 (hybrid post-quantum): the card also holds a 256-bit pre-shared key, loaded at personalisation from the
platform HSM. Every slot key needs both it and the card's own ECDH key: sealed messages use AES-256-CCM under
HKDF-SHA-384(salt = slot psk, ECDH), and every plain message to the card (ACTIVATE_SLOT, UNLOCK) and every message
from it carries a 16-byte HMAC-SHA-384 MAC under the slot's share of that key.
A bank may also send its own wording with each code (signed by the bank, at most 160 characters); the card checks
the bank's signature and always puts the bank's catalog name in front.
One SecureOTP PIN unlocks every code from every bank, and codes are wiped
from the card a few minutes after they arrive (5 by default, or 10).

SecureOTP delivers and shows OTPs only. Payment confirmation is done by the bank in its own systems.

The phone side (display, input, menus, sending SMS) is reached through the
`ui` object, which stands in for the SIM Toolkit proactive-command loop
(FETCH / TERMINAL RESPONSE) of a real handset.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import crypto, ota, screens, sop, tpdu

MAX_SLOTS = 256
RECORD_LEN = 28
PIN_TRIES = 3

ST_FREE, ST_PENDING, ST_ACTIVE, ST_COOLING, ST_REVOKED = 0, 1, 2, 3, 4


@dataclass
class Record:
    """28-byte service record (design doc 6.6)."""
    service_id: int = 0
    status: int = ST_FREE
    key_version: int = 0
    counter: int = 0
    name_index: int = 0
    inst_hash: bytes = b"\x00" * 16

    def pack(self) -> bytes:
        return struct.pack(">IBBIH", self.service_id, self.status, self.key_version, self.counter,
                           self.name_index) + self.inst_hash

    @classmethod
    def unpack(cls, raw: bytes) -> "Record":
        sid, st, ver, ctr, name = struct.unpack(">IBBIH", raw[:12])
        return cls(sid, st, ver, ctr, name, raw[12:28])


@dataclass
class CatalogEntry:
    name: str
    inst_key_hash: bytes


def encode_catalog(entries: list[CatalogEntry]) -> bytes:
    out = struct.pack(">H", len(entries))
    for e in entries:
        name = e.name.encode("utf-8")
        out += bytes([len(name)]) + name + e.inst_key_hash
    return out


def decode_catalog(blob: bytes) -> list[CatalogEntry]:
    (n,) = struct.unpack(">H", blob[:2])
    off, out = 2, []
    for _ in range(n):
        ln = blob[off]
        name = blob[off + 1: off + 1 + ln].decode("utf-8")
        h = blob[off + 1 + ln: off + 17 + ln]
        out.append(CatalogEntry(name, h))
        off += 17 + ln
    return out


@dataclass
class Pending:
    """A code on this card. Wiped KEEP_MINUTES after it arrived, whatever its state (v0.5)."""
    msg_type: int
    slot: int
    counter: int
    body: object
    expires_at: int
    received_at: int = 0
    status: str = "new"          # new | shown | expired | reported
    wording: str | None = None   # 2.1: the bank's own signed wording, if it sent one

    @property
    def is_payment(self) -> bool:
        return bool(self.body.amount_poisha)


HISTORY_MAX = 16
KEEP_MINUTES = (5, 10)        # codes are wiped from the card this long after they arrive

ALERT_STYLES = ("ask", "direct", "details", "silent")
UNLOCK_METHODS = ("pin",)                  # 2.0: the SecureOTP PIN, checked inside the SIM, is the only way
CLEAR_AFTER = (0, 30, 60)


@dataclass
class Settings:
    """How this customer wants to see requests (v0.4). Kept in persistent memory; changing it needs the PIN.
    A bank's policy byte (sop.POL_*) can only make a setting stricter for that bank's requests."""
    alert: str = "ask"           # ask: discreet alert, then one PIN screen (default)
                                 # direct: the PIN screen with its explanation opens at once
                                 # details: the alert also shows bank, amount and payee
                                 # silent: no pop-up; the request waits in Pending requests
    unlock: str = "pin"          # always "pin": every code needs the SecureOTP PIN
    clear_after: int = 0         # seconds a shown code stays on screen; 0 = until closed
    grouped: bool = True         # "482 615" rather than "482615"
    keep_minutes: int = 5        # 5 or 10: the code is wiped from the card after this


class SimApplet:
    """One SIM card with the SecureOTP applet installed."""

    def __init__(self, sim_id: bytes, trust_anchor_pub: bytes, catalog_blob: bytes, catalog_sig: bytes,
                 short_code: str = "16999", sim_psk: bytes | None = None):
        if not crypto.verify(trust_anchor_pub, crypto.CTX_CATALOG + catalog_blob, catalog_sig):
            raise ValueError("institution catalog signature invalid")
        self.sim_id = sim_id
        self.trust_anchor = trust_anchor_pub
        self.catalog = decode_catalog(catalog_blob)
        self.short_code = short_code
        # persistent (EEPROM/flash)
        self._card_secret = os.urandom(32)
        self._storage_key = crypto.derive_storage_key(self._card_secret)
        # 2.1: the per-SIM pre-shared key from the platform HSM, written at personalisation (lab: INS 20 P1=07).
        # Without it the card accepts nothing: every key needs it.
        self._sim_psk = sim_psk
        self._table = bytearray(MAX_SLOTS * RECORD_LEN)
        for i in range(MAX_SLOTS):
            self._write(i, Record())
        self._pin: str | None = None                      # set on the first setup; one PIN for every bank
        self._pin_tries = PIN_TRIES
        # transient (RAM): cleared on reset
        self._concat: dict[int, dict[int, bytes]] = {}
        self._pending: dict[tuple[int, int], Pending] = {}
        self.lang = "en"                                   # "en" or "bn"; set from the SIM menu
        self.settings = Settings()                         # persistent, 4 bytes on the card
        self._policy = bytearray([sop.DEFAULT_POLICY]) * MAX_SLOTS   # bank display policy per slot
        self._bank_pubs: dict[int, bytes] = {}             # catalog index -> bank public key (from ACTIVATE)
        self.debug_log: list[str] = []

    # ------------------------------------------------------------ storage
    def _crypt(self, index: int, data: bytes) -> bytes:
        nonce = index.to_bytes(16, "big")
        c = Cipher(algorithms.AES(self._storage_key), modes.CTR(nonce)).encryptor()
        return c.update(data) + c.finalize()

    def _read(self, index: int) -> Record:
        raw = bytes(self._table[index * RECORD_LEN:(index + 1) * RECORD_LEN])
        return Record.unpack(self._crypt(index, raw))

    def _write(self, index: int, rec: Record) -> None:
        # On a real card this runs inside JCSystem.beginTransaction/commitTransaction.
        self._table[index * RECORD_LEN:(index + 1) * RECORD_LEN] = self._crypt(index, rec.pack())

    def records(self) -> list[tuple[int, Record]]:
        return [(i, r) for i in range(MAX_SLOTS) if (r := self._read(i)).status != ST_FREE]

    def memory_footprint(self) -> int:
        return len(self._table) + 32 + 16

    # ------------------------------------------------------------ slot signing keys
    # Derived from the card-only secret when needed (no per-slot storage); never leave the SIM.
    def _slot_sign_public(self, service_id: int, key_version: int) -> bytes:
        return crypto.pub_bytes(crypto.derive_sign_key(self._card_secret, service_id, key_version))

    def _slot_sign(self, service_id: int, key_version: int, message: bytes) -> bytes:
        return crypto.sign(crypto.derive_sign_key(self._card_secret, service_id, key_version), message)

    def _slot_box_public(self, service_id: int, key_version: int) -> bytes:
        return crypto.pub_bytes(crypto.derive_box_key(self._card_secret, service_id, key_version))

    def _slot_box_ecdh(self, service_id: int, key_version: int, peer_pub: bytes) -> bytes:
        return crypto.ecdh(crypto.derive_box_key(self._card_secret, service_id, key_version), peer_pub)

    def _slot_psk(self, service_id: int, key_version: int) -> bytes | None:
        return None if self._sim_psk is None else crypto.slot_psk(self._sim_psk, service_id, key_version)

    def _mac_ok(self, msg: bytes, service_id: int, key_version: int) -> bytes | None:
        """2.1: strip and check the MAC of a plain MT message; None if it does not verify."""
        k = self._slot_psk(service_id, key_version)
        return None if k is None else sop.check_mac(k, self.sim_id, msg)

    def holds_secret_for(self, service_id: int, key_version: int) -> bool:
        return True

    # ------------------------------------------------------------ text
    def t(self, key: str, **kw) -> str:
        return screens.t(self.lang, key, **kw)

    def _amount(self, poisha: int) -> str:
        return screens.format_amount(poisha, self.lang)

    def _acct(self, hint: str) -> str:
        return self.t("acct", hint=hint) if hint else ""

    def _bank(self, rec: Record) -> str:
        return self.catalog[rec.name_index].name

    def set_language(self, lang: str) -> None:
        if lang not in screens.STRINGS:
            raise ValueError(lang)
        self.lang = lang

    # ------------------------------------------------------------ PIN
    @property
    def locked(self) -> bool:
        return self._pin is not None and self._pin_tries == 0

    def _check_pin(self, ui, prompt: str) -> bool:
        """One screen that explains what the PIN is for and takes it (hidden input with text).
        Cancel leaves the request where it was and costs no try."""
        while not self.locked:
            entered = ui.get_input(prompt, hidden=True, min_len=4, max_len=6)
            if entered is None:
                return False
            if entered == self._pin:
                self._pin_tries = PIN_TRIES
                return True
            self._pin_tries -= 1
            if self._pin_tries:
                ui.display_text(self.t("wrong_pin", n=self._pin_tries))
        ui.display_text(self.t("locked"))
        return False

    # ------------------------------------------------------------ entry point
    def process_envelope(self, apdu: bytes, ui) -> bytes:
        """Handle ENVELOPE(SMS-PP DOWNLOAD). Returns status word bytes (90 00 or error)."""
        try:
            deliver = tpdu.DeliverTpdu.decode(tpdu.parse_envelope(apdu))
        except ValueError as e:
            self.debug_log.append(f"bad envelope: {e}")
            return b"\x6A\x80"
        ies = deliver.elements()
        if tpdu.IEI_CONCAT_8 in ies:
            ref, total, seq = ies[tpdu.IEI_CONCAT_8]
            parts = self._concat.setdefault(ref, {})
            parts[seq] = deliver.user_data
            if len(parts) < total:
                return b"\x90\x00"
            packet = b"".join(parts[i] for i in range(1, total + 1))
            del self._concat[ref]
        else:
            packet = deliver.user_data
        try:
            cp = ota.CommandPacket.decode(packet)
        except (ValueError, NotImplementedError) as e:
            self.debug_log.append(f"bad command packet: {e}")
            return b"\x6A\x80"
        if cp.tar != ota.SECUREOTP_TAR:
            return b"\x6A\x88"
        self._dispatch(cp.secured_data, ui)
        return b"\x90\x00"

    def _dispatch(self, msg: bytes, ui) -> None:
        mtype = sop.message_type(msg)
        try:
            header = sop.peek_header(msg)
        except (ValueError, struct.error):
            self.debug_log.append("bad header")
            return
        if header.version != sop.VERSION2:
            self.debug_log.append("protocol 1.x message: ignored")
            return
        if mtype == sop.MsgType.ACTIVATE_SLOT:
            self._on_activate(msg, header, ui)
        elif mtype == sop.MsgType.SLOT_STATUS:
            self._on_slot_status(msg, header, ui)
        elif mtype == sop.MsgType.HANDOVER_REQUEST:
            self._on_handover(msg, header, ui)
        elif mtype == sop.MsgType.UNLOCK:
            self._on_unlock(msg, header, ui)
        elif mtype in (sop.MsgType.OTP_DELIVER, sop.MsgType.REVOKE_SLOT):
            self._on_service_message(msg, header, ui)
        else:
            self.debug_log.append(f"unexpected type {mtype:#x}")

    def _open_for_slot(self, msg: bytes, header: sop.SopHeader, allowed: tuple[int, ...]):
        """Open a message sealed to this slot's box key, check its counter and advance it."""
        rec = self._read(header.slot)
        if rec.status not in allowed:
            self.debug_log.append("message for inactive slot")
            return None, None
        sid, ver = rec.service_id, rec.key_version
        psk = self._slot_psk(sid, ver)
        if psk is None:
            self.debug_log.append("no SIM key: dropped")
            return None, None
        _, body = sop.box_open(lambda peer: self._slot_box_ecdh(sid, ver, peer), self._slot_box_public(sid, ver), msg,
                               slot_psk=psk)
        if body is None:
            self.debug_log.append("tag invalid: dropped")
            return None, None
        if header.counter <= rec.counter:
            self.debug_log.append("replay: dropped")
            return None, None
        rec.counter = header.counter
        self._write(header.slot, rec)
        return rec, body

    def _ask_setup_code(self, ui, prompt: str, bank: str, hint: str) -> str | None:
        """The customer types the setup code on the SIM screen."""
        return ui.get_input(prompt, hidden=False, min_len=6, max_len=8)

    # ------------------------------------------------------------ activation (each bank; the first one sets the PIN)
    def _on_activate(self, msg: bytes, header: sop.SopHeader, ui) -> None:
        sid, ver, slot = header.service_id, header.key_version, header.slot
        msg = self._mac_ok(msg, sid, ver)               # 2.1: only the platform holding this SIM's key can send it
        if msg is None:
            self.debug_log.append("ACTIVATE MAC invalid: ignored")
            return
        _, body = sop.split(msg)
        if len(body) != 136:
            self.debug_log.append("bad ACTIVATE")
            return
        current = self._read(slot)
        if current.status not in (ST_FREE, ST_REVOKED) and current.service_id != sid:
            self.debug_log.append("slot occupied by another service")
            return
        if current.service_id == sid and header.counter <= current.counter:
            self.debug_log.append("ACTIVATE replay")
            return
        (name_index,) = struct.unpack(">H", body[:2])
        inst_pub, inst_sig = body[2:67], body[67:131]
        hint, policy = sop.decode_hint(body[131:135]), body[135]
        if name_index >= len(self.catalog) or self.catalog[name_index].inst_key_hash != crypto.key_hash16(inst_pub):
            self.debug_log.append("institution key not in signed catalog: rejected")
            return
        signed = sop.activation_signing_message2(self.sim_id, sid, ver, name_index, slot, hint, policy)
        if not crypto.verify(inst_pub, signed, inst_sig):
            self.debug_log.append("institution signature invalid: rejected")
            return
        name = self.catalog[name_index].name
        prompt = self.t("setup_code" if self._pin is None else "add_code", bank=name, acct=self._acct(hint))
        code = self._ask_setup_code(ui, prompt, name, hint)
        if code is None:
            return
        if self._pin is None:                            # first bank on this card: choose the SecureOTP PIN
            pin = ui.get_input(self.t("choose_pin"), hidden=True, min_len=4, max_len=6)
            again = ui.get_input(self.t("pin_again"), hidden=True, min_len=4, max_len=6)
            if pin is None or pin != again:
                ui.display_text(self.t("pin_mismatch", bank=name))
                return
            self._pin = pin
        # PENDING until the bank confirms with SLOT_STATUS: never say "added" before that (v0.3).
        self._write(slot, Record(sid, ST_PENDING, ver, header.counter, name_index, crypto.key_hash16(inst_pub)))
        self._policy[slot] = policy
        self._bank_pubs[name_index] = inst_pub            # 2.1: to check a bank's own wording later
        sign_pub, box_pub = self._slot_sign_public(sid, ver), self._slot_box_public(sid, ver)
        # The proof is keyed by ECDH(box key, bank key) salted with the setup code: only the bank can check it,
        # and it binds both public keys, so nobody on the way can swap them (closes the 1.x first-key gap).
        # 2.1: the slot's pre-shared key is mixed in, so the proof also needs this SIM's HSM key.
        k = crypto.slot_proof3_key(self._slot_box_ecdh(sid, ver, inst_pub), self._slot_psk(sid, ver), code)
        tag = crypto.proof3(k, sop.slot_proof2_message(self.sim_id, sid, ver, sign_pub, box_pub))
        ui.display_text(self.t("setup_sent", bank=name))
        self._send(ui, sop.plain(sop.SopHeader(sop.MsgType.SLOT_PROOF, slot, header.counter, header.timestamp),
                                 sign_pub + box_pub + tag), self._read(slot))

    def _on_unlock(self, msg: bytes, header: sop.SopHeader, ui) -> None:
        """2.0: a bank this card already trusts, having re-verified the customer, lets them choose a new PIN.
        The PIN never leaves the card; the bank only signs permission."""
        rec = self._read(header.slot)
        if rec.status not in (ST_ACTIVE, ST_COOLING) or (msg := self._mac_ok(msg, rec.service_id, rec.key_version)) is None:
            self.debug_log.append("UNLOCK refused")
            return
        _, body = sop.split(msg)
        if len(body) != 129 or header.counter <= rec.counter:
            self.debug_log.append("UNLOCK refused")
            return
        inst_pub, sig = body[:65], body[65:]
        if crypto.key_hash16(inst_pub) != rec.inst_hash or not crypto.verify(
                inst_pub, sop.unlock_signing_message(self.sim_id, header.slot, header.counter), sig):
            self.debug_log.append("UNLOCK signature invalid")
            return
        rec.counter = header.counter
        self._write(header.slot, rec)
        name = self._bank(rec)
        pin = ui.get_input(self.t("unlock_new_pin", bank=name), hidden=True, min_len=4, max_len=6)
        again = ui.get_input(self.t("pin_again"), hidden=True, min_len=4, max_len=6)
        if pin is None or pin != again or not pin.isdigit():
            ui.display_text(self.t("pin_mismatch", bank=name))
            return
        self._pin, self._pin_tries = pin, PIN_TRIES
        ui.display_text(self.t("pin_changed"))

    def _on_slot_status(self, msg: bytes, header: sop.SopHeader, ui) -> None:
        rec, body = self._open_for_slot(msg, header, (ST_PENDING, ST_ACTIVE, ST_COOLING))
        if rec is None:
            return
        status, name = body[0], self._bank(rec)
        S = sop.SlotStatus
        if status in (S.READY, S.COOLING):
            rec.status = ST_ACTIVE if status == S.READY else ST_COOLING
            self._write(header.slot, rec)
            text = self.t("ready" if status == S.READY else "ready_cooling", bank=name)
        elif status == S.WAITING_OLD_DEVICE:
            text = self.t("wait_old", bank=name)
        elif status in (S.BLOCKED, S.FAILED, S.MOVED):
            self._write(header.slot, Record(status=ST_REVOKED))
            text = self.t({S.BLOCKED: "blocked", S.FAILED: "failed", S.MOVED: "moved"}[status], bank=name)
        else:
            self.debug_log.append(f"unknown slot status {status}")
            return
        ui.play_tone()
        ui.display_text(text)

    # ------------------------------------------------------------ OTP arrival
    def _on_service_message(self, msg: bytes, header: sop.SopHeader, ui) -> None:
        rec, body = self._open_for_slot(msg, header, (ST_ACTIVE, ST_COOLING))
        if rec is None:
            return
        if header.msg_type == sop.MsgType.REVOKE_SLOT:
            name = self._bank(rec)
            self._write(header.slot, Record(status=ST_REVOKED))
            ui.display_text(self.t("removed", bank=name))
            return
        wording = None
        if len(body) < 18 or len(body) < sop.otp_body_length(body):
            return
        if len(body) > sop.otp_body_length(body):
            # The bank's own wording: shown only if signed by this slot's bank, else the whole code is dropped.
            wording = self._check_wording(rec, msg, body)
            if wording is None:
                self.debug_log.append("bank wording not signed by this bank: dropped")
                return
            body = body[:sop.otp_body_length(body)]
        parsed = sop.OtpBody.decode(body)
        p = Pending(header.msg_type, header.slot, header.counter, parsed, header.timestamp + parsed.ttl_s, ui.now(),
                    wording=wording)
        self._pending[(header.slot, header.counter)] = p
        self._offer(p, ui)

    def _check_wording(self, rec: Record, msg: bytes, body: bytes) -> str | None:
        """Bank wording after the OTP body: enc(1) len(1) text || ECDSA by the slot's bank over
        "SOTP-WORDING" || sim_id || sid || ver || header || body-and-wording. The bank's key came in its ACTIVATE."""
        parts = sop.check_wording(body)
        inst_pub = self._bank_pubs.get(rec.name_index)
        if parts is None or inst_pub is None or crypto.key_hash16(inst_pub) != rec.inst_hash:
            return None
        signed, wording, sig = parts
        if not crypto.verify(inst_pub, sop.wording_signing_message(self.sim_id, rec.service_id, rec.key_version,
                                                                   msg[:sop.HEADER_LEN], signed), sig):
            return None
        return sop.decode_wording(wording)

    def _offer(self, p: Pending, ui, from_menu: bool = False) -> None:
        """First contact with a request, shaped by the customer's alert setting (v0.4):
        ask (default): discreet alert with the bank name only, then one PIN screen;
        direct: straight to the PIN screen (or the payment question), cancel offers Later / I didn't request this;
        details: the alert also names amount and payee, if the bank allows it;
        silent: nothing pops up; the request waits in Pending requests.
        "I didn't request this" never needs a PIN in any style."""
        name = self._bank(self._read(p.slot))
        alert = self.settings.alert
        if alert == "details" and not self._policy[p.slot] & sop.POL_DETAILS_ON_ALERT:
            alert = "ask"
        if alert == "silent" and not from_menu:
            self._update_idle(ui)
            return
        ui.play_tone()
        if alert == "direct":
            self.open_pending(p, ui, direct=True)
            self._update_idle(ui)
            return
        if alert == "details":
            b = p.body
            title = (self.t("notify_details_payment", bank=name, amount=self._amount(b.amount_poisha), payee=b.payee)
                     if p.is_payment else self.t("notify_details_signin", bank=name))
        else:
            title = self.t("notify_payment" if p.is_payment else "notify_signin", bank=name)
        items = [self.t("show_code"), self.t("later"), self.t("not_me")]
        choice = ui.select_item(title, items)
        if choice == 0:
            self.open_pending(p, ui)
        elif choice == 2:
            self._not_me(p, ui)
        self._update_idle(ui)

    def _after_direct_cancel(self, p: Pending, ui) -> None:
        """Cancel on a direct PIN screen: offer the two things the skipped alert carried."""
        name = self._bank(self._read(p.slot))
        title = self.t("notify_payment" if p.is_payment else "notify_signin", bank=name)
        if ui.select_item(title, [self.t("later"), self.t("not_me")]) == 1:
            self._not_me(p, ui)

    # ------------------------------------------------------------ unlocking
    def _unlock(self, ui, p: Pending, pin_prompt: str, payment: bool) -> bool | None:
        """True = unlocked; False = refused or locked; None = the customer cancelled."""
        if self.locked:
            ui.display_text(self.t("locked"))
            return False
        tries = self._pin_tries
        ok = self._check_pin(ui, pin_prompt)
        if not ok and not self.locked and self._pin_tries == tries:
            return None                           # cancelled, no try used
        return ok

    # ------------------------------------------------------------ opening a request
    def open_pending(self, p: Pending, ui, direct: bool = False) -> None:
        if p.status == "shown" and ui.now() <= p.expires_at:
            self._show_code(p, ui)                # "Last code": see it again, unlocking again, until it expires
            return
        if p.status != "new":
            ui.display_text(self._status_line(p))
            return
        if ui.now() > p.expires_at:
            p.status = "expired"
            ui.display_text(self.t("expired_code", bank=self._bank(self._read(p.slot))))
            return
        if self.locked:
            ui.display_text(self.t("locked"))
            return
        if self._show_code(p, ui) is None and direct:
            self._after_direct_cancel(p, ui)

    def _show_code(self, p: Pending, ui) -> bool | None:
        rec = self._read(p.slot)
        name, b = self._bank(rec), p.body
        amount = self._amount(b.amount_poisha)
        prompt = (self.t("pin_otp_payment", bank=name, amount=amount, payee=b.payee) if b.amount_poisha
                  else self.t("pin_signin", bank=name))
        ok = self._unlock(ui, p, prompt, payment=bool(b.amount_poisha))
        if not ok:
            return ok
        code = screens.group_code(b.otp) if self.settings.grouped else b.otp
        if p.wording is not None:                 # the bank's own signed wording, after the bank's catalog name
            ui.display_text(f"{name}: " + p.wording.replace("{code}", code).replace("{amount}", amount)
                            .replace("{payee}", b.payee), clear_after=self.settings.clear_after)
            p.status = "shown"
            return True
        ui.display_text(self.t("code_payment", code=code, amount=amount, payee=b.payee, bank=name) if b.amount_poisha
                        else self.t("code", code=code, bank=name), clear_after=self.settings.clear_after)
        p.status = "shown"
        return True

    def _not_me(self, p: Pending, ui) -> None:
        """No PIN needed. Signed with the slot key so the bank knows it came from this card."""
        rec = self._read(p.slot)
        p.status = "reported"
        ui.display_text(self.t("reported", bank=self._bank(rec)))
        hdr = sop.SopHeader(sop.MsgType.FRAUD_REPORT, p.slot, p.counter, 0).encode()
        body = bytes([1]) + struct.pack(">I", p.body.reference)
        sig = self._slot_sign(rec.service_id, rec.key_version,
                              sop.mo_signing_message(self.sim_id, rec.service_id, rec.key_version, hdr, body))
        self._send(ui, hdr + body + sig, rec)

    # ------------------------------------------------------------ move to a new SIM / phone (old endpoint)
    def _on_handover(self, msg: bytes, header: sop.SopHeader, ui) -> None:
        """The platform asks this (old) SIM to release a service to a new SIM."""
        rec, body = self._open_for_slot(msg, header, (ST_ACTIVE, ST_COOLING))
        if rec is None:
            return
        _, _, _, label = sop.parse_handover_request(body)
        name = self._bank(rec)
        ui.play_tone()
        choice = ui.select_item(self.t("move_q", bank=name, label=label), [self.t("approve_move"), self.t("not_me")])
        if choice is None:
            return
        decision = sop.Decision.APPROVE if choice == 0 else sop.Decision.NOT_ME
        if decision == sop.Decision.APPROVE and not self._check_pin(ui, self.t("pin_move", bank=name, label=label)):
            return
        signed = sop.handover_signing_message(self.sim_id, rec.service_id, rec.key_version, header.counter,
                                              body, decision)
        sig = self._slot_sign(rec.service_id, rec.key_version, signed)
        # The service stays on this endpoint until the bank confirms the move with SLOT_STATUS MOVED (v0.3).
        ui.display_text(self.t("move_sent" if decision == sop.Decision.APPROVE else "move_blocked", bank=name))
        self._send(ui, sop.plain(sop.SopHeader(sop.MsgType.HANDOVER_RESPONSE, header.slot, header.counter, 0),
                                 bytes([decision]) + sig), rec)

    # ------------------------------------------------------------ Pending requests menu
    def _refresh(self, ui) -> list[Pending]:
        """Mark lapsed codes expired and wipe every code older than the customer's keep time (5 or 10 minutes),
        shown or not. Returns the codes still waiting for the user."""
        now = ui.now()
        keep_s = self.settings.keep_minutes * 60
        for k, p in sorted(self._pending.items(), key=lambda kv: kv[1].received_at):
            if now - p.received_at >= keep_s or len(self._pending) > HISTORY_MAX:
                del self._pending[k]                  # gone from the card; a real applet zeroes the buffer
        for p in self._pending.values():
            if p.status == "new" and now > p.expires_at:
                p.status = "expired"
        return [p for p in self._pending.values() if p.status == "new"]

    def _update_idle(self, ui) -> None:
        waiting = self._refresh(ui)
        ui.set_idle_text(self.t("idle", n=len(waiting)) if waiting else None)

    def _status_line(self, p: Pending) -> str:
        name = self._bank(self._read(p.slot)) if self._read(p.slot).status != ST_FREE else ""
        kind = self.t("kind_payment" if p.is_payment else "kind_signin")
        amount = f" {self._amount(p.body.amount_poisha)}" if p.is_payment else ""
        return f"{name} {kind}{amount}: {self.t('st_' + p.status)}".strip()

    def pending_requests(self, ui) -> list[Pending]:
        self._refresh(ui)
        # Requests waiting for the customer first, then the newest.
        return sorted(self._pending.values(), key=lambda p: (p.status != "new", -p.received_at))

    def menu_pending(self, ui) -> None:
        """SIM Toolkit > SecureOTP > Pending requests: the codes of the last few minutes with their state."""
        items = self.pending_requests(ui)
        if not items:
            ui.display_text(self.t("no_pending"))
            ui.set_idle_text(None)
            return
        idx = ui.select_item(self.t("pending_title"), [self._status_line(p) for p in items])
        if idx is not None:
            p = items[idx]
            if p.status == "new":
                self._offer(p, ui, from_menu=True)
            elif p.status == "shown" and ui.now() <= p.expires_at:
                self._show_code(p, ui)
            else:
                ui.display_text(self._status_line(p))
        self._update_idle(ui)

    menu_messages = menu_pending         # v0.2 name

    # ------------------------------------------------------------ SIM Toolkit > SecureOTP (v0.4)
    def menu_main(self, ui) -> None:
        idx = ui.select_item(self.t("main_title"), [self.t("pending_menu"), self.t("add_bank"), self.t("settings")])
        [self.menu_pending, self.menu_add_bank, self.menu_settings][idx](ui) if idx is not None else None

    REGISTER_CHANNEL = sop.CH_SIM_MENU

    def menu_add_bank(self, ui) -> None:
        """One choice: pick the bank. The bank then verifies the customer through its own channel and gives
        a setup code; the same private setup screen follows. Nothing secret is typed here."""
        idx = ui.select_item(self.t("choose_bank"), [e.name for e in self.catalog])
        if idx is None:
            return
        ui.display_text(self.t("request_sent", bank=self.catalog[idx].name))
        self._send(ui, sop.register_request(idx, self.REGISTER_CHANNEL))

    def menu_settings(self, ui) -> None:
        """SecureOTP > Settings: the customer chooses how requests appear and how codes are unlocked and shown."""
        if self._pin is not None and not self._check_pin(ui, self.t("pin_settings")):
            return
        keys = ["set_alert", "set_clear", "set_keep", "set_format", "set_lang", "change_pin"]
        idx = ui.select_item(self.t("settings_title"), [self.t(k) for k in keys])
        if idx is None:
            return
        which = keys[idx]
        st = self.settings
        if which == "set_alert":
            c = ui.select_item(self.t(which), [self.t("al_" + a) for a in ALERT_STYLES])
            if c is None:
                return
            st.alert = ALERT_STYLES[c]
        elif which == "set_clear":
            c = ui.select_item(self.t(which), [self.t(k) for k in ("cl_close", "cl_30", "cl_60")])
            if c is None:
                return
            st.clear_after = CLEAR_AFTER[c]
        elif which == "set_keep":
            c = ui.select_item(self.t(which), [self.t("kp_5"), self.t("kp_10")])
            if c is None:
                return
            st.keep_minutes = KEEP_MINUTES[c]
            self._refresh(ui)
        elif which == "set_format":
            c = ui.select_item(self.t(which), [self.t("fmt_group"), self.t("fmt_plain")])
            if c is None:
                return
            st.grouped = c == 0
        elif which == "set_lang":
            c = ui.select_item(self.t(which), ["English", "বাংলা"])
            if c is None:
                return
            self.lang = ("en", "bn")[c]
        else:
            pin = ui.get_input(self.t("new_pin"), hidden=True, min_len=4, max_len=6)
            again = ui.get_input(self.t("pin_again"), hidden=True, min_len=4, max_len=6)
            if pin is None or pin != again or not pin.isdigit() or not 4 <= len(pin) <= 6:
                ui.display_text(self.t("pin_mismatch", bank="SecureOTP"))
                return
            self._pin = pin
            ui.display_text(self.t("pin_changed"))
            return
        ui.display_text(self.t("saved"))

    # ------------------------------------------------------------ MO
    def _send(self, ui, sop_message: bytes, rec: Record | None = None) -> None:
        """2.1: every SOP message from the card carries a MAC under its slot's pre-shared key."""
        if rec is not None:
            sop_message = sop.with_mac(self._slot_psk(rec.service_id, rec.key_version), self.sim_id, sop_message)
        ui.send_short_message(tpdu.submit_tpdus(self.short_code, sop_message))
