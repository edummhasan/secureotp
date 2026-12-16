"""Key Generation and Exchange Server (KGES), design doc section 15.

Orchestrates registration, activation, OTP delivery, "I didn't request this" reports,
SIM-swap cooling-off and HANDOVER between endpoints.

Protocol 2.0 (v0.5): this server holds no customer secret at all, and it only
delivers OTPs: payment confirmation stays in the bank's own systems (no approval messages). It keeps each slot's
two PUBLIC keys (sign_pub, box_pub), counters and state. It seals messages to a SIM with
the public box key (only the SIM can open them), and it cannot check or forge a setup
proof: the bank does that with its own key and the setup code it issued.

Protocol 2.1 (v0.6, hybrid post-quantum): the HSM also derives a 256-bit pre-shared key per SIM. Sealed messages
need ECDH with the SIM's box key AND the slot's share of that key; plain messages to the SIM and every message from
it carry a MAC under it. A bank receives only its own slot's share. Each bank chooses its code wording: the SIM's
built-in wording (default, one SMS) or its own signed wording carried in each code (up to three SMS).

An *endpoint* is the SecureOTP applet on a SIM or eSIM profile, reached by SMS-PP data download.
v0.5.1: keys live on the SIM only, so there is no phone-app endpoint (withdrawn).
For historical reasons the field holding an endpoint id is still called `sim_id`.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import struct
from dataclasses import dataclass, field

from . import applet_sim, crypto, ota, sop, tpdu
from .hsm import SoftHsm

COOLING_OFF_S = 48 * 3600


class KgesError(Exception):
    pass


@dataclass
class Sender:
    sender_id: str
    display_name: str
    institution_pub: bytes
    service_ids: set[int]
    name_index: int
    webhook: list = field(default_factory=list)       # events delivered to the sender
    wording_mode: str = "built_in"                     # 2.1: built_in (default) or bank_wording


@dataclass
class Endpoint:
    endpoint_id: bytes
    kind: str                       # always "sim" (the phone-app endpoint was withdrawn in v0.5.1)
    msisdn: str
    platform: str = "sim"
    removed: bool = False

    @property
    def label(self) -> str:
        return "a new SIM"

    @property
    def kind_code(self) -> int:
        return sop.EP_SIM if self.kind == "sim" else sop.EP_APP


@dataclass
class Slot:
    sim_id: bytes                   # endpoint id
    service_id: int
    slot: int
    key_version: int
    name_index: int
    account_ref: str
    # pending -> awaiting_bank -> active | cooling | pending_handover; then moved / blocked / revoked / failed (v0.3)
    status: str = "pending"
    counter: int = 0
    sign_pub: bytes | None = None
    box_pub: bytes | None = None    # 2.0: the slot's public receiving key; messages are sealed to it
    cooling_until: int = 0
    activated_at: int = 0
    replaces: bytes | None = None   # endpoint the account was bound to before this slot (a change of SIM / phone)


@dataclass
class Registration:
    reg_id: int
    msisdn: str
    sim_id: bytes                   # endpoint id
    service_id: int
    account_ref: str
    channel: str
    slot: int
    key_version: int = 1
    state: str = "awaiting_institution"
    account_hint: str = ""          # last 4 digits, shown on the setup prompt (v0.3)
    policy: int = sop.DEFAULT_POLICY  # bank display policy sent to the endpoint (v0.4)


@dataclass
class Handover:
    old: Slot
    new: Slot
    counter: int
    body: bytes
    result: str = "pending"


class Kges:
    def __init__(self, hsm: SoftHsm, clock, smsc=None, short_code: str = "16999"):
        self.hsm = hsm
        self.clock = clock
        self.smsc = smsc
        self.short_code = short_code
        self.senders: dict[str, Sender] = {}
        self.catalog: list[applet_sim.CatalogEntry] = []
        self.endpoints: dict[bytes, Endpoint] = {}
        self.sims: dict[str, bytes] = {}                     # msisdn -> current SIM endpoint (from the operator)
        self.slots: dict[tuple[bytes, int], Slot] = {}
        self.registrations: dict[int, Registration] = {}
        self.account_bindings: dict[tuple[int, str], bytes] = {}
        self.handovers: list[Handover] = []
        self.audit: list[dict] = []
        self._ids = itertools.count(1)
        self._ota_counter: dict[bytes, int] = {}
        self._mo_parts: dict[tuple[str, int], dict[int, bytes]] = {}
        self._pending_signature: dict[int, bytes] = {}       # reg_id -> institution activation signature
        self._prepared: dict[int, tuple] = {}                # end-to-end OTP tickets

    # ------------------------------------------------------------ audit
    def _log(self, event: str, **kw) -> None:
        prev = self.audit[-1]["hash"] if self.audit else "0" * 64
        entry = {"t": self.clock.now(), "event": event, **{k: (v.hex() if isinstance(v, bytes) else v) for k, v in kw.items()}}
        entry["hash"] = hashlib.sha256((prev + json.dumps(entry, sort_keys=True)).encode()).hexdigest()
        self.audit.append(entry)       # hash-chained; checkpoints would be signed by the HSM audit key

    # ------------------------------------------------------------ setup
    def register_sender(self, sender_id: str, display_name: str, institution_pub: bytes, service_ids: set[int]) -> Sender:
        idx = len(self.catalog)
        self.catalog.append(applet_sim.CatalogEntry(display_name, crypto.key_hash16(institution_pub)))
        s = Sender(sender_id, display_name, institution_pub, set(service_ids), idx)
        self.senders[sender_id] = s
        self._log("sender_registered", sender=sender_id, services=sorted(service_ids))
        return s

    def signed_catalog(self) -> tuple[bytes, bytes]:
        blob = applet_sim.encode_catalog(self.catalog)
        return blob, self.hsm.sign_with_root(crypto.CTX_CATALOG + blob)

    def provision_sim(self, msisdn: str, sim_id: bytes) -> None:
        """Operator tells KGES which SIM (or eSIM profile) serves a number. A new SIM for the same
        number makes the old SIM unreachable, exactly as the operator disables it."""
        self.endpoints[sim_id] = Endpoint(sim_id, "sim", msisdn)
        self.sims[msisdn] = sim_id

    def endpoints_of(self, msisdn: str) -> list[Endpoint]:
        return [e for e in self.endpoints.values() if e.msisdn == msisdn and not e.removed]

    def _reachable(self, ep: Endpoint) -> bool:
        if ep.removed:
            return False
        return self.sims.get(ep.msisdn) == ep.endpoint_id

    # ------------------------------------------------------------ registration (any channel, 4.6)
    def start_registration(self, msisdn: str, service_id: int, account_ref: str, channel: str,
                           endpoint_id: bytes | None = None) -> Registration:
        if endpoint_id is None:
            endpoint_id = self.sims.get(msisdn)
        ep = self.endpoints.get(endpoint_id) if endpoint_id else None
        if ep is None or ep.msisdn != msisdn or not self._reachable(ep):
            raise KgesError("number has no SecureOTP SIM")
        used = {s.slot for (eid, _), s in self.slots.items() if eid == endpoint_id}
        existing = self.slots.get((endpoint_id, service_id))
        free = [i for i in range(applet_sim.MAX_SLOTS) if i not in used]
        if not existing and not free:
            raise KgesError(f"all {applet_sim.MAX_SLOTS} SecureOTP slots on this SIM are in use")
        slot = existing.slot if existing else free[0]
        version = (existing.key_version + 1) if existing else 1
        reg = Registration(next(self._ids), msisdn, endpoint_id, service_id, account_ref, channel, slot, version)
        self.registrations[reg.reg_id] = reg
        self._log("registration_started", reg=reg.reg_id, channel=channel, service=service_id, endpoint=ep.platform)
        return reg

    def activation_to_sign(self, reg_id: int, account_hint: str = "", policy: int = sop.DEFAULT_POLICY) -> bytes:
        reg = self.registrations[reg_id]
        sender = self._sender_for(reg.service_id)
        return sop.activation_signing_message2(reg.sim_id, reg.service_id, reg.key_version, sender.name_index,
                                               reg.slot, account_hint, policy)

    def institution_confirm(self, sender_id: str, reg_id: int, signature: bytes,
                            account_hint: str = "", policy: int = sop.DEFAULT_POLICY) -> None:
        """The bank has verified the customer and signed the activation. The setup code stays with the bank
        (2.0): this server never sees it."""
        reg = self.registrations[reg_id]
        reg.account_hint = account_hint
        reg.policy = policy
        sender = self.senders[sender_id]
        if reg.service_id not in sender.service_ids:
            raise KgesError("sender does not own this service")
        if not crypto.verify(sender.institution_pub, self.activation_to_sign(reg_id, account_hint, policy), signature):
            raise KgesError("institution signature invalid")
        slot = Slot(reg.sim_id, reg.service_id, reg.slot, reg.key_version, sender.name_index, reg.account_ref)
        prior = self.slots.get((reg.sim_id, reg.service_id))
        if prior:
            slot.counter = prior.counter
        self.slots[(reg.sim_id, reg.service_id)] = slot
        reg.state = "confirmed"
        self._pending_signature[reg_id] = signature
        self._send_activate(reg)
        self._log("registration_confirmed", reg=reg_id)

    def _send_activate(self, reg: Registration) -> None:
        """Plain (2.0): nothing in it is secret, and the bank's signature covers every field."""
        slot = self.slots[(reg.sim_id, reg.service_id)]
        slot.counter += 1
        sender = self._sender_for(reg.service_id)
        header = sop.SopHeader(sop.MsgType.ACTIVATE_SLOT, reg.slot, slot.counter, self.clock.now(),
                               reg.service_id, reg.key_version)
        body = (struct.pack(">H", sender.name_index) + sender.institution_pub + self._pending_signature.pop(reg.reg_id)
                + sop.encode_hint(reg.account_hint) + bytes([reg.policy]))
        reg.state = "activating"
        self._deliver(reg.sim_id, sop.with_mac(self._slot_psk(slot), reg.sim_id, sop.plain(header, body)))

    def _slot_psk(self, slot: Slot) -> bytes:
        """2.1: the slot's share of the SIM's pre-shared key, derived from the HSM's per-SIM key."""
        return crypto.slot_psk(self.hsm.sim_psk(slot.sim_id), slot.service_id, slot.key_version)

    def personalisation_psk(self, sim_id: bytes) -> bytes:
        """2.1: the key written into a new SIM at personalisation (by the card bureau, under transport keys)."""
        return self.hsm.sim_psk(sim_id)

    def _seal(self, slot: Slot, header: sop.SopHeader, body: bytes) -> bytes:
        """Hybrid seal (2.1) to the slot's public box key and pre-shared key. Without the SIM's private key this
        server cannot open what it seals."""
        return sop.box_seal(slot.box_pub, header, body, slot_psk=self._slot_psk(slot))

    # ------------------------------------------------------------ code wording, chosen per bank (2.1)
    def set_wording_mode(self, sender_id: str, mode: str) -> None:
        """built_in (recommended default): the SIM's own wording, one SMS per code.
        bank_wording: the bank's own wording, signed by the bank, in each code (up to 3 SMS)."""
        if mode not in ("built_in", "bank_wording"):
            raise KgesError("wording mode must be built_in or bank_wording")
        self.senders[sender_id].wording_mode = mode
        self._log("wording_mode", sender=sender_id, mode=mode)

    def _check_size(self, sender_id: str, length: int) -> None:
        mode = self.senders[sender_id].wording_mode
        limit = sop.OTP_MAX_BANK_WORDING if mode == "bank_wording" else sop.OTP_MAX_BUILT_IN
        if length > limit:
            raise KgesError(f"code message too long for this bank's wording setting ({length} > {limit} bytes)")

    # ------------------------------------------------------------ sending (15.4)
    def recipients_check(self, sender_id: str, msisdn: str, service_id: int) -> dict:
        self._authorise(sender_id, service_id)
        try:
            slot = self._active_slot(msisdn, service_id)
        except KgesError:
            return {"status": "none", "channel": "none"}
        ep = self.endpoints[slot.sim_id]
        return {"status": slot.status, "channel": ep.kind, "platform": ep.platform}

    def send_otp(self, sender_id: str, msisdn: str, service_id: int, *, otp: str,
                 amount_poisha: int = 0, payee: str = "", reference: int = 0, ttl_s: int = 180) -> int:
        """Simple mode: the bank gives the OTP over mutual TLS and this server seals it to the SIM's public
        box key. Prefer end-to-end mode (prepare_otp + deliver_prepared), where the bank seals it itself."""
        self._authorise(sender_id, service_id)
        slot = self._active_slot(msisdn, service_id)
        slot.counter += 1
        header = sop.SopHeader(sop.MsgType.OTP_DELIVER, slot.slot, slot.counter, self.clock.now())
        msg = self._seal(slot, header, sop.OtpBody(otp, ttl_s, amount_poisha, payee, reference).encode())
        self._check_size(sender_id, len(msg))
        message_id = next(self._ids)
        self._deliver(slot.sim_id, msg)
        self._log("otp_sent", message=message_id, sender=sender_id, service=service_id, mode="simple",
                  endpoint=self.endpoints[slot.sim_id].platform)
        return message_id

    def prepare_otp(self, sender_id: str, msisdn: str, service_id: int) -> tuple[int, bytes, bytes]:
        """End-to-end mode, step 1: reserve the next header for this slot and return it with the slot's public
        box key. The bank seals the OTP itself (sop.box_seal); the OTP never exists on this server."""
        self._authorise(sender_id, service_id)
        slot = self._active_slot(msisdn, service_id)
        slot.counter += 1
        header = sop.SopHeader(sop.MsgType.OTP_DELIVER, slot.slot, slot.counter, self.clock.now())
        ticket = next(self._ids)
        self._prepared[ticket] = (sender_id, slot, header.encode())
        return ticket, header.encode(), slot.box_pub

    def deliver_prepared(self, sender_id: str, ticket: int, message: bytes) -> int:
        """End-to-end mode, step 2: forward the bank's sealed message unchanged, after checking that it uses
        the reserved header (so a bank cannot replay or reorder counters)."""
        entry = self._prepared.pop(ticket, None)
        if entry is None or entry[0] != sender_id:
            raise KgesError("unknown or used ticket")
        _, slot, hdr = entry
        if message[:len(hdr)] != hdr:
            raise KgesError("sealed message does not use the reserved header")
        self._check_size(sender_id, len(message))
        self._deliver(slot.sim_id, message)
        self._log("otp_sent", message=ticket, sender=sender_id, service=slot.service_id, mode="end_to_end",
                  endpoint=self.endpoints[slot.sim_id].platform)
        return ticket

    def revoke(self, sender_id: str, msisdn: str, service_id: int) -> None:
        self._authorise(sender_id, service_id)
        slot = self._active_slot(msisdn, service_id)
        self._revoke_slot(slot)

    def _revoke_slot(self, slot: Slot) -> None:
        slot.counter += 1
        header = sop.SopHeader(sop.MsgType.REVOKE_SLOT, slot.slot, slot.counter, self.clock.now())
        msg = self._seal(slot, header, b"\x01")
        slot.status = "revoked"
        if self._reachable(self.endpoints[slot.sim_id]):
            self._deliver(slot.sim_id, msg)

    def slot_public_key(self, sender_id: str, msisdn: str, service_id: int) -> bytes:
        self._authorise(sender_id, service_id)
        return self._active_slot(msisdn, service_id).sign_pub

    def slot_box_key(self, sender_id: str, msisdn: str, service_id: int) -> bytes:
        self._authorise(sender_id, service_id)
        return self._active_slot(msisdn, service_id).box_pub

    # ------------------------------------------------------------ MO handling
    def on_mo(self, msisdn: str, tpdus: list[bytes]) -> None:
        """MO SMS from a SIM applet (via the operator's SMSC / SMPP)."""
        payload = self._reassemble(msisdn, tpdus)
        if payload is None:
            return
        if sop.message_type(payload) == sop.MsgType.REGISTER_REQUEST:
            self._on_register_request(self.sims[msisdn], payload)
            return
        self._dispatch_mo(self.sims[msisdn], payload)

    # ------------------------------------------------------------ customer-started requests (v0.4)
    def _on_register_request(self, endpoint_id: bytes, payload: bytes) -> None:
        """SIM menu or SMS keyword: "add this bank". Passed to the bank, which verifies the customer its own way."""
        try:
            name_index, channel = sop.parse_register_request(payload)
        except ValueError:
            return
        sender = next((x for x in self.senders.values() if x.name_index == name_index), None)
        if sender is None:
            return
        ch = {sop.CH_SIM_MENU: "sim_menu", sop.CH_SMS_KEYWORD: "sms_keyword"}.get(channel, "other")
        self._request_registration(sender, endpoint_id, ch)

    def keyword_of(self, sender: Sender) -> str:
        return "".join(c for c in sender.display_name.upper() if c.isalnum())

    def on_keyword(self, msisdn: str, to: str, text: str) -> None:
        """SMS keyword route: "SECUREOTP DEMOBANK" (or "REG DEMOBANK") to the short code. Plain text, harmless
        if forged: it only asks the bank to contact the verified owner of this number."""
        words = text.upper().split()
        if to != self.short_code or len(words) != 2 or words[0] not in ("SECUREOTP", "REG"):
            return
        sender = next((x for x in self.senders.values() if self.keyword_of(x) == words[1]), None)
        endpoint_id = self.sims.get(msisdn)
        if sender is None or endpoint_id is None:
            return
        self._request_registration(sender, endpoint_id, "sms_keyword")

    def _request_registration(self, sender: Sender, endpoint_id: bytes, channel: str) -> None:
        ep = self.endpoints[endpoint_id]
        self._notify(sender.sender_id, "registration.requested", msisdn=ep.msisdn, endpoint_id=endpoint_id.hex(),
                     channel=channel, platform=ep.platform)
        self._log("registration_requested", sender=sender.sender_id, channel=channel)

    def _dispatch_mo(self, endpoint_id: bytes, payload: bytes) -> None:
        ep = self.endpoints[endpoint_id]
        msisdn = ep.msisdn
        try:
            header, body = sop.split(payload)
        except (ValueError, struct.error):
            return
        if header.version != sop.VERSION2:
            self._log("mo_rejected_old_version", msisdn=msisdn)
            return
        slot = next((s for s in self.slots.values() if s.sim_id == endpoint_id and s.slot == header.slot), None)
        if slot is None:
            return
        checked = sop.check_mac(self._slot_psk(slot), endpoint_id, payload)   # 2.1: only the SIM holding the key
        if checked is None:
            self._log("mo_rejected_bad_mac", msisdn=msisdn)
            return
        payload = checked
        header, body = sop.split(payload)
        if header.msg_type == sop.MsgType.SLOT_PROOF:
            self._on_slot_proof(msisdn, slot, body)
        elif header.msg_type == sop.MsgType.HANDOVER_RESPONSE:
            self._on_handover_response(slot, header.counter, body)
        elif header.msg_type == sop.MsgType.FRAUD_REPORT:
            inner, sig = body[:-64], body[-64:]
            signed = sop.mo_signing_message(slot.sim_id, slot.service_id, slot.key_version,
                                            payload[:len(payload) - len(body)], inner)
            if slot.sign_pub is None or not crypto.verify(slot.sign_pub, signed, sig):
                self._log("mo_rejected_bad_signature", msisdn=msisdn)
                return
            (ref,) = struct.unpack(">I", inner[1:5])
            sender = self._sender_for(slot.service_id)
            self._notify(sender.sender_id, "fraud.reported", msisdn=msisdn, reference=ref)
            self._log("fraud_reported", msisdn=msisdn, reference=ref)

    def _on_slot_proof(self, msisdn: str, slot: Slot, body: bytes) -> None:
        """2.0: this server cannot check the proof (it is keyed by ECDH with the bank's key and salted with the
        setup code, which only the bank has). It stores the two public keys and hands everything to the bank."""
        if len(body) != 65 + 65 + 16:
            return
        reg = next((r for r in self.registrations.values()
                    if r.sim_id == slot.sim_id and r.service_id == slot.service_id and r.state == "activating"), None)
        if reg is None or slot.status != "pending":
            self._log("slot_proof_unexpected", msisdn=msisdn, service=slot.service_id)
            return
        sign_pub, box_pub, tag = body[:65], body[65:130], body[130:146]
        slot.sign_pub, slot.box_pub = sign_pub, box_pub
        slot.activated_at = self.clock.now()
        previous = self.account_bindings.get((slot.service_id, slot.account_ref))
        slot.replaces = previous if previous is not None and previous != slot.sim_id else None
        slot.status = "awaiting_bank"
        reg.state = "awaiting_bank"
        sender = self._sender_for(slot.service_id)
        # The bank gets the new key and decides; the endpoint shows "ready" only after confirm_slot (v0.3).
        self._notify(sender.sender_id, "slot.activated", msisdn=msisdn, endpoint_id=slot.sim_id.hex(),
                     account_ref=slot.account_ref, key_version=slot.key_version, sign_pub=sign_pub.hex(),
                     box_pub=box_pub.hex(), proof=tag.hex(),
                     replaces=slot.replaces.hex() if slot.replaces else None,
                     platform=self.endpoints[slot.sim_id].platform,
                     # 2.1: the slot's share of the SIM key. The bank needs it to check the proof and to seal codes
                     # end to end; it is useless without the SIM's own ECDH key and opens no other bank's slot.
                     slot_key=self._slot_psk(slot).hex())
        self._log("slot_proof_ok", msisdn=msisdn, service=slot.service_id, change=slot.replaces is not None)

    def confirm_slot(self, sender_id: str, endpoint_id: bytes, service_id: int) -> str:
        """The bank has checked the new key against its own registration and accepts the setup.
        First setup -> active. Change of SIM / phone -> the old endpoint keeps working until it approves the
        move (pending_handover), or, if the old SIM is gone, cooling-off with limits."""
        self._authorise(sender_id, service_id)
        slot = self.slots.get((endpoint_id, service_id))
        if slot is None or slot.status != "awaiting_bank":
            raise KgesError("no setup waiting for the bank on this endpoint")
        reg = next(r for r in self.registrations.values()
                   if r.sim_id == endpoint_id and r.service_id == service_id and r.state == "awaiting_bank")
        reg.state = "done"
        msisdn = self.endpoints[endpoint_id].msisdn
        old = self.slots.get((slot.replaces, service_id)) if slot.replaces else None
        if slot.replaces is None or old is None or old.status not in ("active", "cooling"):
            slot.status = "active"
            self.account_bindings[(service_id, slot.account_ref)] = endpoint_id
            self._send_slot_status(slot, sop.SlotStatus.READY)
        elif self._reachable(self.endpoints[old.sim_id]):
            slot.status = "pending_handover"            # not used for delivery until the move is confirmed
            self._send_slot_status(slot, sop.SlotStatus.WAITING_OLD_DEVICE)
            self._notify(sender_id, "account.endpoint_change_requested", msisdn=msisdn,
                         endpoint_id=endpoint_id.hex(), platform=self.endpoints[endpoint_id].platform)
            self._send_handover_request(old, slot)
        else:                                            # SIM swap: the old SIM can no longer answer
            slot.status, slot.cooling_until = "cooling", self.clock.now() + COOLING_OFF_S
            self.account_bindings[(service_id, slot.account_ref)] = endpoint_id
            self._send_slot_status(slot, sop.SlotStatus.COOLING)
            self._notify(sender_id, "account.endpoint_changed", msisdn=msisdn, endpoint_id=endpoint_id.hex(),
                         platform=self.endpoints[endpoint_id].platform, cooling_until=slot.cooling_until)
        self._log("slot_activated", msisdn=msisdn, service=service_id, status=slot.status)
        return slot.status

    # ------------------------------------------------------------ PIN unlock (2.0)
    def unlock_to_sign(self, sender_id: str, msisdn: str, service_id: int) -> tuple[int, bytes]:
        """Step 1 of a PIN unlock after the bank has re-verified the customer: reserve a counter on the bank's slot
        and return what the bank must sign. Nothing secret: the SIM checks the bank's signature itself."""
        self._authorise(sender_id, service_id)
        slot = self._active_slot(msisdn, service_id)
        slot.counter += 1
        ticket = next(self._ids)
        self._prepared[ticket] = (sender_id, slot, slot.counter)
        return ticket, sop.unlock_signing_message(slot.sim_id, slot.slot, slot.counter)

    def send_unlock(self, sender_id: str, ticket: int, signature: bytes) -> None:
        entry = self._prepared.pop(ticket, None)
        if entry is None or entry[0] != sender_id:
            raise KgesError("unknown or used ticket")
        _, slot, counter = entry
        sender = self.senders[sender_id]
        header = sop.SopHeader(sop.MsgType.UNLOCK, slot.slot, counter, self.clock.now())
        self._deliver(slot.sim_id, sop.with_mac(self._slot_psk(slot), slot.sim_id,
                                                sop.plain(header, sender.institution_pub + signature)))
        self._log("unlock_sent", sender=sender_id, service=slot.service_id)

    def reject_slot(self, sender_id: str, endpoint_id: bytes, service_id: int) -> None:
        """The bank's check of the setup proof failed (wrong setup code, or keys that are not the SIM's)."""
        self._authorise(sender_id, service_id)
        slot = self.slots.get((endpoint_id, service_id))
        if slot is None or slot.status != "awaiting_bank":
            raise KgesError("no setup waiting for the bank on this endpoint")
        for r in self.registrations.values():
            if r.sim_id == endpoint_id and r.service_id == service_id and r.state == "awaiting_bank":
                r.state = "failed"
        slot.status = "failed"
        self._send_slot_status(slot, sop.SlotStatus.FAILED)
        self._log("slot_proof_failed", service=service_id)

    def confirm_endpoint_change(self, sender_id: str, msisdn: str, service_id: int, endpoint_id: bytes) -> None:
        """Bank-assisted recovery: the old phone is lost or never answered, and the bank has re-verified the
        customer itself (branch, agent with NID biometric, call-back). The new endpoint becomes active."""
        self._authorise(sender_id, service_id)
        new = self.slots.get((endpoint_id, service_id))
        if new is None or new.status not in ("pending_handover", "cooling"):
            raise KgesError("no change of phone waiting for this endpoint")
        for h in self.handovers:
            if h.new is new and h.result == "pending":
                h.result = "bank_confirmed"
        if new.replaces:
            old = self.slots.get((new.replaces, service_id))
            if old and old.status in ("active", "cooling"):
                old.status = "moved"
                if self._reachable(self.endpoints[old.sim_id]):
                    self._send_slot_status(old, sop.SlotStatus.MOVED)
        new.status, new.cooling_until = "active", 0
        self.account_bindings[(service_id, new.account_ref)] = endpoint_id
        self._send_slot_status(new, sop.SlotStatus.READY)
        self._log("endpoint_change_bank_confirmed", service=service_id)

    def _send_slot_status(self, slot: Slot, status: int) -> None:
        slot.counter += 1
        header = sop.SopHeader(sop.MsgType.SLOT_STATUS, slot.slot, slot.counter, self.clock.now())
        msg = self._seal(slot, header, bytes([status]))
        self._deliver(slot.sim_id, msg)

    # ------------------------------------------------------------ HANDOVER (move to a new SIM or phone)
    def _send_handover_request(self, old: Slot, new: Slot) -> None:
        new_ep = self.endpoints[new.sim_id]
        old.counter += 1
        body = sop.handover_request_body(new_ep.kind_code, new.sim_id, new.sign_pub, new_ep.label)
        header = sop.SopHeader(sop.MsgType.HANDOVER_REQUEST, old.slot, old.counter, self.clock.now())
        msg = self._seal(old, header, body)
        self.handovers.append(Handover(old, new, old.counter, body))
        self._deliver(old.sim_id, msg)
        self._log("handover_requested", service=old.service_id, to=new_ep.platform)

    def _on_handover_response(self, old: Slot, counter: int, body: bytes) -> None:
        h = next((x for x in self.handovers if x.old is old and x.counter == counter and x.result == "pending"), None)
        if h is None:
            return
        decision, sig = body[0], body[1:65]
        signed = sop.handover_signing_message(old.sim_id, old.service_id, old.key_version, counter, h.body, decision)
        sender = self._sender_for(old.service_id)
        msisdn = self.endpoints[h.new.sim_id].msisdn
        # Everything the bank needs to check the old key's signature itself (v0.3).
        proof = dict(old_endpoint_id=old.sim_id.hex(), key_version=old.key_version, counter=counter,
                     request_body=h.body.hex(), signature=sig.hex(), new_endpoint_id=h.new.sim_id.hex(),
                     new_sign_pub=h.new.sign_pub.hex())
        if not crypto.verify(old.sign_pub, signed, sig):
            h.result = "invalid_signature"
        elif decision == sop.Decision.APPROVE:
            h.result = "approved"
            h.new.status, h.new.cooling_until = "active", 0
            old.status = "moved"
            self.account_bindings[(old.service_id, h.new.account_ref)] = h.new.sim_id
            self._send_slot_status(h.new, sop.SlotStatus.READY)
            self._send_slot_status(old, sop.SlotStatus.MOVED)
            self._notify(sender.sender_id, "account.handover_approved", msisdn=msisdn, **proof)
        else:
            h.result = "not_me"
            h.new.status = "blocked"
            self._send_slot_status(h.new, sop.SlotStatus.BLOCKED)
            self._notify(sender.sender_id, "fraud.endpoint_change_rejected", msisdn=msisdn, **proof)
        self._log("handover_" + h.result, service=old.service_id)

    # ------------------------------------------------------------ helpers
    def _authorise(self, sender_id: str, service_id: int) -> None:
        s = self.senders.get(sender_id)
        if s is None or service_id not in s.service_ids:
            raise KgesError("sender not authorised for this service")

    def _sender_for(self, service_id: int) -> Sender:
        return next(s for s in self.senders.values() if service_id in s.service_ids)

    def _active_slot(self, msisdn: str, service_id: int) -> Slot:
        """The newest usable slot for this number and service, on any reachable endpoint."""
        live = [s for e in self.endpoints_of(msisdn) if self._reachable(e)
                if (s := self.slots.get((e.endpoint_id, service_id))) and s.status in ("active", "cooling")]
        if not live:
            raise KgesError("no active SecureOTP slot for this number and service")
        slot = max(live, key=lambda s: s.activated_at)
        if slot.status == "cooling" and self.clock.now() >= slot.cooling_until:
            slot.status = "active"
        return slot

    def _notify(self, sender_id: str, event: str, **kw) -> None:
        self.senders[sender_id].webhook.append({"event": event, **kw})

    def _deliver(self, endpoint_id: bytes, sop_message: bytes) -> None:
        ep = self.endpoints[endpoint_id]
        self._ota_counter[endpoint_id] = self._ota_counter.get(endpoint_id, 0) + 1
        packet = ota.CommandPacket(ota.SECUREOTP_TAR, self._ota_counter[endpoint_id], sop_message).encode()
        self.smsc.submit_mt(ep.msisdn, tpdu.secured_packet_to_tpdus(self.short_code, packet))

    def _reassemble(self, msisdn: str, tpdus: list[bytes]) -> bytes | None:
        out = None
        for t in tpdus:
            _, ud, ies = tpdu.parse_submit(t)
            if tpdu.IEI_CONCAT_8 not in ies:
                out = ud
                continue
            ref, total, seq = ies[tpdu.IEI_CONCAT_8]
            parts = self._mo_parts.setdefault((msisdn, ref), {})
            parts[seq] = ud
            if len(parts) == total:
                out = b"".join(parts[i] for i in range(1, total + 1))
                del self._mo_parts[(msisdn, ref)]
        return out
