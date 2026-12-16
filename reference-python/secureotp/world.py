"""Builds a complete software test world: HSM, KGES, virtual SMSC, institutions and SIM phones."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .applet_sim import SimApplet
from .hsm import SoftHsm
from .institution import Institution
from .kges import Kges
from .network import Clock, VirtualPhone, VirtualSmsc

# Fictional test institutions (do not use real brand names in test data).
BANK = ("demo-bank", "Demo Bank", 1001)
WALLET = ("demo-wallet", "Demo Wallet", 2001)
NID = ("egov-nid", "NID Service (test)", 3001)


def sim_id_from_iccid(iccid: str, eid: str | None = None) -> bytes:
    """Endpoint id of a SIM. For an eSIM the chip id (EID) is included, so a profile moved to
    another phone is always a new endpoint and never silently "the same SIM"."""
    seed = f"{eid}|{iccid}" if eid else iccid
    return hashlib.sha256(seed.encode()).digest()[:8]


@dataclass
class World:
    clock: Clock
    hsm: SoftHsm
    smsc: VirtualSmsc
    kges: Kges
    institutions: dict[str, Institution] = field(default_factory=dict)
    phones: dict[str, VirtualPhone] = field(default_factory=dict)

    def add_sim(self, msisdn: str, iccid: str, verbose: bool = False, eid: str | None = None) -> VirtualPhone:
        blob, sig = self.kges.signed_catalog()
        sim_id = sim_id_from_iccid(iccid, eid)
        # 2.1: personalisation writes the SIM's pre-shared key from the HSM into the card
        applet = SimApplet(sim_id, self.hsm.root_public, blob, sig, sim_psk=self.kges.personalisation_psk(sim_id))
        phone = VirtualPhone(msisdn, applet, self.clock, verbose)
        self.smsc.attach(phone)
        self.kges.provision_sim(msisdn, sim_id)
        self.phones[msisdn] = phone
        return phone

    def device_for(self, endpoint_id: bytes):
        for phone in self.phones.values():
            if phone.card.sim_id == endpoint_id:
                return phone
        return None

    def bank_channel(self, inst):
        """The bank's own verified channel (its app, a call to the registered number, a branch), simulated:
        the code reaches the customer, who then types it on the SecureOTP screen."""
        def deliver(msisdn: str, endpoint_id: bytes, code: str) -> None:
            phone = self.device_for(endpoint_id)
            if phone is not None:
                phone.codes_received.append(code)
                phone._show(f"[{inst.display_name} app / call] Your SecureOTP setup code is {code}")
        return deliver

    def inbox_channel(self):
        """Ordinary SMS to the handset's Messages inbox (bank receipts, v0.5). Never carries a code."""
        def deliver(msisdn: str, text: str) -> None:
            phone = self.phones.get(msisdn)
            if phone is not None:
                phone.inbox.append(text)
        return deliver

    def flush_webhooks(self) -> None:
        """Deliver queued webhooks; a bank's answer (confirm_slot, finish_approval) can queue more."""
        busy = True
        while busy:
            busy = False
            for inst in self.institutions.values():
                sender = self.kges.senders[inst.sender_id]
                while sender.webhook:
                    busy = True
                    inst.on_event(sender.webhook.pop(0))

    def register(self, msisdn: str, inst_key: str, account: str, channel: str,
                 answers: list, code: str | None = None, device=None, hint: str | None = None) -> str:
        """Run a full registration through any channel; returns the activation code used.
        `device` = the phone (SIM) to set up, if not the one serving `msisdn` (e.g. a move to a new SIM).
        The bank confirms the new key (webhook) before the phone shows "ready"."""
        inst = self.institutions[inst_key]
        phone = device or self.phones[msisdn]
        endpoint_id = device.endpoint_id if device else None
        reg = self.kges.start_registration(msisdn, inst.service_id, account, channel, endpoint_id)
        code = code or inst.new_activation_code()
        phone.answers.extend(a if a != "<code>" else code for a in answers)
        if hint is None:
            digits = "".join(c for c in account if c.isdigit())
            hint = digits[-4:] if len(digits) >= 4 else ""
        sig = inst.sign_registration(reg, code, hint, inst.policy)
        self.kges.institution_confirm(inst.sender_id, reg.reg_id, sig, account_hint=hint, policy=inst.policy)
        self.flush_webhooks()
        return code


def build_world(extra_senders: bool = True) -> World:
    clock = Clock()
    hsm = SoftHsm()
    smsc = VirtualSmsc()
    kges = Kges(hsm, clock, smsc)
    smsc.kges = kges
    w = World(clock, hsm, smsc, kges)
    for sender_id, name, sid in (BANK, WALLET, NID):
        inst = Institution(sender_id, name, sid, clock=clock, kges=kges)
        kges.register_sender(sender_id, name, inst.public_key, {sid})
        w.institutions[sender_id] = inst
        inst.code_channel = w.bank_channel(inst)
        inst.receipt_channel = w.inbox_channel()
    return w
