"""Sender / institution side: what a bank, MFS provider or public service runs.

- holds its own co-signing key (in its own HSM in production), used to sign activations (D3)
- issues the setup code and checks the SIM's setup proof itself (2.0): the proof is keyed by ECDH between
  the SIM's new box key and this institution's key, salted with the code, so the platform can neither
  check it nor swap the customer's keys
- generates its own OTPs, seals them end to end to the SIM's public box key (2.0: the OTP is never on the
  platform), and checks them with its own expiry, single use and attempt limit (v0.3)
- can send an ordinary SMS receipt to the phone's inbox after a code is used: no code in it (v0.5)
- accepts a customer's keys only for an endpoint it signed an activation for, and accepts a
  replacement only with the old key's signed handover or after its own re-verification (v0.3)
- 2.1: receives its own slot's share of the SIM's pre-shared key with each new key, mixes it into the setup proof
  and the seal (hybrid post-quantum), and may sign its own code wording into each OTP
Payment confirmation is the bank's own business: SecureOTP carries no approval messages (v0.5).
"""
from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass, field

from . import crypto, sop

OTP_TRIES = 3


class _WallClock:
    def now(self) -> int:
        return int(time.time())


@dataclass
class IssuedOtp:
    otp: str
    expires_at: int
    tries_left: int = OTP_TRIES
    msisdn: str = ""
    amount_poisha: int = 0
    payee: str = ""


@dataclass
class AccountKey:
    endpoint_id: bytes
    sign_pub: bytes
    key_version: int
    box_pub: bytes = b""
    limited_until: int = 0
    slot_key: bytes = b""                  # 2.1: this slot's share of the SIM's pre-shared key                 # after a SIM swap: the bank applies its own extra checks until then


@dataclass
class Institution:
    sender_id: str
    display_name: str
    service_id: int
    key: object = field(default_factory=crypto.new_private_key)
    clock: object = field(default_factory=_WallClock)
    kges: object = None
    issued_otps: dict[int, IssuedOtp] = field(default_factory=dict)
    # endpoint id -> (account_ref, key_version) for every activation this institution signed
    signed_activations: dict[bytes, tuple[str, int]] = field(default_factory=dict)
    accounts_by_msisdn: dict[str, str] = field(default_factory=dict)
    current_keys: dict[str, AccountKey] = field(default_factory=dict)          # account_ref -> trusted key
    pending_keys: dict[str, dict[bytes, AccountKey]] = field(default_factory=dict)   # replacement keys on hold
    setup_codes: dict[tuple[bytes, int], str] = field(default_factory=dict)   # (endpoint, key_version) -> code
    security_log: list[str] = field(default_factory=list)
    # v0.4: customer-started routes (SIM menu, app, SMS keyword)
    kyc_accounts: dict[str, list[str]] = field(default_factory=dict)   # msisdn -> accounts the bank has verified
    code_channel: object = None          # callable(msisdn, endpoint_id, code): the bank's own verified channel
    policy: int = sop.DEFAULT_POLICY     # what customers of this bank may choose (sop.POL_*)
    receipt_channel: object = None       # v0.5: callable(msisdn, text), an ordinary SMS to the inbox; never a code
    wording: str | None = None           # 2.1: the bank's own code wording; None = the SIM's built-in wording
    slot_keys: dict[bytes, bytes] = field(default_factory=dict)   # 2.1: box_pub -> slot key

    @property
    def public_key(self) -> bytes:
        return crypto.pub_bytes(self.key)

    # ------------------------------------------------------------ registration
    def new_activation_code(self, digits: int = 8) -> str:
        return f"{secrets.randbelow(10 ** digits):0{digits}d}"

    def sign_activation(self, to_sign: bytes) -> bytes:
        return crypto.sign(self.key, to_sign)

    def sign_registration(self, reg, code: str, hint: str = "", policy: int | None = None) -> bytes:
        """Sign the activation for a registration this institution has verified itself (KYC, its own
        USSD or app session). Remembers which endpoint it signed for, so a key that later arrives for any
        other endpoint is refused, and keeps the setup code to check the SIM's proof (2.0)."""
        policy = self.policy if policy is None else policy
        self.signed_activations[reg.sim_id] = (reg.account_ref, reg.key_version)
        self.accounts_by_msisdn[reg.msisdn] = reg.account_ref
        self.setup_codes[(reg.sim_id, reg.key_version)] = code
        return self.sign_activation(self.kges.activation_to_sign(reg.reg_id, hint, policy))

    def check_setup_proof(self, endpoint: bytes, key_version: int, sign_pub: bytes, box_pub: bytes,
                          tag: bytes, slot_key: bytes = b"") -> bool:
        """The setup code is checked here, by the bank, never by the platform. One try per code.
        2.1: the proof is keyed by ECDH(box key, bank key) and the slot key, salted with the code."""
        code = self.setup_codes.pop((endpoint, key_version), None)
        if code is None or len(slot_key) != 32:
            return False
        k = crypto.slot_proof3_key(crypto.ecdh(self.key, box_pub), slot_key, code)
        return hmac.compare_digest(crypto.proof3(k, sop.slot_proof2_message(endpoint, self.service_id, key_version,
                                                                            sign_pub, box_pub)), tag)

    def use_own_wording(self, template: str | None) -> None:
        """Use the bank's own wording on the code screen, e.g. "{code} is your code for {amount} to {payee}."
        Up to 160 characters (70 in Bangla); {code} exactly once. None goes back to the SIM's built-in wording
        (recommended: one SMS per code)."""
        if template is not None:
            sop.encode_wording(template)                  # validate now, not at the first payment
        self.wording = template
        self.kges.set_wording_mode(self.sender_id, "built_in" if template is None else "bank_wording")

    # ------------------------------------------------------------ OTP
    def new_otp(self, reference: int, digits: int = 6, ttl_s: int = 180, msisdn: str = "",
                amount_poisha: int = 0, payee: str = "") -> str:
        otp = f"{secrets.randbelow(10 ** digits):0{digits}d}"
        self.issued_otps[reference] = IssuedOtp(otp, self.clock.now() + ttl_s, msisdn=msisdn,
                                                amount_poisha=amount_poisha, payee=payee)
        return otp

    def send_otp(self, msisdn: str, reference: int, amount_poisha: int = 0, payee: str = "",
                 ttl_s: int = 180, digits: int = 6) -> str:
        """End to end (2.0): make the OTP, seal it here to the SIM's public box key, and let the platform only
        forward the sealed bytes. Returns the OTP for the bank's own records (it checks it on entry)."""
        otp = self.new_otp(reference, digits, ttl_s, msisdn, amount_poisha, payee)
        ticket, hdr, box_pub = self.kges.prepare_otp(self.sender_id, msisdn, self.service_id)
        header = sop.SopHeader.decode(hdr)[0]
        body = sop.OtpBody(otp, ttl_s, amount_poisha, payee, reference).encode()
        endpoint, key_version = self._endpoint_of(box_pub)
        if self.wording is not None:
            # The bank signs its wording with the code and the header, so the SIM shows only what this bank wrote.
            body += sop.encode_wording(self.wording)
            body += crypto.sign(self.key, sop.wording_signing_message(endpoint, self.service_id, key_version, hdr, body))
        slot_key = self.slot_keys.get(box_pub)
        if slot_key is None:
            raise ValueError("no slot key for this SIM: setup not completed with this bank")
        self.kges.deliver_prepared(self.sender_id, ticket, sop.box_seal(box_pub, header, body, slot_psk=slot_key))
        return otp

    def _endpoint_of(self, box_pub: bytes) -> tuple[bytes, int]:
        keys = list(self.current_keys.values()) + [k for d in self.pending_keys.values() for k in d.values()]
        k = next((k for k in keys if k.box_pub == box_pub), None)
        if k is None:
            raise ValueError("unknown SIM key")
        return k.endpoint_id, k.key_version

    def verify_entered_otp(self, reference: int, entered: str) -> bool:
        """Server-side checks (v0.3): known reference, not expired, single use, at most 3 attempts."""
        issued = self.issued_otps.get(reference)
        if issued is None:
            return False
        if self.clock.now() > issued.expires_at:
            del self.issued_otps[reference]
            return False
        if secrets.compare_digest(issued.otp, entered):
            del self.issued_otps[reference]
            self._receipt(issued)
            return True
        issued.tries_left -= 1
        if issued.tries_left <= 0:
            del self.issued_otps[reference]
        return False

    def _receipt(self, issued: IssuedOtp) -> None:
        """Ordinary SMS to the phone's inbox once a code has been used. It never contains the code."""
        if self.receipt_channel is None or not issued.msisdn:
            return
        when = time.strftime("%H:%M", time.gmtime(self.clock.now() + 6 * 3600))      # Asia/Dhaka
        what = (f"code used for Tk {issued.amount_poisha // 100:,}.{issued.amount_poisha % 100:02d} to {issued.payee}"
                if issued.amount_poisha else "sign-in code used")
        self.receipt_channel(issued.msisdn, f"{self.display_name}: {what} at {when}. Not you? Call your bank.")

    # ------------------------------------------------------------ events from the platform
    def on_event(self, event: dict) -> None:
        kind = event["event"]
        if kind == "slot.activated":
            self._on_slot_activated(event)
        elif kind == "account.handover_approved":
            self._on_handover_approved(event)
        elif kind == "fraud.endpoint_change_rejected":
            self.pending_keys.get(self.accounts_by_msisdn.get(event["msisdn"], ""), {}).pop(
                bytes.fromhex(event["new_endpoint_id"]), None)
        elif kind == "account.endpoint_changed":
            self._on_sim_swap(event)
        elif kind == "registration.requested":
            self._on_registration_requested(event)

    def _on_registration_requested(self, ev: dict) -> None:
        """The customer asked from the SIM menu, the app or by SMS keyword. The request proves nothing, so the
        bank uses only an account it has already verified for this number and sends the setup code through its
        own channel (its app, a call to the registered number, or the branch)."""
        accounts = self.kyc_accounts.get(ev["msisdn"], [])
        if not accounts or self.code_channel is None:
            self.security_log.append(f"registration request for {ev['msisdn']} not served: no verified account")
            return
        account = accounts[0]          # several accounts: the bank's own channel asks which one
        endpoint = bytes.fromhex(ev["endpoint_id"])
        reg = self.kges.start_registration(ev["msisdn"], self.service_id, account, ev["channel"], endpoint)
        code = self.new_activation_code()
        digits = "".join(c for c in account if c.isdigit())
        sig = self.sign_registration(reg, code, digits[-4:], self.policy)
        self.code_channel(ev["msisdn"], endpoint, code)
        self.kges.institution_confirm(self.sender_id, reg.reg_id, sig, account_hint=digits[-4:], policy=self.policy)

    def _on_slot_activated(self, ev: dict) -> None:
        endpoint = bytes.fromhex(ev["endpoint_id"])
        signed = self.signed_activations.get(endpoint)
        if signed != (ev["account_ref"], ev["key_version"]):
            self.security_log.append(f"key for endpoint {ev['endpoint_id']} refused: no activation signed for it")
            return
        sign_pub, box_pub = bytes.fromhex(ev["sign_pub"]), bytes.fromhex(ev["box_pub"])
        slot_key = bytes.fromhex(ev.get("slot_key") or "")
        if not self.check_setup_proof(endpoint, ev["key_version"], sign_pub, box_pub, bytes.fromhex(ev["proof"]),
                                      slot_key):
            self.security_log.append(f"setup for endpoint {ev['endpoint_id']} refused: setup proof did not check")
            self.kges.reject_slot(self.sender_id, endpoint, self.service_id)
            return
        key = AccountKey(endpoint, sign_pub, ev["key_version"], box_pub, slot_key=slot_key)
        self.slot_keys[box_pub] = slot_key
        current = self.current_keys.get(ev["account_ref"])
        if current is None or current.endpoint_id == endpoint:
            self.current_keys[ev["account_ref"]] = key            # first setup, or a key rotation on the same endpoint
        else:
            # A different SIM or phone: hold the key until the old key signs the move or the bank re-verifies.
            self.pending_keys.setdefault(ev["account_ref"], {})[endpoint] = key
        self.kges.confirm_slot(self.sender_id, endpoint, self.service_id)

    def _on_handover_approved(self, ev: dict) -> None:
        account = self.accounts_by_msisdn.get(ev["msisdn"], "")
        old_ep, new_ep = bytes.fromhex(ev["old_endpoint_id"]), bytes.fromhex(ev["new_endpoint_id"])
        current, pending = self.current_keys.get(account), self.pending_keys.get(account, {}).get(new_ep)
        body = bytes.fromhex(ev["request_body"])
        ok = (current is not None and pending is not None and current.endpoint_id == old_ep
              and body[1:9] == new_ep and body[9:25] == crypto.key_hash16(pending.sign_pub)
              and crypto.verify(current.sign_pub,
                                sop.handover_signing_message(old_ep, self.service_id, ev["key_version"], ev["counter"],
                                                             body, sop.Decision.APPROVE),
                                bytes.fromhex(ev["signature"])))
        if not ok:
            self.security_log.append(f"handover for {account} refused: old key's signature did not check")
            return
        self.current_keys[account] = self.pending_keys[account].pop(new_ep)

    def _on_sim_swap(self, ev: dict) -> None:
        """The old SIM can no longer answer (the operator moved the number to a new SIM), so no handover is
        possible. The bank signed this endpoint's activation itself; it trusts the key with a payment limit
        for the cooling-off period, and the customer is told the same thing on screen."""
        account = self.accounts_by_msisdn.get(ev["msisdn"], "")
        key = self.pending_keys.get(account, {}).pop(bytes.fromhex(ev["endpoint_id"]), None)
        if key is None:
            return
        key.limited_until = ev["cooling_until"]
        self.current_keys[account] = key

    def unlock_pin_after_check(self, msisdn: str) -> None:
        """Three wrong PINs lock SecureOTP on the card. Call only after re-verifying the customer in person
        (branch, agent with NID biometric). The card checks this bank's signature and asks for a new PIN."""
        ticket, to_sign = self.kges.unlock_to_sign(self.sender_id, msisdn, self.service_id)
        self.kges.send_unlock(self.sender_id, ticket, crypto.sign(self.key, to_sign))
        self.security_log.append(f"PIN unlock sent for {msisdn}")

    def approve_replacement_after_check(self, msisdn: str, endpoint_id: bytes) -> None:
        """Bank-assisted recovery when the old phone is lost: call only after the bank has re-verified the
        customer itself (branch, agent with NID biometric, call-back to a known number)."""
        account = self.accounts_by_msisdn[msisdn]
        current = self.current_keys.get(account)
        if current is not None and current.endpoint_id == endpoint_id:
            current.limited_until = 0                     # after a SIM swap or eSIM transfer: lift the limit
        else:
            self.current_keys[account] = self.pending_keys[account].pop(endpoint_id)
        self.kges.confirm_endpoint_change(self.sender_id, msisdn, self.service_id, endpoint_id)
