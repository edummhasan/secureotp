"""End-to-end demo on the software test network.

Run from the repository root:   python -m secureotp.demo
"""
from __future__ import annotations

import itertools

from .applet_sim import MAX_SLOTS, RECORD_LEN
from .kges import KgesError
from .ussd import BankUssdMenu
from .world import BANK, NID, WALLET, build_world

MSISDN = "+8801711000001"
PIN = "4826"


def step(n: int, title: str) -> None:
    print(f"\n[{n}] {title}")


def main() -> None:
    w = build_world()
    bank, wallet, nid = (w.institutions[k[0]] for k in (BANK, WALLET, NID))
    phone = w.add_sim(MSISDN, "8988011234567890123", verbose=True)

    step(1, "Enable SecureOTP from Demo Bank's own USSD menu (first service: keys made on the SIM, PIN chosen)")
    menu = BankUssdMenu(w, bank.sender_id, {MSISDN: ["SAV-1001-4821", "CUR-2002-0193"]})
    phone.verbose = False
    menu.session(MSISDN, ["7", "1"], ["<code>", PIN, PIN])
    for screen in menu.screens:
        print("      ☎ USSD | " + screen.replace("\n", " | "))
    for screen in phone.screens:
        print(f"      📱 {MSISDN} | {screen}")
    phone.verbose = True
    print("    KGES slot status:", w.kges.slots[(w.kges.sims[MSISDN], bank.service_id)].status)

    step(2, "Add Demo Wallet from its app (setup code only, same SecureOTP PIN)")
    w.register(MSISDN, wallet.sender_id, "WAL-555-7788", "bank_app", ["<code>"])

    step(3, "Add NID Service at a branch / agent (institution channel)")
    w.register(MSISDN, nid.sender_id, "NID-19901234567", "institution", ["<code>"])

    step(4, "Demo Bank makes its own OTP and seals it to the SIM's public key; the platform only forwards it")
    phone.answers.extend(["Show code", PIN])
    otp_sms_index = len(w.smsc.log)
    otp = bank.send_otp(MSISDN, 7001, amount_poisha=125_075, payee="ABC Store")
    print("    OTP anywhere on the platform:", otp in repr(w.kges.__dict__), "| customer keys in the platform HSM:",
          w.hsm.customer_keys_held())
    otp_sms = [t.tpdu for t in w.smsc.log[otp_sms_index:] if t.direction == "MT"]
    entered = phone.last_text.split(" | ")[0].replace(" ", "")
    print(f"    user types {entered} into the bank's page -> bank verifies:", bank.verify_entered_otp(7001, entered))
    print("    Messages inbox: the code never went there; the bank's plain receipt did ->", phone.inbox)

    step(5, "Demo Wallet OTP: a call interrupts, user chooses Later, then SIM Toolkit > SecureOTP > Pending requests")
    phone.answers.extend(["Later"])
    otp2 = wallet.send_otp(MSISDN, 8001, amount_poisha=120_000, payee="Mobile recharge")
    print("    idle screen:", phone.idle_text)
    phone.answers.extend([0, "Show code", PIN])
    phone.open_pending_requests()

    step(6, "Codes are wiped from the SIM 5 minutes after they arrive (customer can choose 10)")
    print("    codes on the card now:", len(phone.card.pending_requests(phone)))
    w.clock.advance(5 * 60)
    print("    5 minutes later:", len(phone.card.pending_requests(phone)))

    step(7, "Fraud attempt: OTP the user did not ask for -> \"I didn't request this\" (no PIN needed)")
    phone.answers.extend(["I didn't request this"])
    bank.send_otp(MSISDN, 7002, amount_poisha=4_900_000, payee="Unknown merchant")
    events = list(w.kges.senders[bank.sender_id].webhook)
    w.flush_webhooks()
    print("    bank receives:", [e for e in events if e["event"] == "fraud.reported"])

    step(8, "What the operator / aggregator saw")
    seen = w.smsc.everything_seen()
    leaks = [o for o in (otp, otp2) if o.encode() in seen]
    print(f"    {len(w.smsc.log)} SMS carried; OTP digits found in traffic: {leaks or 'none'}")

    step(9, "Attacks")
    before = len(phone.screens)
    for t in otp_sms:                                          # replay the step-4 OTP SMS
        phone.receive_sms(t)
    print("    replayed step-4 OTP SMS -> applet:", phone.card.debug_log[-1], "| user saw anything:", len(phone.screens) != before)
    setup_sms = list(itertools.takewhile(lambda t: t.direction == "MT", w.smsc.log))
    for t in setup_sms:                                        # replay the first setup SMS
        phone.receive_sms(t.tpdu)
    print("    replayed setup SMS -> applet:", phone.card.debug_log[-1])
    try:
        w.kges.send_otp(wallet.sender_id, MSISDN, bank.service_id, otp="111111", payee="x", reference=1)
    except KgesError as e:
        print("    Demo Wallet tries to send into Demo Bank's service ->", e)

    step(10, "SIM swap: fraudster gets a new SIM for the same number and re-registers the bank account")
    w.add_sim(MSISDN, "8988019999999999999", verbose=True)
    w.register(MSISDN, bank.sender_id, "SAV-1001-4821", "institution", ["<code>", "1111", "1111"])
    w.flush_webhooks()
    slot = w.kges.slots[(w.kges.sims[MSISDN], bank.service_id)]
    print("    new SIM slot status:", slot.status)
    print("    bank's view:", w.kges.recipients_check(bank.sender_id, MSISDN, bank.service_id),
          "| bank applies its own extra checks until", bank.current_keys["SAV-1001-4821"].limited_until)

    step(11, "Bank-side OTP checks: expiry, single use")
    late = bank.new_otp(reference=7100, ttl_s=180)
    w.clock.advance(181)
    print("    code typed 181 s after it was issued -> bank accepts:", bank.verify_entered_otp(7100, late))
    fresh = bank.new_otp(reference=7101)
    print("    fresh code -> bank accepts:", bank.verify_entered_otp(7101, fresh),
          "| same code again ->", bank.verify_entered_otp(7101, fresh))

    step(12, "SIM memory for 256 service records")
    print(f"    {MAX_SLOTS} x {RECORD_LEN} bytes = {MAX_SLOTS * RECORD_LEN:,} bytes (+ 48 bytes: card secret and PIN;"
          " slot keys are derived when needed)")
    print(f"\nAudit log: {len(w.kges.audit)} hash-chained entries; last hash {w.kges.audit[-1]['hash'][:16]}...")


if __name__ == "__main__":
    main()
