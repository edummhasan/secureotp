"""v0.3: one test (or more) for each finding of the December 2026 feasibility and UX review,
plus the simplified registration and Show-OTP journeys."""
import pytest

from secureotp import crypto, sop
from secureotp.kges import KgesError
from secureotp.screens import format_amount
from secureotp.world import BANK, WALLET, build_world

MSISDN = "+8801711000003"
NEW = "+8801811000003"        # a new SIM and number for the same customer (v0.5.1: no phone app)
PIN = "4826"


@pytest.fixture
def w():
    world = build_world()
    world.add_sim(MSISDN, "89880100000000000003")
    return world


def enrolled(w, account="ACC-0077-4821"):
    w.register(MSISDN, BANK[0], account, "bank_ussd", ["<code>", PIN, PIN])
    return w.phones[MSISDN], w.institutions[BANK[0]]


# ------------------------------------------------------------------ 1. exact amount (was Tk 125 for Tk 125.75)
def test_amount_is_never_truncated():
    assert format_amount(12_575) == "Tk 125.75"
    assert format_amount(125_075) == "Tk 1,250.75"
    assert format_amount(500_000) == "Tk 5,000.00"
    assert format_amount(125_075, "bn") == "১,২৫০.৭৫ টাকা"


def test_payment_otp_prompt_shows_exact_amount_before_pin(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="482615", amount_poisha=125_075,
                    payee="ABC Store", reference=12)
    pin_screen = next(s for s in phone.screens if "Enter your SecureOTP PIN" in s)
    assert "Demo Bank: pay Tk 1,250.75 to ABC Store." in pin_screen


# ------------------------------------------------------------------ 2. "I didn't request this" (OTP only from v0.5)
def test_i_did_not_request_this_needs_no_pin(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["I didn't request this"])
    bank.send_otp(MSISDN, 24, amount_poisha=4_900_000, payee="Unknown")
    assert phone.last_text == "Reported to Demo Bank. Do not share any code."
    assert {"event": "fraud.reported", "msisdn": MSISDN, "reference": 24} in w.kges.senders[bank.sender_id].webhook
    assert phone.card._pin_tries == 3 and not any("Enter your SecureOTP PIN" in s for s in phone.screens[-3:])


# ------------------------------------------------------------------ 3. server-side expiry
def test_bank_rejects_expired_otp(w):
    phone, bank = enrolled(w)
    otp = bank.new_otp(31, ttl_s=180)
    w.clock.advance(181)
    assert not bank.verify_entered_otp(31, otp)


def test_bank_otp_single_use_and_three_tries(w):
    _, bank = enrolled(w)
    otp = bank.new_otp(32)
    assert bank.verify_entered_otp(32, otp)
    assert not bank.verify_entered_otp(32, otp)                   # single use
    otp = bank.new_otp(33)
    for _ in range(3):
        assert not bank.verify_entered_otp(33, "000000" if otp != "000000" else "111111")
    assert not bank.verify_entered_otp(33, otp)                   # burned after 3 wrong tries


# ------------------------------------------------------------------ 4. replacement key bound by the bank itself
def test_bank_refuses_key_for_endpoint_it_never_signed(w):
    _, bank = enrolled(w)
    trusted = dict(bank.current_keys)
    rogue = crypto.pub_bytes(crypto.new_private_key())
    bank.on_event({"event": "slot.activated", "msisdn": MSISDN, "endpoint_id": "00" * 8,
                   "account_ref": "ACC-0077-4821", "key_version": 1, "sign_pub": rogue.hex(), "replaces": None,
                   "platform": "android"})
    assert bank.current_keys == trusted
    assert "no activation signed" in bank.security_log[-1]


def test_rejected_move_leaves_no_key_at_the_bank(w):
    phone, bank = enrolled(w)
    thief = w.add_sim(NEW, "89880199000000000001")
    phone.answers.extend(["I didn't request this"])
    w.register(NEW, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "1111", "1111"], device=thief)
    account_key = bank.current_keys["ACC-0077-4821"]
    assert account_key.endpoint_id == phone.card.sim_id          # still the real SIM
    assert not bank.pending_keys.get("ACC-0077-4821")


def test_forged_handover_event_does_not_move_the_key(w):
    phone, bank = enrolled(w)
    new = w.add_sim(NEW, "89880199000000000002")
    phone.answers.extend([None])                                  # old phone does not answer (yet)
    w.register(NEW, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "1357", "1357"], device=new)
    pending = bank.pending_keys["ACC-0077-4821"][new.endpoint_id]
    body = sop.handover_request_body(sop.EP_SIM, new.endpoint_id, pending.sign_pub, "a new SIM")
    bank.on_event({"event": "account.handover_approved", "msisdn": MSISDN, "old_endpoint_id": phone.card.sim_id.hex(),
                   "key_version": 1, "counter": 99, "request_body": body.hex(), "signature": "00" * 64,
                   "new_endpoint_id": new.endpoint_id.hex(), "new_sign_pub": pending.sign_pub.hex()})
    assert bank.current_keys["ACC-0077-4821"].endpoint_id == phone.card.sim_id
    assert "did not check" in bank.security_log[-1]


def test_old_phone_keeps_working_until_move_is_confirmed(w):
    phone, bank = enrolled(w)
    new = w.add_sim(NEW, "89880199000000000003")
    phone.answers.extend([None])
    w.register(NEW, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "1357", "1357"], device=new)
    assert new.last_text.startswith("Approve this change on your old phone.")
    phone.answers.extend(["Show code", PIN])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="135790", payee="x", reference=41)
    assert "135 790" in phone.last_text and not any("135 790" in s for s in new.screens)


# ------------------------------------------------------------------ 5. same outcome on both phones
def test_new_phone_never_says_added_after_rejected_move(w):
    phone, bank = enrolled(w)
    thief = w.add_sim(NEW, "89880199000000000004")
    phone.answers.extend(["I didn't request this"])
    w.register(NEW, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "1111", "1111"], device=thief)
    assert not any("added to SecureOTP" in s or "is ready" in s for s in thief.screens)
    assert thief.last_text == "Demo Bank was not added to this phone. If this was you, contact Demo Bank."
    assert phone.last_text == "Blocked. Demo Bank has been told this was not you."


def test_approved_move_confirmed_on_both_phones(w):
    phone, bank = enrolled(w)
    new = w.add_sim(NEW, "89880199000000000005")
    phone.answers.extend(["Approve move", PIN])
    w.register(NEW, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "1357", "1357"], device=new)
    assert new.last_text == "Demo Bank is ready. Codes from Demo Bank will now come here."
    assert phone.last_text == "Demo Bank has moved to your new phone. This phone no longer gets Demo Bank codes."
    assert bank.current_keys["ACC-0077-4821"].endpoint_id == new.endpoint_id


def test_bank_assisted_recovery_when_old_phone_is_lost(w):
    phone, bank = enrolled(w)
    new = w.add_sim(NEW, "89880199000000000006")
    phone.answers.extend([None])                                  # old phone lost: nobody answers
    w.register(NEW, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "2468", "2468"], device=new)
    assert w.kges.slots[(new.endpoint_id, bank.service_id)].status == "pending_handover"
    bank.approve_replacement_after_check(NEW, new.endpoint_id)   # after the bank re-verifies the customer
    assert new.last_text.startswith("Demo Bank is ready.")
    assert w.kges.slots[(phone.card.sim_id, bank.service_id)].status == "moved"
    new.answers.extend(["Show code", "2468"])
    otp = bank.send_otp(NEW, 51, amount_poisha=10_050, payee="ABC Store")
    assert otp[:3] in new.last_text


# ------------------------------------------------------------------ 6. Pending requests menu
def test_pending_menu_shows_what_happened(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Later"])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="111222", payee="x", reference=61, ttl_s=60)
    phone.answers.extend(["Show code", PIN])
    bank.send_otp(MSISDN, 62, amount_poisha=125_075, payee="ABC Store")
    w.clock.advance(61)
    phone.answers.extend([None])
    phone.open_pending_requests()
    menu = next(s for s in reversed(phone.screens) if s.startswith("SecureOTP: pending requests"))
    assert "Demo Bank payment Tk 1,250.75: code shown" in menu
    assert "Demo Bank sign-in: expired" in menu


def test_resume_after_interruption_from_pending_menu(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Later"])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="482615", payee="x", reference=63)
    assert phone.idle_text == "SecureOTP: 1 waiting"
    phone.answers.extend([0, "Show code", PIN])
    phone.open_pending_requests()
    assert "482 615" in phone.last_text and phone.idle_text is None


# ------------------------------------------------------------------ journeys
def test_show_code_is_one_choice_and_one_pin(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="482615", payee="", reference=71)
    assert not phone.answers
    assert phone.screens[-2] == "Demo Bank sign-in. Enter your SecureOTP PIN to see your code.: ****"
    assert phone.last_text == "482 615 | Enter this code on the Demo Bank screen. Never tell anyone this code."


def test_cancelled_pin_keeps_request_open(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", None])                     # a call comes in on the PIN screen
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="482615", payee="", reference=72)
    assert [p.status for p in phone.card.pending_requests(phone)] == ["new"]
    assert phone.card._pin_tries == 3


def test_first_setup_names_bank_and_masked_account(w):
    phone, _ = enrolled(w)
    assert phone.screens[0].startswith("Set up SecureOTP for Demo Bank account ending 4821. "
                                       "Enter the setup code from Demo Bank. It is not your PIN.")
    assert "Setup sent. Waiting for Demo Bank to confirm." in " ".join(phone.screens)
    assert phone.last_text == "Demo Bank is ready. Codes from Demo Bank will now come here."


def test_second_bank_keeps_existing_pin(w):
    phone, _ = enrolled(w)
    w.register(MSISDN, WALLET[0], "WAL-01-5566", "bank_app", ["<code>"])
    tail = phone.screens[-3:]
    assert tail[0].startswith("Add Demo Wallet account ending 5566 to SecureOTP. Enter the setup code")
    assert not any("Choose a 4-6 digit" in s for s in tail)
    assert phone.last_text == "Demo Wallet is ready. Codes from Demo Wallet will now come here."


def test_bangla_screens(w):
    phone = w.phones[MSISDN]
    phone.card.set_language("bn")
    w.register(MSISDN, BANK[0], "ACC-0077-4821", "bank_ussd", ["<code>", PIN, PIN])
    assert phone.screens[0].startswith("Demo Bank (অ্যাকাউন্ট শেষ ৪৮২১)-এর জন্য SecureOTP চালু করুন।")
    bank = w.institutions[BANK[0]]
    phone.answers.extend(["কোড দেখুন", PIN])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="482615", payee="", reference=81)
    assert phone.screens[-2].startswith("Demo Bank সাইন-ইন। কোড দেখতে আপনার SecureOTP পিন দিন।")
    assert phone.last_text.startswith("482 615 | Demo Bank-এর স্ক্রিনে এই কোডটি লিখুন।")
    phone.answers.extend(["কোড দেখুন", None])
    bank.send_otp(MSISDN, 82, amount_poisha=125_075, payee="ABC Store")
    assert any("ABC Store-কে ১,২৫০.৭৫ টাকা" in s for s in phone.screens)


def test_bank_ussd_enable_is_one_choice_plus_account_pick(w):
    from secureotp.ussd import BankUssdMenu
    menu = BankUssdMenu(w, BANK[0], {MSISDN: ["SAV-11-4821", "CUR-22-0193"]})
    account = menu.session(MSISDN, ["7", "2"], ["<code>", PIN, PIN])
    assert account == "CUR-22-0193"
    assert "2 Account ending 0193" in menu.screens[1]
    assert menu.screens[-1].startswith("Your setup code: ")
    phone = w.phones[MSISDN]
    assert phone.screens[0].startswith("Set up SecureOTP for Demo Bank account ending 0193.")
    assert phone.last_text == "Demo Bank is ready. Codes from Demo Bank will now come here."
    assert not any("PIN" in s and "setup code" not in s for s in menu.screens)   # USSD never asks for the PIN


def test_sim_swap_key_trusted_and_screen_matches_bank_policy(w):
    phone, bank = enrolled(w)
    new_sim = w.add_sim(MSISDN, "89880100000000000099")          # operator moves the number
    w.register(MSISDN, bank.sender_id, "ACC-0077-4821", "institution", ["<code>", "1111", "1111"])
    assert "may ask for extra checks for 48 hours" in new_sim.last_text
    key = bank.current_keys["ACC-0077-4821"]
    assert key.endpoint_id == new_sim.card.sim_id and key.limited_until > w.clock.now()
    new_sim.answers.extend(["Show code", "1111"])
    otp = bank.send_otp(MSISDN, 91)
    assert otp[:3] in new_sim.last_text


def test_bank_ussd_single_account_bangla(w):
    from secureotp.ussd import BankUssdMenu
    w.phones[MSISDN].card.set_language("bn")
    menu = BankUssdMenu(w, BANK[0], {MSISDN: ["SAV-11-4821"]}, lang="bn")
    assert menu.session(MSISDN, ["7", "1"], ["<code>", PIN, PIN]) == "SAV-11-4821"
    assert "অ্যাকাউন্ট শেষ ৪৮২১" in menu.screens[1]
    assert w.phones[MSISDN].last_text == "Demo Bank প্রস্তুত। এখন থেকে Demo Bank-এর কোড এখানে আসবে।"
