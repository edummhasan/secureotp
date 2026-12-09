"""v0.4: every registration route on the one-choice flow, and customer-chosen ways of seeing codes."""
import pytest

from secureotp import sop
from secureotp.ussd import SharedUssdMenu
from secureotp.world import BANK, NID, WALLET, build_world

MSISDN = "+8801711000004"
PIN = "4826"


@pytest.fixture
def w():
    world = build_world()
    world.add_sim(MSISDN, "89880100000000000004")
    return world


def enrolled(w):
    w.register(MSISDN, BANK[0], "ACC-0077-4821", "bank_ussd", ["<code>", PIN, PIN])
    return w.phones[MSISDN], w.institutions[BANK[0]]


def otp(w, bank, ref, amount=0, payee=""):
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="482615", amount_poisha=amount, payee=payee,
                    reference=ref)


def settings(phone, *choices):
    """Open SecureOTP > Settings with the PIN and make the given choices."""
    phone.answers.extend([PIN, *choices])
    phone.open_settings()


# ================================================================== registration routes
def test_shared_short_code_picks_bank_then_same_flow(w):
    menu = SharedUssdMenu(w, {BANK[0]: {MSISDN: ["SAV-11-4821"]}, WALLET[0]: {MSISDN: ["W-9-5566"]}})
    assert menu.session(MSISDN, ["2", "<bank USSD PIN>", "1"], ["<code>", PIN, PIN]) == "W-9-5566"
    assert menu.screens[0].startswith("SecureOTP\nChoose your bank or wallet:\n1 Demo Bank\n2 Demo Wallet")
    assert menu.screens[1] == "Demo Wallet: enter your Demo Wallet USSD PIN to continue"
    assert w.phones[MSISDN].last_text == "Demo Wallet is ready. Codes from Demo Wallet will now come here."


def test_sim_menu_add_bank_first_time(w):
    """SIM Toolkit > SecureOTP > Add a bank or service: one choice, the bank sends the code its own way."""
    phone = w.phones[MSISDN]
    w.institutions[BANK[0]].kyc_accounts[MSISDN] = ["SAV-11-4821"]
    phone.answers.extend([1, "Demo Bank", "<code>", PIN, PIN])
    phone.open_secureotp_menu()
    assert phone.last_text.startswith("Request sent to Demo Bank.")
    w.flush_webhooks()
    assert any(s.startswith("[Demo Bank app / call] Your SecureOTP setup code is") for s in phone.screens)
    assert phone.last_text == "Demo Bank is ready. Codes from Demo Bank will now come here."


def test_sim_menu_add_second_bank_keeps_pin(w):
    phone, _ = enrolled(w)
    w.institutions[WALLET[0]].kyc_accounts[MSISDN] = ["W-9-5566"]
    phone.answers.extend(["Demo Wallet", "<code>"])
    phone.open_add_bank()
    w.flush_webhooks()
    assert not any("Choose a 4-6 digit" in s for s in phone.screens[-4:])
    assert phone.last_text == "Demo Wallet is ready. Codes from Demo Wallet will now come here."


def test_sms_keyword(w):
    phone, _ = enrolled(w)
    w.institutions[NID[0]].kyc_accounts[MSISDN] = ["NID-1990-7788"]
    phone.answers.extend(["<code>"])
    phone.send_text("16999", "SECUREOTP NIDSERVICETEST")
    w.flush_webhooks()
    assert phone.last_text == "NID Service (test) is ready. Codes from NID Service (test) will now come here."


def test_customer_request_without_verified_account_does_nothing(w):
    phone = w.phones[MSISDN]
    phone.answers.extend(["Demo Bank"])
    phone.open_add_bank()
    w.flush_webhooks()
    assert phone.last_text.startswith("Request sent to Demo Bank.")
    assert not w.kges.registrations
    assert "no verified account" in w.institutions[BANK[0]].security_log[-1]


def test_atm_or_letter_code(w):
    code = w.register(MSISDN, BANK[0], "ACC-0077-4821", "atm", ["<code>", PIN, PIN])
    assert len(code) == 8 and w.phones[MSISDN].last_text.startswith("Demo Bank is ready.")


def test_esim_transfer_to_new_phone():
    """An eSIM transferred to a new phone is a new endpoint (EID + ICCID). The old profile is gone, so there is
    no handover: cooling-off applies, and the bank can lift it after re-verifying the customer."""
    w = build_world()
    old = w.add_sim(MSISDN, "8988-ESIM-1", eid="EID-OLD")
    w.register(MSISDN, BANK[0], "ACC-0077-4821", "bank_ussd", ["<code>", PIN, PIN])
    new = w.add_sim(MSISDN, "8988-ESIM-1", eid="EID-NEW")               # same ICCID, new chip
    assert new.card.sim_id != old.card.sim_id
    w.register(MSISDN, BANK[0], "ACC-0077-4821", "bank_app", ["<code>", "1357", "1357"])
    assert "may ask for extra checks for 48 hours" in new.last_text
    bank = w.institutions[BANK[0]]
    bank.approve_replacement_after_check(MSISDN, new.card.sim_id)      # bank re-verifies, lifts the limit
    assert new.last_text.startswith("Demo Bank is ready.")
    assert bank.current_keys["ACC-0077-4821"].limited_until == 0


# ================================================================== how codes appear (customer setting)
def test_default_is_ask_first_then_one_pin(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    otp(w, bank, 1)
    assert phone.screens[-3].startswith("SecureOTP: Demo Bank request ['Show code', 'Later', \"I didn't request this\"]")
    assert "482 615" in phone.last_text


def test_direct_style_is_one_pin_and_nothing_else(w):
    phone, bank = enrolled(w)
    settings(phone, "How requests appear", "Go straight to the PIN screen")
    assert phone.card.settings.alert == "direct"
    phone.answers.extend([PIN])
    otp(w, bank, 2)
    assert phone.screens[-2] == "Demo Bank sign-in. Enter your SecureOTP PIN to see your code.: ****"
    assert "482 615" in phone.last_text and not phone.answers


def test_direct_style_cancel_offers_later_and_not_me(w):
    phone, bank = enrolled(w)
    settings(phone, "How requests appear", "Go straight to the PIN screen")
    phone.answers.extend([None, "I didn't request this"])
    otp(w, bank, 3)
    assert phone.last_text == "Reported to Demo Bank. Do not share any code."


def test_direct_style_payment_code_is_one_pin_screen_with_amount(w):
    phone, bank = enrolled(w)
    settings(phone, "How requests appear", "Go straight to the PIN screen")
    phone.answers.extend([PIN])
    otp(w, bank, 4, amount=125_075, payee="ABC Store")
    assert "Demo Bank: pay Tk 1,250.75 to ABC Store." in phone.screens[-2]
    assert "482 615" in phone.last_text and not phone.answers


def test_details_on_alert(w):
    phone, bank = enrolled(w)
    settings(phone, "How requests appear", "Show bank, amount and payee on the alert")
    phone.answers.extend(["Show code", PIN])
    otp(w, bank, 5, amount=125_075, payee="ABC Store")
    assert any(s.startswith("SecureOTP: Demo Bank, pay Tk 1,250.75 to ABC Store [") for s in phone.screens)


def test_bank_policy_can_forbid_details(w):
    bank = w.institutions[BANK[0]]
    bank.policy = sop.POL_BIOMETRIC                      # no details on alerts for this bank
    phone, _ = enrolled(w)
    settings(phone, "How requests appear", "Show bank, amount and payee on the alert")
    phone.answers.extend(["Show code", PIN])
    otp(w, bank, 6, amount=125_075, payee="ABC Store")
    assert any(s.startswith("SecureOTP: Demo Bank payment code [") for s in phone.screens)


def test_silent_style_waits_in_pending(w):
    phone, bank = enrolled(w)
    settings(phone, "How requests appear", "Silently, in Pending requests only")
    before = len(phone.screens)
    otp(w, bank, 7)
    assert phone.screens[before:] == ["[idle screen] SecureOTP: 1 waiting"]
    phone.answers.extend([0, "Show code", PIN])
    phone.open_pending_requests()
    assert "482 615" in phone.last_text


def test_every_code_needs_the_pin_even_if_old_policy_bit_set(w):
    """v0.5: the "no PIN for sign-in codes" choice is gone; the old 1.3 policy bit is ignored."""
    bank = w.institutions[BANK[0]]
    bank.policy = sop.DEFAULT_POLICY | sop.POL_NO_PIN_SIGNIN
    phone, _ = enrolled(w)
    phone.answers.extend([PIN, None])
    phone.open_settings()
    assert not any("No PIN" in s for s in phone.screens)
    phone.answers.extend(["Show code", PIN])
    otp(w, bank, 8)
    assert phone.screens[-2].endswith("Enter your SecureOTP PIN to see your code.: ****")


def test_pin_is_the_only_unlock_method(w):
    """v0.5.1: SIM only, so no fingerprint or face option; the SecureOTP PIN opens every code."""
    phone, _ = enrolled(w)
    phone.answers.extend([PIN, None])
    phone.open_settings()
    menu = next(s for s in reversed(phone.screens) if s.startswith("SecureOTP settings") or "How requests appear" in s)
    assert "unlock" not in menu.lower() and "fingerprint" not in menu.lower()
    assert phone.card.settings.unlock == "pin"


def test_code_clears_after_chosen_time_and_plain_format(w):
    phone, bank = enrolled(w)
    settings(phone, "How long codes stay on screen", "30 seconds")
    settings(phone, "Code format", "482615")
    phone.answers.extend(["Show code", PIN])
    otp(w, bank, 13)
    assert phone.last_text.startswith("482615 | ") and phone.last_text.endswith("[clears after 30 s]")


def test_last_code_can_be_seen_again_until_it_expires(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    otp(w, bank, 14)
    phone.answers.extend([0, PIN])
    phone.open_pending_requests()
    assert "482 615" in phone.last_text
    w.clock.advance(181)
    phone.answers.extend([0])
    phone.open_pending_requests()
    assert phone.last_text == "Demo Bank sign-in: code shown"


def test_settings_need_the_pin_and_change_pin_works(w):
    phone, bank = enrolled(w)
    phone.answers.extend([None])
    phone.open_settings()
    assert phone.card.settings.alert == "ask"
    settings(phone, "Change PIN", "9753", "9753")
    assert phone.last_text == "PIN changed."
    phone.answers.extend(["Show code", "9753"])
    otp(w, bank, 15)
    assert "482 615" in phone.last_text


def test_language_from_settings(w):
    phone, bank = enrolled(w)
    settings(phone, "Language / ভাষা", "বাংলা")
    phone.answers.extend(["কোড দেখুন", PIN])
    otp(w, bank, 16)
    assert phone.last_text.startswith("482 615 | Demo Bank-এর স্ক্রিনে")
