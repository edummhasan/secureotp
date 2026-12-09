"""End-to-end and security tests on the software test network."""
import pytest

from secureotp import crypto, screens, sop, tpdu
from secureotp.screens import group_code
from secureotp.applet_sim import MAX_SLOTS
from secureotp.institution import Institution
from secureotp.kges import KgesError
from secureotp.world import BANK, NID, WALLET, build_world

MSISDN = "+8801711000001"
PIN = "4826"


@pytest.fixture
def w():
    world = build_world()
    world.add_sim(MSISDN, "8988011234567890123")
    return world


def enrolled(w):
    w.register(MSISDN, BANK[0], "ACC-1", "ussd", ["<code>", PIN, PIN])
    return w.phones[MSISDN], w.institutions[BANK[0]]


def slot(w, inst):
    return w.kges.slots[(w.kges.sims[MSISDN], inst.service_id)]


# ------------------------------------------------------------------ happy paths
def test_enroll_and_three_services_over_three_channels(w):
    phone, bank = enrolled(w)
    w.register(MSISDN, WALLET[0], "W-1", "sim_menu", ["<code>"])
    w.register(MSISDN, NID[0], "N-1", "institution", ["<code>"])
    for key in (BANK, WALLET, NID):
        assert slot(w, w.institutions[key[0]]).status == "active"
    assert len(phone.card.records()) == 3


def test_end_to_end_otp_never_on_the_platform(w):
    """2.0: the bank seals the OTP to the SIM's public box key; the platform only forwards the bytes."""
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    otp = bank.send_otp(MSISDN, 1, payee="Shop")
    assert group_code(otp) in phone.screens[-1]
    assert otp.encode() not in w.smsc.everything_seen()
    assert otp not in repr(w.kges.audit) and otp not in repr(w.kges.__dict__)
    assert bank.verify_entered_otp(1, otp)


def test_code_goes_to_sim_not_inbox_and_receipt_has_no_code(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    otp = bank.send_otp(MSISDN, 9, amount_poisha=125_075, payee="ABC Store")
    assert phone.inbox == []                                  # SIM data download: never in Messages
    assert bank.verify_entered_otp(9, otp)
    assert len(phone.inbox) == 1 and "Tk 1,250.75" in phone.inbox[0] and otp not in phone.inbox[0]


def test_not_me_reaches_institution(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["I didn't request this"])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="123456", payee="x", reference=77)
    assert {"event": "fraud.reported", "msisdn": MSISDN, "reference": 77} in w.kges.senders[bank.sender_id].webhook


def test_expired_message_not_shown(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Later"])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="123456", payee="x", reference=1, ttl_s=60)
    assert phone.idle_text == "SecureOTP: 1 waiting"
    w.clock.advance(61)
    phone.answers.extend([None])
    phone.open_pending_requests()
    assert "Demo Bank sign-in: expired" in phone.screens[-1]          # says what happened, does not vanish
    assert not any("123 456" in s for s in phone.screens)


def test_256_services_on_one_sim():
    w = build_world()
    insts = []
    for i in range(MAX_SLOTS - 3):
        inst = Institution(f"s{i}", f"Svc {i}", 10_000 + i, clock=w.clock, kges=w.kges)
        w.kges.register_sender(inst.sender_id, inst.display_name, inst.public_key, {inst.service_id})
        w.institutions[inst.sender_id] = inst
        insts.append(inst)
    w.add_sim(MSISDN, "89880100")
    w.register(MSISDN, BANK[0], "A", "ussd", ["<code>", PIN, PIN])
    w.register(MSISDN, WALLET[0], "B", "ussd", ["<code>"])
    w.register(MSISDN, NID[0], "C", "ussd", ["<code>"])
    for inst in insts:
        w.register(MSISDN, inst.sender_id, "x", "ussd", ["<code>"])
    assert len(w.phones[MSISDN].card.records()) == MAX_SLOTS
    extra = Institution("one-too-many", "Extra", 99_999)
    w.kges.register_sender(extra.sender_id, extra.display_name, extra.public_key, {extra.service_id})
    with pytest.raises(KgesError, match="256"):
        w.kges.start_registration(MSISDN, extra.service_id, "y", "ussd")


# ------------------------------------------------------------------ security
def test_replay_is_dropped(w):
    phone, bank = enrolled(w)
    start = len(w.smsc.log)
    phone.answers.extend(["Show code", PIN])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="123456", payee="x", reference=1)
    sms = [t.tpdu for t in w.smsc.log[start:] if t.direction == "MT"]
    n = len(phone.screens)
    for t in sms:
        phone.receive_sms(t)
    assert len(phone.screens) == n and phone.card.debug_log[-1] == "replay: dropped"


def test_tampered_sms_is_dropped(w):
    phone, bank = enrolled(w)
    real = w.smsc.submit_mt

    def tamper(msisdn, tpdus):
        last = bytearray(tpdus[-1])
        last[-1] ^= 0xFF
        real(msisdn, tpdus[:-1] + [bytes(last)])

    w.smsc.submit_mt = tamper
    n = len(phone.screens)
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="123456", payee="x", reference=1)
    assert len(phone.screens) == n and phone.card.debug_log[-1] == "tag invalid: dropped"


def test_wrong_code_at_first_setup_is_refused_by_the_bank(w):
    bank = w.institutions[BANK[0]]
    w.register(MSISDN, BANK[0], "A", "ussd", ["99999999", PIN, PIN], code="12345678")   # wrong code typed
    assert slot(w, bank).status == "failed"
    assert bank.current_keys == {} and "setup proof did not check" in bank.security_log[-1]
    assert w.phones[MSISDN].last_text == screens.t("en", "failed", bank="Demo Bank")


def test_wrong_code_at_activation_fails_slot_proof(w):
    enrolled(w)
    w.register(MSISDN, WALLET[0], "W", "sim_menu", ["00000000"], code="12345678")
    assert slot(w, w.institutions[WALLET[0]]).status == "failed"


def test_platform_cannot_activate_without_institution(w):
    """A compromised KGES with its own key cannot add a service: the SIM checks the signed catalog (D3)."""
    phone, bank = enrolled(w)
    rogue = Institution(WALLET[0], "Demo Wallet", WALLET[2])        # same name, attacker's key
    reg = w.kges.start_registration(MSISDN, WALLET[2], "W", "institution")
    w.kges.senders[WALLET[0]].institution_pub = rogue.public_key     # attacker swaps the key server-side
    phone.answers.extend(["12345678"])
    w.kges.institution_confirm(WALLET[0], reg.reg_id, rogue.sign_activation(w.kges.activation_to_sign(reg.reg_id)))
    assert phone.card.debug_log[-1] == "institution key not in signed catalog: rejected"
    assert len(phone.card.records()) == 1


def test_platform_holds_no_customer_key(w):
    """2.0: signing and receiving keys come from the card secret; the platform HSM keeps only its root key."""
    phone, bank = enrolled(w)
    assert w.hsm.customer_keys_held() == 0
    assert not any(hasattr(w.hsm, a) for a in ("_masters", "_master", "seal_sop", "open_mo"))
    s = slot(w, bank)
    assert s.sign_pub and s.box_pub and not hasattr(s, "activation_code")


def test_platform_cannot_swap_the_first_key(w):
    """Closes the 1.x residual: a platform that replaces the SIM's keys at first setup is caught by the bank,
    because the proof binds both keys and needs the setup code and the bank's key."""
    real = w.kges._on_slot_proof

    def swap(msisdn, slot_, body):
        evil = crypto.pub_bytes(crypto.new_private_key())
        real(msisdn, slot_, evil + evil + body[130:])

    w.kges._on_slot_proof = swap
    bank = w.institutions[BANK[0]]
    w.register(MSISDN, BANK[0], "ACC-1", "ussd", ["<code>", PIN, PIN])
    assert slot(w, bank).status == "failed" and bank.current_keys == {}


def test_sender_cannot_use_another_senders_service(w):
    enrolled(w)
    with pytest.raises(KgesError):
        w.kges.send_otp(WALLET[0], MSISDN, BANK[2], otp="123456", payee="x", reference=1)


def test_pin_lockout(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", "0000", "1111", "2222"])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="123456", payee="x", reference=1)
    assert phone.card.locked and phone.last_text == "SecureOTP locked. Contact your bank."
    assert not any("123 456" in s for s in phone.screens)


def test_sim_swap_cooling_off(w):
    enrolled(w)
    bank = w.institutions[BANK[0]]
    w.add_sim(MSISDN, "8988019999")
    w.register(MSISDN, bank.sender_id, "ACC-1", "institution", ["<code>", "1111", "1111"])
    assert slot(w, bank).status == "cooling"
    assert any(e["event"] == "slot_activated" and e["status"] == "cooling" for e in w.kges.audit)
    assert w.kges.recipients_check(bank.sender_id, MSISDN, bank.service_id)["status"] == "cooling"
    assert bank.current_keys["ACC-1"].limited_until > w.clock.now()   # the bank applies its own extra checks
    w.clock.advance(48 * 3600)
    w.phones[MSISDN].answers.extend(["Later"])
    bank.send_otp(MSISDN, 2)
    assert slot(w, bank).status == "active"
    assert "may ask for extra checks for 48 hours" in " ".join(w.phones[MSISDN].screens)


def test_only_ciphertext_on_the_network(w):
    phone, bank = enrolled(w)
    for ref in range(5):
        otp = bank.new_otp(ref)
        phone.answers.extend(["Later"])
        w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp=otp, payee="Shop", reference=ref)
        assert otp.encode() not in w.smsc.everything_seen()
    assert b"Shop" not in w.smsc.everything_seen()
    for t in w.smsc.log:
        if t.direction == "MT":
            assert tpdu.DeliverTpdu.decode(t.tpdu).pid == 0x7F


def test_audit_chain_detects_edits(w):
    import hashlib, json
    enrolled(w)
    prev = "0" * 64
    for e in w.kges.audit:
        body = {k: v for k, v in e.items() if k != "hash"}
        assert hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest() == e["hash"]
        prev = e["hash"]
