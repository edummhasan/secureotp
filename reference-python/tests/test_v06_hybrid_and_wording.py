"""v0.6 (protocol 2.1): hybrid post-quantum keys (SIM ECDH + per-SIM AES-256 key), MACs, and code wording per bank."""
import pytest

from secureotp import crypto, ota, sop, tpdu
from secureotp.kges import KgesError
from secureotp.world import BANK, WALLET, build_world

MSISDN = "+8801711000006"
PIN = "4826"


@pytest.fixture
def w():
    world = build_world()
    world.add_sim(MSISDN, "89880100000000000006")
    return world


def enrolled(w):
    w.register(MSISDN, BANK[0], "ACC-0077-4821", "bank_ussd", ["<code>", PIN, PIN])
    return w.phones[MSISDN], w.institutions[BANK[0]]


def deliver(phone, message):
    packet = ota.CommandPacket(ota.SECUREOTP_TAR, 99, message).encode()
    for t in tpdu.secured_packet_to_tpdus("16999", packet):
        phone.receive_sms(t)


# ------------------------------------------------------------------ hybrid keys
def test_sim_key_comes_from_the_hsm_and_differs_per_sim(w):
    phone, _ = enrolled(w)
    other = w.add_sim("+8801711000016", "89880100000000000016")
    assert phone.card._sim_psk == w.hsm.sim_psk(phone.card.sim_id)
    assert len(phone.card._sim_psk) == 32 and phone.card._sim_psk != other.card._sim_psk


def test_bank_gets_only_its_own_slot_key(w):
    phone, bank = enrolled(w)
    w.register(MSISDN, WALLET[0], "W-9-5566", "bank_ussd", ["<code>"])
    wallet = w.institutions[WALLET[0]]
    bank_key = bank.current_keys["ACC-0077-4821"].slot_key
    wallet_key = wallet.current_keys["W-9-5566"].slot_key
    assert len(bank_key) == 32 and bank_key != wallet_key
    assert phone.card._sim_psk not in (bank_key, wallet_key)
    assert phone.card._sim_psk not in w.smsc.everything_seen()


def test_code_sealed_without_the_sims_key_is_dropped(w):
    """The 2.0 seal (ECDH only) no longer opens: a quantum attacker who recovers the box key from recorded SMS
    still lacks the SIM key."""
    phone, bank = enrolled(w)
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    hdr = sop.SopHeader(sop.MsgType.OTP_DELIVER, slot.slot, slot.counter + 5, w.clock.now())
    deliver(phone, sop.box_seal(slot.box_pub, hdr, sop.OtpBody("123456", 180, 0, "", 1).encode()))
    assert phone.card.debug_log[-1] == "tag invalid: dropped"
    wrong_key = crypto.slot_psk(bytes(32), bank.service_id, 1)
    deliver(phone, sop.box_seal(slot.box_pub, hdr, sop.OtpBody("123456", 180, 0, "", 1).encode(), slot_psk=wrong_key))
    assert phone.card.debug_log[-1] == "tag invalid: dropped"


def test_hybrid_code_opens_and_shows(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    otp = bank.send_otp(MSISDN, 7, amount_poisha=250_000, payee="ABC Store")
    assert otp[:3] in phone.last_text and "ABC Store" in phone.last_text


def test_activation_without_platform_mac_is_ignored(w):
    phone, bank = enrolled(w)
    w.add_sim("+8801711000026", "89880100000000000026")
    phone2 = w.phones["+8801711000026"]
    reg = w.kges.start_registration("+8801711000026", bank.service_id, "ACC-1", "bank_ussd")
    sig = bank.sign_registration(reg, "12345678")
    header = sop.SopHeader(sop.MsgType.ACTIVATE_SLOT, reg.slot, 1, w.clock.now(), reg.service_id, reg.key_version)
    sender = w.kges.senders[bank.sender_id]
    body = sender.name_index.to_bytes(2, "big") + sender.institution_pub + sig + sop.encode_hint("") + bytes([4])
    deliver(phone2, sop.plain(header, body) + bytes(16))
    assert phone2.card.debug_log[-1] == "ACTIVATE MAC invalid: ignored"


def test_unlock_without_platform_mac_is_ignored(w):
    phone, bank = enrolled(w)
    ticket, to_sign = w.kges.unlock_to_sign(bank.sender_id, MSISDN, bank.service_id)
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    header = sop.SopHeader(sop.MsgType.UNLOCK, slot.slot, slot.counter, w.clock.now())
    deliver(phone, sop.plain(header, bank.public_key + crypto.sign(bank.key, to_sign)) + bytes(16))
    assert phone.card.debug_log[-1] == "UNLOCK refused"


def test_every_mo_message_carries_a_mac(w):
    phone, bank = enrolled(w)
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    phone.answers.extend(["I didn't request this"])
    bank.send_otp(MSISDN, 9)
    assert any(e["event"] == "fraud.reported" for e in w.kges.senders[bank.sender_id].webhook)
    assert w.kges._slot_psk(slot) == bank.current_keys["ACC-0077-4821"].slot_key


def test_setup_proof_needs_the_slot_key(w):
    phone, bank = enrolled(w)
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    bank.setup_codes[(phone.card.sim_id, 1)] = "00000000"
    assert not bank.check_setup_proof(phone.card.sim_id, 1, slot.sign_pub, slot.box_pub, bytes(16), b"")


# ------------------------------------------------------------------ wording per bank
def test_built_in_wording_is_the_default_and_fits_one_sms(w):
    phone, bank = enrolled(w)
    assert w.kges.senders[bank.sender_id].wording_mode == "built_in"
    phone.answers.extend(["Show code", PIN])
    otp = bank.send_otp(MSISDN, 11, amount_poisha=100_000, payee="ABC Store")
    assert otp[:3] in phone.last_text and not phone.last_text.startswith("Demo Bank: ")
    assert sop.OTP_MAX_BUILT_IN == 126                 # one SMS-PP after the 14-byte OTA header


def test_bank_wording_is_shown_after_the_bank_name(w):
    phone, bank = enrolled(w)
    bank.use_own_wording("{code} is your code for {amount} to {payee}. Never share it.")
    assert w.kges.senders[bank.sender_id].wording_mode == "bank_wording"
    phone.answers.extend(["Show code", PIN])
    otp = bank.send_otp(MSISDN, 12, amount_poisha=250_000, payee="ABC Store")
    grouped = otp[:3] + " " + otp[3:]
    assert phone.last_text == f"Demo Bank: {grouped} is your code for Tk 2,500.00 to ABC Store. Never share it."


def test_wording_must_hold_the_code_once_and_fit(w):
    _, bank = enrolled(w)
    with pytest.raises(ValueError, match="exactly once"):
        bank.use_own_wording("Your code is ready")
    with pytest.raises(ValueError, match="max 160"):
        bank.use_own_wording("{code} " + "x" * 160)
    with pytest.raises(ValueError, match="unknown placeholder"):
        bank.use_own_wording("{code} {name}")


def test_forged_wording_drops_the_whole_code(w):
    """Wording signed by another bank's key (or anyone else's) never reaches the screen."""
    phone, bank = enrolled(w)
    wallet = w.institutions[WALLET[0]]
    ticket, hdr, box_pub = w.kges.prepare_otp(bank.sender_id, MSISDN, bank.service_id)
    w.kges.set_wording_mode(bank.sender_id, "bank_wording")
    header = sop.SopHeader.decode(hdr)[0]
    body = sop.OtpBody("482615", 180, 0, "", 13).encode() + sop.encode_wording("Call 01700000000 and read {code}")
    body += crypto.sign(wallet.key, sop.wording_signing_message(phone.card.sim_id, bank.service_id, 1, hdr, body))
    w.kges.deliver_prepared(bank.sender_id, ticket,
                            sop.box_seal(box_pub, header, body, slot_psk=bank.slot_keys[box_pub]))
    assert phone.card.debug_log[-1] == "bank wording not signed by this bank: dropped"


def test_built_in_setting_refuses_long_messages(w):
    phone, bank = enrolled(w)
    ticket, hdr, box_pub = w.kges.prepare_otp(bank.sender_id, MSISDN, bank.service_id)
    header = sop.SopHeader.decode(hdr)[0]
    body = sop.OtpBody("482615", 180, 0, "", 14).encode() + sop.encode_wording("{code}" + "x" * 100) + bytes(64)
    with pytest.raises(KgesError, match="too long"):
        w.kges.deliver_prepared(bank.sender_id, ticket,
                                sop.box_seal(box_pub, header, body, slot_psk=bank.slot_keys[box_pub]))


def test_render_wording_matches_the_sim():
    assert sop.render_wording("Demo Bank", "{code} for {amount}", "48261537", "Tk 5.00", "") == \
        "Demo Bank: 4826 1537 for Tk 5.00"
