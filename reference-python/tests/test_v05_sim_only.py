"""v0.5 (protocol 2.0): keys on the SIM only, OTP only, one PIN for every code, codes wiped after 5 or 10 min."""
import pytest

from secureotp import crypto, sop
from secureotp.kges import KgesError
from secureotp.world import BANK, WALLET, build_world

MSISDN = "+8801711000005"
PIN = "4826"


@pytest.fixture
def w():
    world = build_world()
    world.add_sim(MSISDN, "89880100000000000005")
    return world


def enrolled(w):
    w.register(MSISDN, BANK[0], "ACC-0077-4821", "bank_ussd", ["<code>", PIN, PIN])
    return w.phones[MSISDN], w.institutions[BANK[0]]


# ------------------------------------------------------------------ keys on the SIM only
def test_public_keys_only_leave_the_card(w):
    phone, bank = enrolled(w)
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    card = phone.card
    assert slot.sign_pub == card._slot_sign_public(bank.service_id, 1)
    assert slot.box_pub == card._slot_box_public(bank.service_id, 1)
    seen = w.smsc.everything_seen()
    assert card._card_secret not in seen and card._storage_key not in seen


def test_one_pin_for_every_bank(w):
    phone, bank = enrolled(w)
    w.register(MSISDN, WALLET[0], "W-9-5566", "bank_ussd", ["<code>"])        # no new PIN asked
    wallet = w.institutions[WALLET[0]]
    phone.answers.extend(["Show code", PIN])
    otp = wallet.send_otp(MSISDN, 1)
    assert otp[:3] in phone.last_text


def test_old_protocol_messages_are_ignored(w):
    phone, bank = enrolled(w)
    from secureotp import ota, tpdu
    legacy = sop.seal(bytes(16), sop.SopHeader(sop.MsgType.OTP_DELIVER, 0, 999, 0, version=sop.VERSION),
                      sop.OtpBody("123456", 60, 0, "x", 1).encode())
    packet = ota.CommandPacket(ota.SECUREOTP_TAR, 1, legacy).encode()
    for t in tpdu.secured_packet_to_tpdus("16999", packet):
        phone.receive_sms(t)
    assert phone.card.debug_log[-1] == "protocol 1.x message: ignored"


def test_setup_proof_cannot_be_checked_without_bank_key(w):
    """Even with the right setup code, a different institution key does not verify the proof."""
    phone, bank = enrolled(w)
    other = w.institutions[WALLET[0]]
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    other.setup_codes[(phone.card.sim_id, 1)] = "00000000"
    assert not other.check_setup_proof(phone.card.sim_id, 1, slot.sign_pub, slot.box_pub, bytes(16))


# ------------------------------------------------------------------ OTP only, end to end
def test_end_to_end_ticket_must_use_reserved_header(w):
    phone, bank = enrolled(w)
    ticket, hdr, box_pub = w.kges.prepare_otp(bank.sender_id, MSISDN, bank.service_id)
    wrong = sop.SopHeader(sop.MsgType.OTP_DELIVER, 0, 1, 0)                  # old counter: a replay attempt
    with pytest.raises(KgesError, match="reserved header"):
        w.kges.deliver_prepared(bank.sender_id, ticket, sop.box_seal(box_pub, wrong, b"x"))


def test_forged_not_me_report_is_refused(w):
    phone, bank = enrolled(w)
    hdr = sop.SopHeader(sop.MsgType.FRAUD_REPORT, 0, 5, 0).encode()
    from secureotp import tpdu
    forged = hdr + bytes([1, 0, 0, 0, 9]) + bytes(64)
    w.kges.on_mo(MSISDN, tpdu.submit_tpdus("16999", forged + bytes(16)))
    assert w.kges.audit[-1]["event"] == "mo_rejected_bad_mac"           # 2.1: no SIM key, no MAC
    # Even with a valid MAC (an insider holding the SIM key), the slot signature is still required.
    slot = w.kges.slots[(phone.card.sim_id, bank.service_id)]
    w.kges.on_mo(MSISDN, tpdu.submit_tpdus("16999", sop.with_mac(w.kges._slot_psk(slot), phone.card.sim_id, forged)))
    assert not any(e["event"] == "fraud.reported" for e in w.kges.senders[bank.sender_id].webhook)
    assert w.kges.audit[-1]["event"] == "mo_rejected_bad_signature"


def test_no_payment_approval_in_the_protocol(w):
    assert not hasattr(w.kges, "send_approval") and not hasattr(w.institutions[BANK[0]], "request_approval")
    phone, _ = enrolled(w)
    assert not hasattr(phone.card, "_answer_approval")


def test_sealed_otp_fits_two_sms_at_most(w):
    phone, bank = enrolled(w)
    start = len(w.smsc.log)
    phone.answers.extend(["Later"])
    bank.send_otp(MSISDN, 1, amount_poisha=125_075, payee="ABC Store Dhanmondi")
    assert len([t for t in w.smsc.log[start:] if t.direction == "MT"]) <= 2


# ------------------------------------------------------------------ codes wiped from the SIM
def test_code_is_wiped_five_minutes_after_arrival(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", PIN])
    bank.send_otp(MSISDN, 1, ttl_s=600)
    assert len(phone.card.pending_requests(phone)) == 1
    w.clock.advance(5 * 60)
    assert phone.card.pending_requests(phone) == []
    phone.answers.extend([None])
    phone.open_pending_requests()
    assert phone.last_text == "No requests."


def test_unread_code_is_wiped_too(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Later"])
    bank.send_otp(MSISDN, 2)
    assert phone.idle_text == "SecureOTP: 1 waiting"
    w.clock.advance(5 * 60)
    phone.answers.extend([None])
    phone.open_pending_requests()
    assert phone.card.pending_requests(phone) == [] and phone.idle_text is None


def test_customer_can_keep_codes_for_ten_minutes(w):
    phone, bank = enrolled(w)
    phone.answers.extend([PIN, "When codes are deleted from the SIM", "10 minutes after they arrive"])
    phone.open_settings()
    assert phone.card.settings.keep_minutes == 10
    phone.answers.extend(["Later"])
    bank.send_otp(MSISDN, 3)
    w.clock.advance(9 * 60)
    assert len(phone.card.pending_requests(phone)) == 1
    w.clock.advance(60)
    assert phone.card.pending_requests(phone) == []


# ------------------------------------------------------------------ PIN locked: bank-signed unlock
def test_locked_pin_reset_only_with_bank_signature(w):
    phone, bank = enrolled(w)
    phone.answers.extend(["Show code", "0000", "1111", "2222"])
    bank.send_otp(MSISDN, 1)
    assert phone.card.locked
    phone.answers.extend(["9753", "9753"])
    bank.unlock_pin_after_check(MSISDN)                      # after the bank re-verified the customer in person
    assert not phone.card.locked and phone.last_text == "PIN changed."
    phone.answers.extend(["Show code", "9753"])
    otp = bank.send_otp(MSISDN, 2)
    assert otp[:3] in phone.last_text


def test_unlock_from_a_bank_not_on_the_card_is_refused(w):
    phone, bank = enrolled(w)
    wallet = w.institutions[WALLET[0]]
    with pytest.raises(KgesError):
        wallet.unlock_pin_after_check(MSISDN)                # wallet has no slot on this card
    ticket, to_sign = w.kges.unlock_to_sign(bank.sender_id, MSISDN, bank.service_id)
    w.kges.send_unlock(bank.sender_id, ticket, crypto.sign(wallet.key, to_sign))   # wrong key
    assert phone.card.debug_log[-1] == "UNLOCK signature invalid"
