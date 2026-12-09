"""SIM-only endpoints (v0.5.1): moving a bank to a new SIM, fraud blocked by the real SIM, SIM swap, eSIM ids.
The phone-app endpoint was withdrawn: keys live on the SIM only."""
import os

import secureotp
from secureotp.world import BANK, WALLET, build_world, sim_id_from_iccid

MSISDN = "+8801711000002"
NEW_MSISDN = "+8801811000002"          # the customer's new SIM and number (the old SIM still works)
PIN = "4826"


def bank_of(w):
    return w.institutions[BANK[0]]


def sim_user_with_bank(w):
    sim_phone = w.add_sim(MSISDN, "89880100000000000001")
    w.register(MSISDN, BANK[0], "ACC-1", "ussd", ["<code>", PIN, PIN])
    return sim_phone


def test_no_app_endpoint_in_the_platform():
    w = build_world()
    assert not hasattr(w, "add_app") and not hasattr(w.kges, "register_app")
    assert not os.path.exists(os.path.join(os.path.dirname(secureotp.__file__), "app_endpoint.py"))


def test_move_to_a_new_sim_with_handover():
    w = build_world()
    old = sim_user_with_bank(w)
    bank = bank_of(w)
    new = w.add_sim(NEW_MSISDN, "89880100000000000099")
    old.answers.extend(["Approve move", PIN])                         # the old SIM is asked first
    w.register(NEW_MSISDN, bank.sender_id, "ACC-1", "sim_menu", ["<code>", "1357", "1357"], device=new)
    assert "move SecureOTP to a new SIM?" in " ".join(old.screens)
    slot = w.kges._active_slot(NEW_MSISDN, bank.service_id)
    assert slot.sim_id == new.endpoint_id and slot.status == "active"     # no cooling-off needed
    assert w.kges.slots[(old.endpoint_id, bank.service_id)].status == "moved"
    assert bank.current_keys["ACC-1"].endpoint_id == new.endpoint_id
    new.answers.extend(["Show code", "1357"])
    w.kges.send_otp(bank.sender_id, NEW_MSISDN, bank.service_id, otp="246810", payee="x", reference=2)
    assert "246 810" in new.screens[-1]
    assert not any("246 810" in s for s in old.screens)


def test_fraudster_sim_blocked_by_not_me_on_real_sim():
    w = build_world()
    real = sim_user_with_bank(w)
    bank = bank_of(w)
    thief = w.add_sim("+8801911000666", "89880100000000000666")
    real.answers.extend(["I didn't request this"])
    w.register("+8801911000666", bank.sender_id, "ACC-1", "institution", ["<code>", "1111", "1111"], device=thief)
    assert w.kges.slots[(thief.endpoint_id, bank.service_id)].status == "blocked"
    assert any(e["event"] == "handover_not_me" for e in w.kges.audit)
    assert bank.current_keys["ACC-1"].endpoint_id == real.endpoint_id
    real.answers.extend(["Later"])
    w.kges.send_otp(bank.sender_id, MSISDN, bank.service_id, otp="135790", payee="x", reference=3)
    assert w.kges._active_slot(MSISDN, bank.service_id).sim_id == real.endpoint_id


def test_sim_swap_has_no_handover_and_cools_off():
    w = build_world()
    sim_user_with_bank(w)
    bank = bank_of(w)
    w.add_sim(MSISDN, "89880199999999999999")                   # operator disables the old SIM
    w.register(MSISDN, bank.sender_id, "ACC-1", "institution", ["<code>", "1111", "1111"])
    assert w.kges._active_slot(MSISDN, bank.service_id).status == "cooling"
    assert not w.kges.handovers


def test_two_banks_on_one_sim():
    w = build_world()
    w.add_sim(MSISDN, "89880100000000000001")
    w.register(MSISDN, WALLET[0], "W-1", "ussd", ["<code>", PIN, PIN])
    w.register(MSISDN, BANK[0], "ACC-1", "institution", ["<code>"])
    assert w.kges.recipients_check(WALLET[0], MSISDN, WALLET[2])["channel"] == "sim"
    assert w.kges.recipients_check(BANK[0], MSISDN, BANK[2])["channel"] == "sim"


def test_esim_id_includes_eid():
    assert sim_id_from_iccid("8988011", "EID-A") != sim_id_from_iccid("8988011", "EID-B")
    assert sim_id_from_iccid("8988011") != sim_id_from_iccid("8988011", "EID-A")
