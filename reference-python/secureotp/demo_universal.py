"""SIM-only demo (v0.5.1): every phone that takes a SIM, one platform, keys on the SIM only.

Run from the repository root:   python -m secureotp.demo_universal
"""
from __future__ import annotations

from .world import BANK, build_world

PIN = "4826"


def step(n: int, title: str) -> None:
    print(f"\n[{n}] {title}")


def main() -> None:
    w = build_world()
    bank = w.institutions[BANK[0]]

    def send(msisdn, ref, device):
        device.answers.extend(["Show code", PIN])
        return bank.send_otp(msisdn, ref, amount_poisha=250_000, payee="ABC Store")

    step(1, "Rahima: feature phone, SecureOTP applet on her SIM")
    rahima = w.add_sim("+8801711000011", "89880100000000000011", verbose=True)
    w.register("+8801711000011", bank.sender_id, "R-1-3301", "bank_ussd", ["<code>", PIN, PIN])
    send("+8801711000011", 1, rahima)

    step(2, "Karim: smartphone, same SIM applet and same screens (SIM Toolkit)")
    karim = w.add_sim("+8801711000012", "89880100000000000012", verbose=True)
    w.register("+8801711000012", bank.sender_id, "K-1-4402", "branch", ["<code>", PIN, PIN])
    send("+8801711000012", 2, karim)

    step(3, "Tanvir moves his bank to a new SIM and number; the old SIM approves the move")
    tanvir_old = w.add_sim("+8801711000014", "89880100000000000014", verbose=True)
    w.register("+8801711000014", bank.sender_id, "T-1-6604", "bank_ussd", ["<code>", PIN, PIN])
    tanvir_new = w.add_sim("+8801811000014", "89880100000000000114", verbose=True)
    tanvir_old.answers.extend(["Approve move", PIN])
    w.register("+8801811000014", bank.sender_id, "T-1-6604", "bank_ussd", ["<code>", PIN, PIN], device=tanvir_new)
    send("+8801811000014", 3, tanvir_new)

    step(4, "Fraud: someone with their own SIM tries to take over Rahima's bank")
    thief = w.add_sim("+8801911000666", "89880100000000000666", verbose=True)
    rahima.answers.extend(["I didn't request this"])
    w.register("+8801911000666", bank.sender_id, "R-1-3301", "institution", ["<code>", "1111", "1111"], device=thief)
    print("    thief's slot:", w.kges.slots[(thief.endpoint_id, bank.service_id)].status,
          "| bank's trusted key for Rahima is still her SIM:",
          bank.current_keys["R-1-3301"].endpoint_id == rahima.endpoint_id)

    step(5, "SIM swap at the operator: the old SIM is gone, so 48 hours of the bank's own extra checks")
    w.add_sim("+8801711000012", "89880199999999999912", verbose=True)
    w.register("+8801711000012", bank.sender_id, "K-1-4402", "institution", ["<code>", PIN, PIN])
    print("    status:", w.kges.recipients_check(bank.sender_id, "+8801711000012", bank.service_id)["status"])

    step(6, "Bangla screens on a feature phone (same flow, same protocol)")
    rahima.card.set_language("bn")
    rahima.answers.extend(["কোড দেখুন", PIN])
    bank.send_otp("+8801711000011", 6, amount_poisha=125_075, payee="ABC Store")

    step(7, "What the network saw")
    otps = [i.otp for i in bank.issued_otps.values()]
    print(f"    SMS centre: {len(w.smsc.log)} SMS, OTPs visible: "
          f"{[o for o in otps if o.encode() in w.smsc.everything_seen()] or 'none'}")
    print(f"    Customer keys held by the platform HSM: {w.hsm.customer_keys_held()}")


if __name__ == "__main__":
    main()
