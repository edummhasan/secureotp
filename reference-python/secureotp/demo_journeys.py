"""Every registration route and every way of seeing a code, screen by screen (v0.4).

Run from the repository root:   python -m secureotp.demo_journeys
"""
from __future__ import annotations

from .ussd import BankUssdMenu, SharedUssdMenu
from .world import BANK, NID, WALLET, build_world

PIN = "4826"


def step(title: str) -> None:
    print(f"\n== {title}")


def show(lines) -> None:
    for line in lines:
        print("      " + line.replace("\n", " | "))


def main() -> None:
    w = build_world()
    bank, wallet, nid = (w.institutions[k[0]] for k in (BANK, WALLET, NID))

    print("REGISTRATION: one choice to start, then the same private setup screen")

    step("R1  Bank's own USSD menu: Enable SecureOTP (feature phone)")
    a = w.add_sim("+8801711000101", "8988-0101")
    menu = BankUssdMenu(w, bank.sender_id, {"+8801711000101": ["SAV-1-4821", "CUR-2-0193"]})
    menu.session("+8801711000101", ["7", "1"], ["<code>", PIN, PIN])
    show("USSD  " + x for x in menu.screens)
    show("SIM   " + x for x in a.screens)

    step("R2  Shared SecureOTP short code: choose the bank, then the bank's own USSD")
    b = w.add_sim("+8801711000102", "8988-0102")
    shared = SharedUssdMenu(w, {bank.sender_id: {"+8801711000102": ["SAV-7-1188"]},
                                wallet.sender_id: {"+8801711000102": ["W-7-2299"]}})
    shared.session("+8801711000102", ["1", "<bank USSD PIN>", "1"], ["<code>", PIN, PIN])
    show("USSD  " + x for x in shared.screens)
    show("SIM   " + x for x in b.screens)

    step("R3  Branch, agent, ATM slip or letter: the code is given in person; straight to the SIM screen")
    c = w.add_sim("+8801711000103", "8988-0103")
    w.register("+8801711000103", bank.sender_id, "SAV-9-3344", "branch", ["<code>", PIN, PIN])
    show("SIM   " + x for x in c.screens)

    step("R5  SIM menu: SecureOTP > Add a bank or service (no USSD needed)")
    wallet.kyc_accounts["+8801711000101"] = ["W-5-7788"]
    a.screens.clear()
    a.answers.extend([1, "Demo Wallet", "<code>"])
    a.open_secureotp_menu()
    w.flush_webhooks()
    show("SIM   " + x for x in a.screens)

    step("R6  SMS keyword: text SECUREOTP NIDSERVICETEST to 16999")
    nid.kyc_accounts["+8801711000101"] = ["NID-1990-6677"]
    a.screens.clear()
    a.answers.extend(["<code>"])
    a.send_text("16999", "SECUREOTP NIDSERVICETEST")
    w.flush_webhooks()
    show("SIM   " + x for x in a.screens)

    print("\nSEEING A CODE: the customer chooses under SecureOTP > Settings")

    def code_for(phone, msisdn, ref, amount=0, payee=""):
        phone.screens.clear()
        w.kges.send_otp(bank.sender_id, msisdn, bank.service_id, otp="482615", amount_poisha=amount,
                        payee=payee, reference=ref)
        show("SIM   " + x for x in phone.screens)

    step("D1  Ask first (default): discreet alert, one choice, one PIN")
    a.answers.extend(["Show code", PIN])
    code_for(a, "+8801711000101", 1)

    step("D2  Straight to the PIN screen: one PIN, nothing else")
    a.answers.extend([PIN, "How requests appear", "Go straight to the PIN screen"])
    a.open_settings()
    a.answers.extend([PIN])
    code_for(a, "+8801711000101", 2)

    step("D3  Details on the alert (bank, amount, payee)")
    a.answers.extend([PIN, "How requests appear", "Show bank, amount and payee on the alert"])
    a.open_settings()
    a.answers.extend(["Show code", PIN])
    code_for(a, "+8801711000101", 3, 125_075, "ABC Store")

    step("D4  Silently: no pop-up, the request waits in Pending requests")
    a.answers.extend([PIN, "How requests appear", "Silently, in Pending requests only"])
    a.open_settings()
    code_for(a, "+8801711000101", 4)
    a.answers.extend([0, "Show code", PIN])
    a.open_pending_requests()
    show("SIM   " + x for x in a.screens[-3:])

    step("C1  Code clears itself after 30 seconds, written without the space")
    c.answers.extend([PIN, "How long codes stay on screen", "30 seconds"])
    c.open_settings()
    c.answers.extend([PIN, "Code format", "482615"])
    c.open_settings()
    c.answers.extend(["Show code", PIN])
    code_for(c, "+8801711000103", 6)

    step("L1  Bangla, chosen in Settings")
    b.answers.extend([PIN, "Language / ভাষা", "বাংলা"])
    b.open_settings()
    b.answers.extend(["কোড দেখুন", PIN])
    code_for(b, "+8801711000102", 7)

    step("K1  Codes are wiped from the SIM 5 minutes after they arrive; 10 minutes if the customer chooses")
    print("    codes on the card:", len(b.card.pending_requests(b)))
    w.clock.advance(5 * 60)
    print("    5 minutes later:", len(b.card.pending_requests(b)))
    c.answers.extend([PIN, "When codes are deleted from the SIM", "10 minutes after they arrive"])
    c.open_settings()
    print("    customer C now keeps codes for", c.card.settings.keep_minutes, "minutes")


if __name__ == "__main__":
    main()
