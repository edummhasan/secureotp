"""Registration from the bank's own USSD menu (v0.3, docs/JOURNEYS.md, journey R1).

The customer is already in their bank's USSD menu and already signed in to it with the bank's own
USSD PIN, so the bank knows the verified account. SecureOTP adds one item, "Enable SecureOTP":

  1. choose "Enable SecureOTP"               (one choice)
  2. pick the account if there are several  (masked: "Account ending 4821"); with one account, press 1 to continue
  3. the USSD session ends with the setup code; the SIM (or app) screen opens by itself
  4. the SIM screen names the bank and account and asks for the setup code, then (first time only) a PIN
  5. "Demo Bank is ready" appears only when the bank has confirmed

No phone number, full account number or NID is typed. The USSD menu never asks for the SecureOTP PIN.
A shared SecureOTP short code (*XXX#) works the same way with one extra screen: "Choose your bank".
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import screens

USSD = {
    "en": {
        "menu": "{bank}\n1 Balance\n2 Send money\n3 Mobile recharge\n7 Enable SecureOTP\n0 Exit",
        "pick": "Enable SecureOTP for:\n{items}",
        "item": "{i} Account ending {hint}",
        "confirm": "SecureOTP will show {bank} codes for account ending {hint} privately on this phone.\n1 Continue\n2 Cancel",
        "code": "Your setup code: {code}\nA SecureOTP screen opens now. Enter this code there. It is not your PIN.",
        "already": "SecureOTP is already on for account ending {hint}.",
        "cancelled": "Cancelled. Nothing was changed.",
        "shared": "SecureOTP\nChoose your bank or wallet:\n{items}",
        "bank_signin": "{bank}: enter your {bank} USSD PIN to continue",
    },
    "bn": {
        "menu": "{bank}\n১ ব্যালান্স\n২ টাকা পাঠান\n৩ মোবাইল রিচার্জ\n৭ SecureOTP চালু করুন\n০ বের হন",
        "pick": "SecureOTP চালু করুন:\n{items}",
        "item": "{i} অ্যাকাউন্ট শেষ {hint}",
        "confirm": "{bank}-এর অ্যাকাউন্ট শেষ {hint}-এর কোড এই ফোনে গোপনে দেখাবে SecureOTP।\n১ চালিয়ে যান\n২ বাতিল",
        "code": "আপনার সেটআপ কোড: {code}\nএখনই SecureOTP স্ক্রিন খুলবে। কোডটি সেখানে দিন। এটি আপনার পিন নয়।",
        "already": "অ্যাকাউন্ট শেষ {hint}-এর জন্য SecureOTP আগে থেকেই চালু।",
        "cancelled": "বাতিল করা হয়েছে। কিছু বদলানো হয়নি।",
        "shared": "SecureOTP\nআপনার ব্যাংক বা ওয়ালেট বেছে নিন:\n{items}",
        "bank_signin": "{bank}: চালিয়ে যেতে আপনার {bank} USSD পিন দিন",
    },
}


def _digits(n: str, lang: str) -> str:
    return n.translate(screens.BN_DIGITS) if lang == "bn" else n


@dataclass
class BankUssdMenu:
    """The bank's existing USSD service with the new item. `accounts` are this customer's verified accounts."""
    world: object
    inst_key: str
    accounts: dict[str, list[str]]                 # msisdn -> account refs the bank has verified
    lang: str = "en"
    screens: list[str] = field(default_factory=list)
    skip_menu: bool = False              # True when the shared short code hands over straight to "Enable"

    def _show(self, key: str, **kw) -> None:
        self.screens.append(USSD[self.lang][key].format(**kw))

    def session(self, msisdn: str, choices: list[str], sim_answers_after_code: list[str]) -> str | None:
        """Run one USSD session. `choices` are the keys the customer presses; `sim_answers_after_code`
        are what they then type on the SIM screen ("<code>" stands for the code just shown).
        Returns the account enabled, or None."""
        inst = self.world.institutions[self.inst_key]
        keys = iter(choices)
        if not self.skip_menu:
            self._show("menu", bank=inst.display_name)
            if next(keys, None) != "7":
                return None
        accts = self.accounts[msisdn]
        hint = lambda a: "".join(c for c in a if c.isdigit())[-4:]
        if len(accts) > 1:
            items = "\n".join(USSD[self.lang]["item"].format(i=_digits(str(i + 1), self.lang),
                                                           hint=_digits(hint(a), self.lang))
                              for i, a in enumerate(accts))
            self._show("pick", items=items)        # picking the account is the consent: no extra confirm screen
            pressed = next(keys, None)
            if pressed is None or not pressed.isdigit() or not 1 <= int(pressed) <= len(accts):
                self._show("cancelled")
                return None
            account = accts[int(pressed) - 1]
        else:
            account = accts[0]
            self._show("confirm", bank=inst.display_name, hint=_digits(hint(account), self.lang))
            if next(keys, None) != "1":
                self._show("cancelled")
                return None
        code = inst.new_activation_code(digits=6)          # shorter: it is read and typed within seconds
        self._show("code", code=screens.group_code(code))
        # The USSD session ends here; the SIM / app prompt opens by itself.
        self.world.register(msisdn, self.inst_key, account, "bank_ussd",
                            [code if a == "<code>" else a for a in sim_answers_after_code], code=code,
                            hint=hint(account))
        return account


@dataclass
class SharedUssdMenu:
    """A shared SecureOTP short code (*XXX#) for customers who are not in a bank menu. One extra screen picks
    the bank; the bank's own USSD service then signs the customer in with its usual USSD PIN (that PIN is the
    bank's, checked by the bank, never SecureOTP's) and continues exactly as "Enable SecureOTP"."""
    world: object
    accounts: dict[str, dict[str, list[str]]]       # inst_key -> msisdn -> verified accounts
    lang: str = "en"
    screens: list[str] = field(default_factory=list)

    def session(self, msisdn: str, choices: list[str], sim_answers_after_code: list[str]) -> str | None:
        keys = iter(choices)
        banks = list(self.accounts)
        items = "\n".join(f"{_digits(str(i + 1), self.lang)} {self.world.institutions[k].display_name}"
                          for i, k in enumerate(banks))
        self.screens.append(USSD[self.lang]["shared"].format(items=items))
        pressed = next(keys, None)
        if pressed is None or not pressed.isdigit() or not 1 <= int(pressed) <= len(banks):
            return None
        key = banks[int(pressed) - 1]
        bank = self.world.institutions[key].display_name
        self.screens.append(USSD[self.lang]["bank_signin"].format(bank=bank))
        if next(keys, None) is None:                 # the bank's own USSD PIN, checked by the bank
            return None
        menu = BankUssdMenu(self.world, key, self.accounts[key], self.lang, skip_menu=True)
        account = menu.session(msisdn, list(keys), sim_answers_after_code)
        self.screens.extend(menu.screens)
        return account
