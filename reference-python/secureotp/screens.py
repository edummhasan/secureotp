"""Screen text for the SIM applet and the phone apps, in English and Bangla (v0.3).

One table drives both endpoints so the SIM and the app always say the same thing.
Rules the wording follows (docs/JOURNEYS.md):
- show the exact amount, poisha included, before any PIN is asked;
- say "ready" or "moved" only after the bank has confirmed it (payments are confirmed by the bank itself);
- "I didn't request this" never needs a PIN;
- the setup code and the SecureOTP PIN are never asked on the same screen, and each prompt says which one it wants.

Bangla text is UCS2 on the SIM, which halves what fits on a screen (design doc U1). Codes stay in Latin
digits in both languages because bank and app screens expect them.
"""
from __future__ import annotations

BN_DIGITS = str.maketrans("0123456789", "০১২৩৪৫৬৭৮৯")


def format_amount(poisha: int, lang: str = "en") -> str:
    """Exact amount, never truncated: 125_75 -> 'Tk 125.75'; 1_250_75 -> 'Tk 1,250.75'."""
    taka, p = divmod(poisha, 100)
    text = f"{taka:,}.{p:02d}"
    if lang == "bn":
        return f"{text.translate(BN_DIGITS)} টাকা"
    return f"Tk {text}"


def group_code(code: str) -> str:
    """'482615' -> '482 615', easier to read and type back."""
    if len(code) == 6:
        return f"{code[:3]} {code[3:]}"
    if len(code) == 8:
        return f"{code[:4]} {code[4:]}"
    return code


def number(n: int, lang: str) -> str:
    return str(n).translate(BN_DIGITS) if lang == "bn" else str(n)


STRINGS: dict[str, dict[str, str]] = {
    "en": {
        # setup
        "acct": " account ending {hint}",
        "setup_code": "Set up SecureOTP for {bank}{acct}. Enter the setup code from {bank}. It is not your PIN.",
        "add_code": "Add {bank}{acct} to SecureOTP. Enter the setup code from {bank}.",
        "choose_pin": "Choose a 4-6 digit SecureOTP PIN. Keep it secret.",
        "pin_again": "Enter the same PIN again",
        "pin_mismatch": "The PINs did not match. Nothing was set up. Start again from {bank}.",
        "setup_sent": "Setup sent. Waiting for {bank} to confirm. You can close this screen.",
        "ready": "{bank} is ready. Codes from {bank} will now come here.",
        "ready_cooling": "{bank} is ready. Because your SIM or phone changed, {bank} may ask for extra checks for 48 hours.",
        "wait_old": "Approve this change on your old phone. If you no longer have it, contact {bank}.",
        "blocked": "{bank} was not added to this phone. If this was you, contact {bank}.",
        "failed": "The setup code did not match. Nothing was added. Ask {bank} for a new code.",
        "moved": "{bank} has moved to your new phone. This phone no longer gets {bank} codes.",
        "removed": "{bank} was removed from SecureOTP.",
        # move (old phone)
        "move_q": "{bank}: move SecureOTP to {label}?",
        "approve_move": "Approve move",
        "pin_move": "Approve moving {bank} to {label}. Enter your SecureOTP PIN.",
        "move_sent": "Approved. Waiting for {bank} to confirm the move.",
        "move_blocked": "Blocked. {bank} has been told this was not you.",
        # arrival (discreet: no code, amount or payee before the customer opens it)
        "notify_signin": "SecureOTP: {bank} request",
        "notify_payment": "SecureOTP: {bank} payment code",
        "show_code": "Show code",
        "later": "Later",
        "not_me": "I didn't request this",
        # show OTP: one screen explains the request and takes the PIN
        "pin_signin": "{bank} sign-in. Enter your SecureOTP PIN to see your code.",
        "pin_otp_payment": "{bank}: pay {amount} to {payee}. Enter your SecureOTP PIN to see your code.",
        "code": "{code}\nEnter this code on the {bank} screen. Never tell anyone this code.",
        "code_payment": "{code}\nFor {amount} to {payee} at {bank}. Never tell anyone this code.",
        # approval
        "expired_code": "This code request expired. Ask {bank} for a new code.",
        "reported": "Reported to {bank}. Do not share any code.",
        # pending
        "pending_title": "SecureOTP: pending requests",
        "no_pending": "No requests.",
        "idle": "SecureOTP: {n} waiting",
        "st_new": "waiting for you",
        "st_expired": "expired",
        "st_reported": "reported",
        "st_shown": "code shown",
        "kind_signin": "sign-in",
        "kind_payment": "payment",
        # v0.4: add a bank from the SIM menu / app, handoff from the bank app
        "add_bank": "Add a bank or service",
        "choose_bank": "Choose your bank or service",
        "request_sent": "Request sent to {bank}. {bank} will give you a setup code in its app, by a call to your registered number, or at a branch.",
        "handoff_q": "Set up SecureOTP for {bank}{acct}?",
        "continue": "Continue",
        "cancel": "Cancel",
        # v0.4: settings
        "settings": "Settings",
        "pending_menu": "Pending requests",
        "main_title": "SecureOTP",
        "settings_title": "SecureOTP settings",
        "set_alert": "How requests appear",
        "set_clear": "How long codes stay on screen",
        "set_keep": "When codes are deleted from the SIM",
        "unlock_new_pin": "{bank} has checked it's you. Choose a new 4-6 digit SecureOTP PIN.",
        "kp_5": "5 minutes after they arrive",
        "kp_10": "10 minutes after they arrive",
        "set_format": "Code format",
        "set_lang": "Language / ভাষা",
        "change_pin": "Change PIN",
        "al_ask": "Ask first (recommended)",
        "al_direct": "Go straight to the PIN screen",
        "al_details": "Show bank, amount and payee on the alert",
        "al_silent": "Silently, in Pending requests only",
        "cl_close": "Until I close it",
        "cl_30": "30 seconds",
        "cl_60": "60 seconds",
        "fmt_group": "482 615 (in two groups)",
        "fmt_plain": "482615",
        "pin_settings": "Enter your SecureOTP PIN to change settings.",
        "saved": "Saved.",
        "new_pin": "Choose a new 4-6 digit SecureOTP PIN.",
        "pin_changed": "PIN changed.",
        "notify_details_signin": "SecureOTP: {bank} sign-in code",
        "notify_details_payment": "SecureOTP: {bank}, pay {amount} to {payee}",
        # PIN
        "pin_confirm": "Enter your SecureOTP PIN to continue.",
        "wrong_pin": "Wrong PIN. {n} tries left.",
        "locked": "SecureOTP locked. Contact your bank.",
    },
    "bn": {
        "acct": " (অ্যাকাউন্ট শেষ {hint})",
        "setup_code": "{bank}{acct}-এর জন্য SecureOTP চালু করুন। {bank}-এর দেওয়া সেটআপ কোড দিন। এটি আপনার পিন নয়।",
        "add_code": "SecureOTP-তে {bank}{acct} যোগ করুন। {bank}-এর দেওয়া সেটআপ কোড দিন।",
        "choose_pin": "৪-৬ অঙ্কের একটি SecureOTP পিন বেছে নিন। কাউকে বলবেন না।",
        "pin_again": "একই পিন আবার দিন",
        "pin_mismatch": "পিন মেলেনি। কিছু চালু হয়নি। {bank} থেকে আবার শুরু করুন।",
        "setup_sent": "সেটআপ পাঠানো হয়েছে। {bank}-এর নিশ্চিতকরণের অপেক্ষায়। স্ক্রিনটি বন্ধ করতে পারেন।",
        "ready": "{bank} প্রস্তুত। এখন থেকে {bank}-এর কোড এখানে আসবে।",
        "ready_cooling": "{bank} প্রস্তুত। সিম বা ফোন বদলানোর কারণে ৪৮ ঘণ্টা {bank} বাড়তি যাচাই করতে পারে।",
        "wait_old": "পুরোনো ফোনে এই পরিবর্তন অনুমোদন করুন। পুরোনো ফোন না থাকলে {bank}-এর সাথে যোগাযোগ করুন।",
        "blocked": "এই ফোনে {bank} যোগ হয়নি। আপনি নিজে চেষ্টা করে থাকলে {bank}-এর সাথে যোগাযোগ করুন।",
        "failed": "সেটআপ কোড মেলেনি। কিছু যোগ হয়নি। {bank}-এর কাছে নতুন কোড চান।",
        "moved": "{bank} আপনার নতুন ফোনে সরানো হয়েছে। এই ফোনে আর {bank}-এর কোড আসবে না।",
        "removed": "SecureOTP থেকে {bank} সরানো হয়েছে।",
        "move_q": "{bank}: SecureOTP নতুন ফোনে সরাবেন?",
        "approve_move": "সরানো অনুমোদন",
        "pin_move": "{bank} নতুন ফোনে সরাতে আপনার SecureOTP পিন দিন।",
        "move_sent": "অনুমোদন করা হয়েছে। {bank}-এর নিশ্চিতকরণের অপেক্ষায়।",
        "move_blocked": "আটকানো হয়েছে। {bank}-কে জানানো হয়েছে যে এটি আপনি নন।",
        "notify_signin": "SecureOTP: {bank} অনুরোধ",
        "notify_payment": "SecureOTP: {bank} পেমেন্ট কোড",
        "show_code": "কোড দেখুন",
        "later": "পরে",
        "not_me": "আমি চাইনি",
        "pin_signin": "{bank} সাইন-ইন। কোড দেখতে আপনার SecureOTP পিন দিন।",
        "pin_otp_payment": "{bank}: {payee}-কে {amount}। কোড দেখতে আপনার SecureOTP পিন দিন।",
        "code": "{code}\n{bank}-এর স্ক্রিনে এই কোডটি লিখুন। এই কোড কাউকে বলবেন না।",
        "code_payment": "{code}\n{bank}-এ {payee}-কে {amount}-এর জন্য। এই কোড কাউকে বলবেন না।",
        "expired_code": "কোডের সময় শেষ। {bank}-এর কাছে নতুন কোড চান।",
        "reported": "{bank}-কে জানানো হয়েছে। কোনো কোড কাউকে দেবেন না।",
        "pending_title": "SecureOTP: অপেক্ষমাণ অনুরোধ",
        "no_pending": "কোনো অনুরোধ নেই।",
        "idle": "SecureOTP: {n}টি অপেক্ষমাণ",
        "st_new": "আপনার অপেক্ষায়",
        "st_expired": "সময় শেষ",
        "st_reported": "জানানো হয়েছে",
        "st_shown": "কোড দেখানো হয়েছে",
        "kind_signin": "সাইন-ইন",
        "kind_payment": "পেমেন্ট",
        "add_bank": "ব্যাংক বা সেবা যোগ করুন",
        "choose_bank": "আপনার ব্যাংক বা সেবা বেছে নিন",
        "request_sent": "{bank}-এ অনুরোধ পাঠানো হয়েছে। {bank} তার অ্যাপে, আপনার নিবন্ধিত নম্বরে কল করে বা শাখায় সেটআপ কোড দেবে।",
        "handoff_q": "{bank}{acct}-এর জন্য SecureOTP চালু করবেন?",
        "continue": "চালিয়ে যান",
        "cancel": "বাতিল",
        "settings": "সেটিংস",
        "pending_menu": "অপেক্ষমাণ অনুরোধ",
        "main_title": "SecureOTP",
        "settings_title": "SecureOTP সেটিংস",
        "set_alert": "অনুরোধ কীভাবে আসবে",
        "set_clear": "কোড কতক্ষণ স্ক্রিনে থাকবে",
        "set_keep": "কোড কখন সিম থেকে মুছে যাবে",
        "unlock_new_pin": "{bank} আপনাকে যাচাই করেছে। ৪-৬ অঙ্কের নতুন SecureOTP পিন বেছে নিন।",
        "kp_5": "আসার ৫ মিনিট পরে",
        "kp_10": "আসার ১০ মিনিট পরে",
        "set_format": "কোডের ধরন",
        "set_lang": "Language / ভাষা",
        "change_pin": "পিন বদলান",
        "al_ask": "আগে জিজ্ঞেস করবে (প্রস্তাবিত)",
        "al_direct": "সরাসরি পিন স্ক্রিন",
        "al_details": "সতর্কবার্তায় ব্যাংক, টাকা ও প্রাপক দেখাবে",
        "al_silent": "নীরবে, শুধু অপেক্ষমাণ অনুরোধে",
        "cl_close": "আমি বন্ধ না করা পর্যন্ত",
        "cl_30": "৩০ সেকেন্ড",
        "cl_60": "৬০ সেকেন্ড",
        "fmt_group": "482 615 (দুই ভাগে)",
        "fmt_plain": "482615",
        "pin_settings": "সেটিংস বদলাতে আপনার SecureOTP পিন দিন।",
        "saved": "সংরক্ষিত হয়েছে।",
        "new_pin": "৪-৬ অঙ্কের নতুন SecureOTP পিন বেছে নিন।",
        "pin_changed": "পিন বদলানো হয়েছে।",
        "notify_details_signin": "SecureOTP: {bank} সাইন-ইন কোড",
        "notify_details_payment": "SecureOTP: {bank}, {payee}-কে {amount}",
        "pin_confirm": "চালিয়ে যেতে আপনার SecureOTP পিন দিন।",
        "wrong_pin": "ভুল পিন। আর {n} বার চেষ্টা করা যাবে।",
        "locked": "SecureOTP লক হয়েছে। আপনার ব্যাংকের সাথে যোগাযোগ করুন।",
    },
}

assert STRINGS["en"].keys() == STRINGS["bn"].keys(), "every English string needs a Bangla one"


def t(lang: str, key: str, **kw) -> str:
    if "n" in kw and isinstance(kw["n"], int):
        kw["n"] = number(kw["n"], lang)
    if "hint" in kw and lang == "bn":
        kw["hint"] = kw["hint"].translate(BN_DIGITS)
    return STRINGS[lang][key].format(**kw)
