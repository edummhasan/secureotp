# SecureOTP customer journeys, v0.5.1

Supersedes System Design v1.0 sections 4.6 (registration channels) and 5.2 (OTP flow); the design document
v1.2 carries the same text. Every screen below is produced by the code (`secureotp/screens.py`,
`secureotp/ussd.py`) and checked by the tests in `tests/` (`test_v05_sim_only.py` for the v0.5 rules); run
`python -m secureotp.demo_journeys` to see them all. Text in the code is the source of truth.

What v0.5 changed (protocol 2.0):

- **Keys on the SIM only.** The SIM makes every key of the customer from its own card secret. The platform
  and the bank get only the public halves. A code is locked to the SIM's public key and only the SIM can open it.
- **OTP only.** SecureOTP delivers and shows codes. Payment approval screens are gone: the bank confirms the
  payment in its own system when the customer types the code on the bank's screen.
- **Codes go to the SIM, never the inbox,** and one SecureOTP PIN opens every code from every bank. There is no
  "no PIN" choice any more.
- **Codes are wiped from the SIM** 5 minutes after they arrive, or 10 if the customer chooses. A bank may send
  an ordinary SMS receipt to the inbox afterwards, never with the code in it.
- **No phone app (v0.5.1, settled 9 December 2026).** The SecureOTP app, which kept keys in phone hardware, is
  dropped. Routes R4 (bank app handoff) and R7 (SecureOTP app) and the fingerprint/face option are withdrawn; the
  route numbers are kept so references stay valid. Phones whose SIM menu cannot show SecureOTP use the bank's own
  method (docs/UNIVERSAL_SOLUTION.md).

Design rules

1. Every route starts with one choice. The customer never types a phone number, full account number or NID;
   the bank uses an account it has already verified.
2. The setup code and the SecureOTP PIN are never on the same screen, and each prompt names which one it wants.
3. The exact amount, poisha included, is on screen before any PIN.
4. "Ready" and "moved" appear only after the bank has confirmed. Until then the phone says it is waiting.
5. "I didn't request this" is on every code alert and never needs a PIN.
6. Every code needs the one SecureOTP PIN, checked inside the SIM.
7. Codes stay on the SIM only for the keep time (5 or 10 minutes). Until then Pending requests says what
   happened to each one; after it they are gone from the card.
8. The customer chooses how codes appear (section D); the bank can only make a choice stricter, never looser.

## Which route for whom

| Route | Start (the one choice) | Then | Best for | Needs |
|---|---|---|---|---|
| R1 Bank USSD menu | "7 Enable SecureOTP" in the bank's USSD | masked account pick, code shown, SIM screen | feature-phone customers of banks and wallets with USSD | bank USSD item |
| R2 Shared short code | "1 Demo Bank" in *XXX# | bank's USSD sign-in, then R1 | banks without their own USSD menu | one shared USSD code |
| R3 Branch, agent, ATM, letter | staff or slip gives the code | SIM screen | first-time and low-literacy users | staff, ATM slip or letter |
| R5 SIM menu | SecureOTP > Add a bank or service > bank | bank sends code by its own channel, SIM screen | customers with the applet, no USSD needed | two-way short code |
| R6 SMS keyword | text `SECUREOTP DEMOBANK` to 16999 | as R5 | customers who prefer SMS | two-way short code |

Recommended for the pilot: R1 and R3 for every phone (smartphones show the same SIM screens). R2, R5 and R6 are ready in
code and can be switched on per bank; R5 and R6 depend on a two-way short code from the operator.

The applet itself can reach the SIM in several ways: operator OTA, pre-loaded in new SIMs and eSIM profiles,
a SecureOTP SIM in the second slot through an MVNO, or an overlay SIM (design doc v1.1, section 4.6). The
customer journey is the same for all of them.

## R. Registration
### R1. From the bank's own USSD menu (main route for feature phones)

The customer is already in their bank's USSD service and signed in with the bank's own USSD PIN, so the bank
knows the verified account. SecureOTP adds one menu item.

| # | Where | English | Bangla | Customer does |
|---|---|---|---|---|
| 1 | USSD | Demo Bank · 1 Balance · 2 Send money · 3 Mobile recharge · **7 Enable SecureOTP** · 0 Exit | Demo Bank · ১ ব্যালান্স · ২ টাকা পাঠান · ৩ মোবাইল রিচার্জ · **৭ SecureOTP চালু করুন** · ০ বের হন | presses 7 |
| 2a | USSD, one account | SecureOTP will show Demo Bank codes for account ending 4821 privately on this phone. 1 Continue · 2 Cancel | Demo Bank-এর অ্যাকাউন্ট শেষ ৪৮২১-এর কোড এই ফোনে গোপনে দেখাবে SecureOTP। ১ চালিয়ে যান · ২ বাতিল | presses 1 |
| 2b | USSD, several accounts | Enable SecureOTP for: 1 Account ending 4821 · 2 Account ending 0193 | SecureOTP চালু করুন: ১ অ্যাকাউন্ট শেষ ৪৮২১ · ২ অ্যাকাউন্ট শেষ ০১৯৩ | picks one (this is the consent; no extra confirm) |
| 3 | USSD, session ends | Your setup code: 482 615. A SecureOTP screen opens now. Enter this code there. It is not your PIN. | আপনার সেটআপ কোড: 482 615। এখনই SecureOTP স্ক্রিন খুলবে। কোডটি সেখানে দিন। এটি আপনার পিন নয়। | reads the code |
| 4 | SIM screen | Set up SecureOTP for Demo Bank account ending 4821. Enter the setup code from Demo Bank. It is not your PIN. | Demo Bank (অ্যাকাউন্ট শেষ ৪৮২১)-এর জন্য SecureOTP চালু করুন। Demo Bank-এর দেওয়া সেটআপ কোড দিন। এটি আপনার পিন নয়। | types 482615 |
| 5 | SIM, first bank only | Choose a 4-6 digit SecureOTP PIN. Keep it secret. | ৪-৬ অঙ্কের একটি SecureOTP পিন বেছে নিন। কাউকে বলবেন না। | types a PIN |
| 6 | SIM, first bank only | Enter the same PIN again | একই পিন আবার দিন | types it again |
| 7 | SIM | Setup sent. Waiting for Demo Bank to confirm. You can close this screen. | সেটআপ পাঠানো হয়েছে। Demo Bank-এর নিশ্চিতকরণের অপেক্ষায়। স্ক্রিনটি বন্ধ করতে পারেন। | nothing |
| 8 | SIM, after the bank confirms | Demo Bank is ready. Codes from Demo Bank will now come here. | Demo Bank প্রস্তুত। এখন থেকে Demo Bank-এর কোড এখানে আসবে। | nothing |

Effort: first bank, 2 USSD presses + code + PIN twice. Each further bank: 2 USSD presses + code, and the
existing PIN is kept. v0.2 asked the customer to pick a category and institution and type the account
number in a SecureOTP USSD menu first.

Why a setup code is still typed when the customer is already in the bank's USSD session: the SIM uses it to
make a proof over its two new public keys that only the bank can check (the bank keeps the code; the platform
never sees it). That proves to the bank that the person at the SIM screen is the person it just verified, and
that nobody swapped the keys on the way. On this route it is shown and typed within seconds on the same phone, so it is
6 digits (8 at a branch or by letter). If the SIM screen does not appear within a minute, the customer
dials the bank menu again and gets a new code.

### R2. Shared SecureOTP short code

For a bank or wallet without its own USSD menu. One extra screen picks the bank; the bank's own USSD service
then signs the customer in with the bank's usual USSD PIN (checked by the bank, never by SecureOTP) and
continues exactly as R1 from step 2.

| Where | English | Bangla |
|---|---|---|
| USSD | SecureOTP · Choose your bank or wallet: 1 Demo Bank · 2 Demo Wallet | SecureOTP · আপনার ব্যাংক বা ওয়ালেট বেছে নিন: ১ Demo Bank · ২ Demo Wallet |
| USSD (bank's own) | Demo Bank: enter your Demo Bank USSD PIN to continue | Demo Bank: চালিয়ে যেতে আপনার Demo Bank USSD পিন দিন |

### R3. Branch, agent, ATM slip or letter

The bank verifies the customer its own way and hands over an 8-digit setup code in person, on an ATM slip or
by letter. The customer goes straight to R1 step 4. Best for low-literacy and first-time users, because staff
can guide them through the SIM screen.

### R5. SIM menu: Add a bank or service

SIM Toolkit > SecureOTP > Add a bank or service > choose the bank. The SIM sends a plain REGISTER_REQUEST with
only the bank's catalog number. The bank uses the account it has verified for this number and sends the setup
code through its own channel (its app, a call to the registered number, or the branch). Then R1 from step 4.

| # | English | Bangla |
|---|---|---|
| 1 | SecureOTP · Pending requests · Add a bank or service · Settings | SecureOTP · অপেক্ষমাণ অনুরোধ · ব্যাংক বা সেবা যোগ করুন · সেটিংস |
| 2 | Choose your bank or service · Demo Bank · Demo Wallet · NID Service | আপনার ব্যাংক বা সেবা বেছে নিন · … |
| 3 | Request sent to Demo Bank. Demo Bank will give you a setup code in its app, by a call to your registered number, or at a branch. | Demo Bank-এ অনুরোধ পাঠানো হয়েছে। Demo Bank তার অ্যাপে, আপনার নিবন্ধিত নম্বরে কল করে বা শাখায় সেটআপ কোড দেবে। |

A forged request cannot complete: it only makes the bank contact its verified customer. If the bank has no
verified account for the number, nothing happens and the bank logs it.

### R6. SMS keyword

The customer texts `SECUREOTP DEMOBANK` (or `REG DEMOBANK`) to 16999. Same as R5 from step 3.

### Adding a second bank

Any route; the SIM screen asks only for the setup code and keeps the existing PIN.

### Outcomes the new phone can show (after step 7)

| Situation | English | Bangla |
|---|---|---|
| Wrong setup code | The setup code did not match. Nothing was added. Ask Demo Bank for a new code. | সেটআপ কোড মেলেনি। কিছু যোগ হয়নি। Demo Bank-এর কাছে নতুন কোড চান। |
| Account already on another phone, old phone reachable | Approve this change on your old phone. If you no longer have it, contact Demo Bank. | পুরোনো ফোনে এই পরিবর্তন অনুমোদন করুন। পুরোনো ফোন না থাকলে Demo Bank-এর সাথে যোগাযোগ করুন। |
| Old phone said "I didn't request this" | Demo Bank was not added to this phone. If this was you, contact Demo Bank. | এই ফোনে Demo Bank যোগ হয়নি। আপনি নিজে চেষ্টা করে থাকলে Demo Bank-এর সাথে যোগাযোগ করুন। |
| New SIM after a SIM swap | Demo Bank is ready. Because your SIM or phone changed, Demo Bank may ask for extra checks for 48 hours. | Demo Bank প্রস্তুত। সিম বা ফোন বদলানোর কারণে ৪৮ ঘণ্টা Demo Bank বাড়তি যাচাই করতে পারে। |

The old phone, during a move: "Demo Bank: move SecureOTP to a new SIM? Approve move / I didn't request this",
then "Approved. Waiting for Demo Bank to confirm the move.", then "Demo Bank has moved to your new phone. This
phone no longer gets Demo Bank codes." It keeps working until that last screen.

## M. Changing or losing a phone or SIM

| Case | What happens | New phone shows | Old phone shows |
|---|---|---|---|
| M1 New SIM and number, old SIM still works | New SIM registers by any route; the old one is asked and keeps working until the bank confirms | "Approve this change on your old phone…", then "Demo Bank is ready." | "Demo Bank: move SecureOTP to a new SIM?" Approve move / I didn't request this, then "Demo Bank has moved to your new phone." |
| M2 Phone lost or broken | Bank re-verifies the customer (branch, agent with NID biometric, call-back) and confirms the change | "Demo Bank is ready." | nothing (if it ever comes back it shows "moved") |
| M3 SIM swap or replacement SIM | Operator moves the number; old SIM is dead, so no handover | "Demo Bank is ready. Because your SIM or phone changed, Demo Bank may ask for extra checks for 48 hours." | nothing |
| M4 eSIM transferred to a new phone | A new endpoint (chip id + profile id); handled as M3, and the bank can end its extra checks after re-verifying (as M2) | as M3 | nothing |
| Someone else tries (fraud) | The real customer's phone is asked as in M1 | "Demo Bank was not added to this phone. If this was you, contact Demo Bank." | "Blocked. Demo Bank has been told this was not you." |

### M5. PIN forgotten or locked

Three wrong PINs lock SecureOTP on the SIM for every bank: "SecureOTP locked. Contact your bank." The customer goes
to a branch or agent of any bank on the SIM, which re-verifies them in person (NID biometric). The bank sends a
signed unlock; the SIM checks it came from that bank and asks: "Demo Bank has checked it's you. Choose a new 4-6 digit
SecureOTP PIN." (Bangla: "Demo Bank আপনাকে যাচাই করেছে। ৪-৬ অঙ্কের নতুন SecureOTP পিন বেছে নিন।"), then the PIN again,
then "PIN changed." The PIN is never sent anywhere.

## S. Showing an OTP (default style)

### S1. Sign-in code

| # | English | Bangla | Customer does |
|---|---|---|---|
| 1 | **SecureOTP: Demo Bank request** · Show code · Later · I didn't request this | **SecureOTP: Demo Bank অনুরোধ** · কোড দেখুন · পরে · আমি চাইনি | Show code |
| 2 | Demo Bank sign-in. Enter your SecureOTP PIN to see your code. [PIN, hidden] | Demo Bank সাইন-ইন। কোড দেখতে আপনার SecureOTP পিন দিন। [পিন] | PIN |
| 3 | **482 615** · Enter this code on the Demo Bank screen. Never tell anyone this code. | **482 615** · Demo Bank-এর স্ক্রিনে এই কোডটি লিখুন। এই কোড কাউকে বলবেন না। | types it at the bank |

Effort: one choice and one PIN (v0.2: View now, Enter PIN to view code, PIN). Screen 1 shows only the bank
name, so nothing sensitive appears on a locked or shared phone. Screen 2 is a SIM Toolkit GET INPUT whose
text explains the request (TS 102 223 allows text with hidden numeric input). Cancelling the PIN screen, for
example when a call comes in, costs no PIN try and leaves the request waiting.

### S2. Code for a payment

Screen 2 becomes "Demo Bank: pay Tk 1,250.75 to ABC Store. Enter your SecureOTP PIN to see your code."
(Bangla: "Demo Bank: ABC Store-কে ১,২৫০.৭৫ টাকা। কোড দেখতে আপনার SecureOTP পিন দিন।") and screen 3 repeats
the amount: "482 615 · For Tk 1,250.75 to ABC Store at Demo Bank. Never tell anyone this code." Amounts always
carry poisha; v0.2 showed Tk 125 for Tk 125.75.

### S3. Interrupted or "Later"

The idle screen shows "SecureOTP: 1 waiting" (Bangla "SecureOTP: ১টি অপেক্ষমাণ"). SIM Toolkit >
SecureOTP > Pending requests lists the codes of the last 5 minutes (or 10), waiting ones first:

    SecureOTP: pending requests
    Demo Wallet payment Tk 1,200.00: waiting for you
    Demo Bank payment Tk 1,250.75: code shown
    Demo Bank sign-in: expired

States: waiting for you, code shown, expired, reported. Opening a "waiting for you" code goes back to screen 1.
When the keep time has passed the code is wiped from the SIM, shown or not, and the list no longer has it.

### S4. "I didn't request this"

On screen 1, without a PIN: "Reported to Demo Bank. Do not share any code." The SIM signs the report with
its own key, so the bank knows it came from this customer's SIM. The bank decides what to do (block the
attempt, call the customer).

### S5. After the code is used (optional, bank side)

The bank may send an ordinary SMS to the inbox: "Demo Bank: code used for Tk 1,250.75 to ABC Store at 12:04.
Not you? Call your bank." It never contains the code. The code itself never reaches the inbox.

## D. How codes appear: the customer chooses

SIM Toolkit > SecureOTP > Settings (the PIN is asked first). The default is the one-choice, one-PIN flow
above. A bank can forbid a choice for its own requests with the policy byte; the phone then uses the stricter
behaviour for that bank.

| Setting | Options (English) | Bangla | What the customer gets |
|---|---|---|---|
| How requests appear | **Ask first (recommended)** | আগে জিজ্ঞেস করবে (প্রস্তাবিত) | D1: discreet alert with bank name only, Show code, one PIN screen (S1). 2 actions |
| | Go straight to the PIN screen | সরাসরি পিন স্ক্রিন | D2: the PIN screen with its explanation (amount and payee for a payment code) opens at once. 1 action. Cancel offers Later / I didn't request this |
| | Show bank, amount and payee on the alert | সতর্কবার্তায় ব্যাংক, টাকা ও প্রাপক দেখাবে | D3: "SecureOTP: Demo Bank, pay Tk 1,250.75 to ABC Store" on the alert. For private phones. Bank may forbid |
| | Silently, in Pending requests only | নীরবে, শুধু অপেক্ষমাণ অনুরোধে | D4: no pop-up or tone; idle screen shows "SecureOTP: 1 waiting". For shared phones and meetings |
| How long codes stay on screen | **Until I close it** · 30 seconds · 60 seconds | আমি বন্ধ না করা পর্যন্ত · ৩০ সেকেন্ড · ৬০ সেকেন্ড | C1: DISPLAY TEXT clears itself after the time |
| When codes are deleted from the SIM | **5 minutes after they arrive** · 10 minutes after they arrive | আসার ৫ মিনিট পরে · আসার ১০ মিনিট পরে | K1: the code is wiped from the card, shown or not |
| Code format | **482 615 (in two groups)** · 482615 | 482 615 (দুই ভাগে) · 482615 | C2 |
| Language / ভাষা | **English** · বাংলা | | L1: every screen in the chosen language |
| Change PIN | new PIN twice | নতুন পিন দুবার | |

Also always available, whatever the settings:

- **Last code:** a code already shown can be shown again from Pending requests, with the PIN again, until it
  expires or is wiped.
- **Pending requests** (S3) for anything interrupted, put off with Later, or held by the silent style.
- **The PIN** on every code. The 1.3 "no PIN for sign-in codes" choice was withdrawn in v0.5.

Considered and not built:

- A voice call that reads the code to visually impaired customers (design risk U7) would put the code in clear
  on the voice network and at the IVR, which defeats end-to-end encryption. Offer it only as a bank-run service
  with that risk stated, outside SecureOTP.
- Ordinary, flash (class 0) or SIM-stored (class 2) SMS cannot trigger the applet or keep the code encrypted;
  only SMS-PP data download is used.
- Moving the code itself to the inbox after the keep time: anyone holding the phone could read it there.
  The optional bank receipt (S5) says a code was used, without the code.
- Payment approval on the SIM (1.x message types 04, 05, 11): withdrawn in v0.5. The bank confirms payments
  in its own system.

## What the customer still does, and why

The customer still types a displayed code into the bank's screen, and the bank confirms the payment itself.
Encryption protects delivery, not what happens after the code is shown: a code can still be read out to a
scammer. The amount and payee on the PIN screen, "Never tell anyone this code", the short keep time and the
"I didn't request this" report are the defences SecureOTP adds; the bank's own payment checks do the rest.

## To verify with customers (first study)

Bangla-speaking feature-phone and smartphone users, unaided: can they name the exact payee and amount before
the PIN; do they report an unfamiliar code; can they find and finish an interrupted request; do they tell
the setup code from the PIN; do Bangla screens render on the pilot handsets (UCS2 halves what fits).
