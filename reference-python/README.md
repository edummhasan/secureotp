# SecureOTP-SIM: development increment 0.5.1

**Confidential until the patent application is filed. Test keys only.**

OTP SMS encrypted end to end, from the sending bank to a SIM Toolkit applet. Every key of the
customer is made on the SIM and stays there; the platform and the bank hold only public keys.
There is no handset app: it works on any feature phone or smartphone whose SIM menu shows SecureOTP. Operators, SMS
aggregators and VPN links carry only ciphertext, and codes never land in the Messages inbox.

This repository is the first working increment: the protocol, a Python reference
implementation of every party, a software SMS network to run them on, and the skeleton of the
real Java Card applet.

## Run it

```
python -m pip install -r requirements.txt     # Python 3.11+
python -m secureotp.demo                       # the whole story in the terminal
python -m secureotp.demo_universal             # feature phone, smartphone, move to a new SIM, fraud, SIM swap
python -m secureotp.demo_journeys               # every registration route and display setting
python -m pytest -q                            # 95 tests
```

**SIM only** (docs/UNIVERSAL_SOLUTION.md, settled 9 December 2026 in 0.5.1): the SecureOTP phone app, which kept
keys in phone hardware, is dropped. Every phone that shows the SIM menu uses the SIM applet; phones that cannot
(some iPhones, eSIM profiles without the applet) keep the bank's own method until the handset test and operators
close the gap. Customers move a bank to a new SIM with a signed HANDOVER from the old SIM.

**0.6** (protocol 2.1) adds hybrid post-quantum keys: every slot key needs both the SIM's own ECDH key and a
per-SIM AES-256 key from the platform HSM (AES-256-CCM, HKDF/HMAC-SHA-384, a MAC on every plain or MO message),
and lets each bank choose its code wording: the SIM's built-in wording (default) or its own signed wording.

**0.5** (protocol 2.0) applies four rules: keys on the SIM only (each slot has a signing key and a receiving
key made from the card secret; the bank checks the setup code itself, so the platform can neither read codes
nor swap keys); OTP only (payment confirmation stays with the bank, approval messages removed); one SecureOTP
PIN for every code (the no-PIN option is gone); codes wiped from the SIM 5 minutes after arrival, or 10 by
choice, with an optional plain inbox receipt from the bank that never contains the code.

**0.4** puts every registration route on the one-choice flow (bank USSD, shared short code, branch/ATM/letter,
SIM menu, SMS keyword; the 0.4 app routes were withdrawn in 0.5.1) and lets the customer choose how codes appear under
SecureOTP > Settings (ask first, straight to PIN, details on the alert, silently;
screen time; code format; language). **0.3** answered the December 2026 feasibility and UX review: simpler registration from the bank's own
USSD menu, one choice and one PIN to show a code, exact amounts with poisha, "confirmed" only after the
bank confirms, a Pending requests menu, server-side expiry, and replacement keys the bank binds itself.
Customer journeys with English and Bangla screens: `docs/JOURNEYS.md`. Open issues and how each is settled: `docs/OPEN_ISSUES.md`. Changes: `CHANGELOG.md`.

The demo enables SecureOTP from the bank's USSD menu, adds two more services from an app and a branch,
delivers a bank OTP sealed end to end and a wallet OTP (one interrupted and resumed from Pending requests),
shows the codes wiped after 5 minutes, an "I didn't request this" report, that the SMS centre saw no OTP
digits, replays old messages, tries a cross-sender send, and swaps the SIM to trigger the 48-hour cooling-off.

## Layout

| Path | What |
|---|---|
| `spec/PROTOCOL.md` | wire formats, key schedule, signed inputs (2.0, with the 2.1 changes in section 9) |
| `secureotp/crypto.py` | P-256, HKDF, AES-CCM, key derivation (1.x functions kept for the frozen vectors) |
| `secureotp/sop.py` | SecureOTP message codec (header, nonce, bodies) |
| `secureotp/ota.py`, `tpdu.py` | TS 31.115 command packet, SMS-PP TPDUs, ENVELOPE |
| `secureotp/hsm.py` | software HSM: the platform root key only (no customer keys) |
| `secureotp/kges.py` | platform server: registration, activation, sealed delivery, end-to-end tickets, reports, SIM swap, audit chain |
| `secureotp/institution.py` | a bank: signs activations, checks the setup proof, seals OTPs end to end, checks entered codes, sends receipts |
| `secureotp/applet_sim.py` | the SIM applet, simulated (reference for the Java Card port) |
| `secureotp/screens.py` | every customer-facing screen, English and Bangla, and exact amount formatting |
| `secureotp/ussd.py` | "Enable SecureOTP" in the bank's own USSD menu, and the shared short code |
| `secureotp/demo_journeys.py` | every registration route and every display setting, screen by screen |
| `docs/JOURNEYS.md` | registration and Show-OTP journeys, screen by screen |
| `secureotp/network.py` | virtual SMS centre and virtual phone (SIM Toolkit screens) |
| `docs/UNIVERSAL_SOLUTION.md` | SIM-only decision, device matrix, moving to a new SIM, fallback |
| `secureotp/world.py`, `demo.py`, `demo_universal.py` | test world builder and the two demos |
| `testvectors/` | deterministic vectors every implementation must reproduce |
| `tests/` | unit, end-to-end and attack tests |
| `applet/javacard/` | Java Card applet skeleton and build file (not yet compiled) |
| `docs/DEV_ENVIRONMENT.md` | tiers 0–4: software → jCardSim → test SIM on a cable → lab network → operator |

## Security properties the tests check

- No OTP, payee or amount text in any SMS the network carries; codes never reach the Messages inbox.
- The platform HSM holds no customer key; in end-to-end mode the OTP never exists on the platform.
- Replayed or modified SMS are dropped by the SIM without showing anything; 1.x messages are ignored.
- A wrong setup code is refused by the bank; a platform that swaps the SIM's keys at setup is caught by the bank.
- The platform cannot add a service without the institution's key (signed catalog).
- A forged "I didn't request this" report is refused (signed by the SIM's own key).
- A sender cannot send into another sender's service.
- One PIN for every code from every bank; three wrong PINs lock the applet.
- Codes are wiped from the SIM 5 minutes after arrival (or 10), shown or not.
- After a SIM swap the account is in cooling-off for 48 hours and the bank is told.
- 256 services fit on one SIM; the 257th is refused cleanly.
- There is no app endpoint: every customer key is on a SIM.
- Moving to a new SIM is approved by the old SIM; "I didn't request this" on the real SIM blocks a fraudster's SIM,
  and the fraudster's phone is told it was not added.
- Amounts are shown exactly before the PIN.
- The bank rejects expired, reused or guessed OTPs.
- The bank uses a replacement key only after checking the old key's handover signature itself, or after
  re-verifying the customer; until then the old phone keeps getting codes.

## Not in this increment

Real OTA security (SPI/KIc/KID), a network HSM, the HTTP sender API, USSD gateway, persistence,
and the compiled Java Card applet.
