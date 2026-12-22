# Route R8: SecureOTP from the bank's app or internet banking (no USSD)

19 December 2026. Added for customers who cannot or do not use USSD banking, first of all **foreign residents**
in Bangladesh (passport and visa or work permit, no NID, often no USSD banking menu, English screens).

## Can keys be managed without USSD through an app or web app?

Yes, with one rule unchanged: **the keys stay on the SIM** (open issue #16, settled 9 December 2026).

- A web page cannot reach a SIM at all. An iPhone app cannot either. An Android app can only through OMAPI
  (`android.se.omapi`), and only if the operator puts the app's certificate hash in the SIM's access rules
  (ARA-M). See https://source.android.com/docs/core/connect/uicc. So no app or web app can make, read or use a
  SIM key, and SecureOTP does not need one to.
- What USSD did in R1 was only two things: sign the customer in to the bank, and show the setup code. The bank's
  app or internet banking does both just as well. The platform then sends the setup screen to the SIM over SMS,
  as on every route, and the customer types the setup code and the SecureOTP PIN **on the SIM screen**.
- The portal is therefore a **control panel**: turn on, status, move to a new SIM on the same number, turn off,
  report a lost phone. It never holds a key, a code or the PIN.

## The journey

| # | Where | Screen | Customer does |
|---|---|---|---|
| 1 | Bank app or internet banking | (signed in with the bank's own login and second factor) Security > SecureOTP · Status: off · **Turn on SecureOTP** | presses it |
| 2 | Bank app or web | Your setup code is **8193 1015**. A SecureOTP screen will open on the phone with number +880 19\*\* \*\*\*045 within a minute. Enter this code there, then your SecureOTP PIN (or choose one if this is your first bank). Never type your PIN on this page. The code works for 30 minutes. | reads the code |
| 3 | SIM screen | R1 steps 4 to 8: setup code, PIN twice for the first bank, "Setup sent", "Demo Bank is ready." | types code and PIN |
| 4 | Bank app or web | Status: SecureOTP is on. Codes from Demo Bank go to your SIM only. | nothing |

Why 8 digits and 30 minutes (R1 uses 6 digits and 10 minutes): the code is read off another screen, often a
laptop, not seconds later on the same phone. The SIM already accepts 6 to 8 digits. A late code is refused by the
bank and the SIM says "The setup code did not match. Nothing was added."

## What the portal can and cannot do

| Action | Online? | Why |
|---|---|---|
| Turn on | yes | the SIM must still prove the code and make the keys; the bank checks the proof |
| Status | yes | off, waiting for the SIM, on, limited after a SIM change, waiting for the old SIM |
| New SIM, same number (SIM swap at the operator) | yes: "Set up again" | the usual 48-hour cooling-off with the Tk 5,000 limit applies |
| Turn off / "My phone is lost or stolen" | yes | only lowers what the SIM can do; the bank removes itself from the SIM at once and sends a plain SMS notice to the registered number, so a customer whose online login was stolen notices |
| Change the registered number | **no**, in person | a stolen online login must never point the bank's codes at another SIM |
| Forgotten or locked PIN (UNLOCK) | **no**, in person | as above |
| Old SIM lost, new number | **no**, in person | as above |

## Foreign residents (passport holders)

- The bank records which document it verified: `DemoBank.IdDocument.NID` or `PASSPORT`.
- In-person recovery and PIN unlock must use a check that fits that document. An NID check (branch NID check or an
  agent's NID biometric match) cannot verify a passport holder and is refused (`check.refused` in the bank log).
  Passport holders go to a **branch with passport and valid visa or work permit** (`InPersonCheck.BRANCH_PASSPORT_AND_VISA`).
  The portal's help text says so, by document type.
- The SIM must be a Bangladeshi operator SIM with the applet (foreigners register SIMs with a passport). A home
  country SIM on roaming cannot be reached by a Bangladeshi operator's OTA and keeps the bank's own method.
- Screens are in English; the SIM's own screens are already English or Bangla.

## Limits to keep in mind

- **iPhones.** Many foreign residents use iPhones. Whether an iPhone shows the SIM Toolkit screens is gate #21
  (handset test). Until it passes, iPhone users keep the bank's own method, whatever route they register from.
- **Turn off downgrades.** A thief with the customer's online login could turn SecureOTP off and push the account
  back to the bank's own method. The SMS notice to the registered number is SecureOTP's part; the bank should
  apply its own limits to accounts that have just turned SecureOTP off.
- **Sign-in**: account, password (kept as Argon2id) and a 6-digit code from an authenticator app (each works once). Five failures lock the
  account for 15 minutes, and the answer never says what was wrong. Turning on or off and reporting a lost phone need a code
  not older than 5 minutes. A code can still be typed into a false page; passkeys would close that and are the bank's next step.
- The page runs over HTTPS when the server gets a certificate. Without one it starts only on the same machine (lab).

## Code and tests

- `sotp-mockbank`: `BankPortal` (the control panel), `PortalServer` (plain-JDK web app and JSON API; the same API
  serves the bank's phone app), page in `src/main/resources/portal/`. `DemoBank` gained `IdDocument`,
  `InPersonCheck`, `status`, `turnOff`, code length and expiry.
- `sotp-tests`: `PortalTest` (11 tests over real HTTP against the applet in jCardSim): turn on without USSD, no key
  or PIN in any answer, expired code refused, turn off removes the bank from the SIM, SIM swap set up from the web
  with cooling-off, NID checks refused for passport holders, sessions required and expiring, page has no
  third-party code, lock-out, one-time codes and a fresh code for changes.
- `PortalLabDemo` (Run As > Java Application) prints the lab password and the current codes. Open http://127.0.0.1:8088, sign in and press "Turn on SecureOTP". The
  SIM screens print in the console.

## API

```
POST /api/session                 {"account","password","code"}  returns {"token":"..."}
POST /api/session/confirm         {"code"}  a fresh code, before a change
DELETE /api/session               sign out
GET  /api/secureotp               {"status","number","message","inPersonHelp"}
POST /api/secureotp/turn-on       {"code":"8193 1015","expiresAt","accountHint","number","instructions"}
POST /api/secureotp/turn-off      status
POST /api/secureotp/report-lost   status
```
All but sign-in need `Authorization: Bearer <token>`. 401 when not signed in, 403 with `codeNeeded` when a change needs a fresh code, 409 when the action does not fit the
state (already on, move waiting). Every answer is `Cache-Control: no-store`.
