# SecureOTP open issues register, v0.5.1

9 December 2026. Every issue raised in the review, the v0.3 to v0.5 work and this thread, with how it is settled.
"Settled" means decided and, where code is involved, built and tested in reference code 0.5.1 (95 tests). All design issues are settled; only the gates below remain.

## Settled in v0.5

| # | Issue | Decision | Where |
|---|---|---|---|
| 1 | Where the keys live | On the SIM only. Card secret, signing key, receiving key and PIN never leave it; platform and bank hold public keys | PROTOCOL 2, 4; tests `test_v05_sim_only.py` |
| 2 | Platform could substitute a customer's first key (1.x residual) | Closed. The bank checks a setup proof keyed by its own key and the setup code; a swapped key fails | PROTOCOL 4; `test_platform_cannot_swap_the_first_key` |
| 3 | Platform could see OTPs | End-to-end mode: the bank seals the OTP to the SIM's public key; the platform never has it. Simple mode kept for small senders, still with no key that opens a code | PROTOCOL 7 |
| 4 | Payment approval on the SIM | Removed. SecureOTP is OTP only; the bank confirms payments itself | PROTOCOL 5 |
| 5 | Where the SMS goes | SIM data download only (TP-PID 7F, class 2); never the Messages inbox | PROTOCOL 1 |
| 6 | PIN rules | One SecureOTP PIN for every code from every bank; "no PIN for sign-in codes" withdrawn | PROTOCOL 5c |
| 7 | How long codes stay | Wiped from the SIM 5 minutes after arrival by default, 10 by choice, shown or not | PROTOCOL 5c; wipe tests |
| 8 | "Delete or move to the inbox" | Delete. Moving the code to the inbox would let anyone holding the phone read it. The bank may send a plain receipt without the code instead | JOURNEYS S5; receipt test |
| 9 | Keep "I didn't request this"? | Kept: no PIN, signed by the SIM, tells the bank of a possible attack. Can be dropped on request | JOURNEYS S4 |
| 10 | PIN locked: how to recover with keys on the SIM | Built: any bank on the SIM re-verifies the customer in person and sends a signed UNLOCK; the SIM asks for a new PIN. The PIN never leaves the card | PROTOCOL 5b; unlock tests |
| 11 | Key rotation | Rotation is a fresh setup with the next key version (new code, new proof), yearly and on suspicion; no separate ROTATE message | PROTOCOL 5b |
| 12 | Forward secrecy with a long-lived receiving key | Accepted with rotation (#11): each message uses a one-time sender key; an extracted card secret could open recorded traffic only for the current key version | System Design 6.6 |
| 13 | SIM swap without approvals | Cooling-off 48 h now informs the bank, which applies its own checks; the screen says so | PROTOCOL 5a |
| 14 | Message size | Sign-in codes and payment codes with a payee up to 19 Latin or 9 Bangla characters fit one SMS; longer payees (up to the 24-byte limit) take two. SLOT_PROOF takes two (once per bank). Accepted | measured on 0.5.0 |
| 15 | Phishing relay and scam calls | Accepted residual, now the bank's: amount and payee before the PIN, "Never tell anyone this code", short keep time and the report button are SecureOTP's part | System Design 18 |

## Settled by the owner on 9 December 2026

| # | Issue | Decision | Where |
|---|---|---|---|
| 16 | The SecureOTP phone app kept keys in phone hardware, not on the SIM | Dropped: SIM only. App code, push delivery, biometric unlock and routes R4/R7 removed; endpoint kind 02, channel 2 and policy bit 1 reserved. Phones whose SIM menu cannot show SecureOTP keep the bank's own method until gates 21 and 23 close the gap | PROTOCOL 5a; UNIVERSAL_SOLUTION; `test_no_app_endpoint_in_the_platform` |
| 17 | Patent claims 1, 17, 20 and 23 recited a master secret shared with the HSM | Rewritten in Patent Addendum B (final draft): SIM-only independent claims, the shared-master design kept only as an alternative embodiment, approval and app claims deleted. The registered patent agent must still review it before filing; file before showing v0.5 to any operator or bank | documents/04b |

## Added 19 December 2026

| # | Issue | Decision | Where |
|---|---|---|---|
| 25 | Customers without USSD banking, first of all foreign residents (passport, no NID) | Route R8: the bank's own app or internet banking turns SecureOTP on and off and shows status, with an 8-digit setup code valid 30 minutes. It is a control panel only: keys, setup code entry and PIN stay on the SIM, so #16 is unchanged. Number change, PIN unlock and recovery stay in person; passport holders go to a branch with passport and visa or work permit, and NID checks are refused for them. iPhone reach still depends on #21 | docs/JOURNEYS_R8_PORTAL.md; `PortalTest` |

## Cannot be settled on paper (gates with pass criteria)

| # | Issue | Gate and pass criterion | Stage |
|---|---|---|---|
| 18 | ECDH per message on the SIM: speed | On the target USIMs, open a sealed code in under 1 second, measured in jCardSim timing and on 3 card models | S1 |
| 19 | Java Card support for P-256 point multiplication (public key from card secret) | Java Card 3.0.5 `ALG_EC_SVDP_DH_PLAIN_XY` or vendor API present on the chosen card; otherwise store the two public keys per slot (130 bytes) | S1 |
| 20 | Bangla screen length (UCS2 halves what fits) | Every Bangla screen readable without scrolling on the 20 most common handsets | Validation |
| 21 | SIM Toolkit display on iPhones, HarmonyOS and eSIM-only phones | Per-operator handset test on the top 20 models; decides who needs the bank's own method (#16) | Validation |
| 22 | Customers understanding setup code vs PIN, and the report button | Unaided study, target 90% correct, median under 15 s to see a code | Validation |
| 23 | Operator OTA access and eSIM profile inclusion | One operator agreement in principle | Now (commercial) |
| 24 | Real network, real SIMs | Pilot gate: 1 operator, 1 bank, 1,000 users, 3 months, 99% delivery, no open security finding | Pilot |
