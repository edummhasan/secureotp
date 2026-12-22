# SecureOTP open issues register, protocol 3.1

9 December 2026. Every issue raised in the review, the v0.3 to v0.5 work and this thread, with how it is settled.
"Settled" means decided and, where code is involved, built and tested in reference code 0.5.1 (95 tests). All design issues are settled; only the gates below remain.

## Settled in v0.5

| # | Issue | Decision | Where |
|---|---|---|---|
| 1 | Where the keys live | On the SIM only. Card secret, signing key, receiving key and PIN never leave it; platform and bank hold public keys. *Since 3.1 the bank also keeps the one key it shares with each SIM (#26); the platform still has none* | PROTOCOL 2, 4; tests `test_v05_sim_only.py` |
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
| 14 | Message size | Sign-in codes and payment codes with a payee up to 19 Latin or 9 Bangla characters fit one SMS; longer payees (up to the 24-byte limit) take two. A setup takes 22 since the post-quantum change (once per bank). Accepted | measured on 0.5.0 |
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

## Added 22 December 2026 (red-team review)

| # | Issue | Decision | Where |
|---|---|---|---|
| 26 | A quantum computer breaks P-256 | Protocol 3.1: ML-KEM-768 together with P-256 for the key, ML-DSA-65, AES-256. This changes #1: the bank and the SIM now share a key per setup. Nobody else has it | PROTOCOL 2 |
| 27 | 13 attacks shown on the old version (limits lifted by turning off and on, mixed-up banks, forged codes from inside the platform, open node port, and others) | All closed, one test each | `RedTeamTest`, `RedTeamInfraTest` |
| 28 | Simple mode (the platform seals the code) | Withdrawn. #3 is now end to end only | PROTOCOL 7 |
| 29 | Table look-ups in the applet's ML-KEM may leak through side channels | Closed in software: no table, branch or division depends on a secret. **Still a gate:** a laboratory must measure the power use of a real card | `MlKemLeakTest`; SECURITY_PQ_AI 2 |
| 30 | The guard knows only made-up data | Open: train and watch silently at a bank first | SECURITY_PQ_AI 3 |
| 31 | The platform alone vouched for the banks' keys, so an insider could have put a false key on new SIMs | Closed: each bank signs its entry, the card issuer checks it with a key it got from the bank | PROTOCOL 3; `InsiderTest` |
| 32 | SIMs in use could not get a new bank or a bank's new key; about 34 banks fitted | Closed: CATALOG_ENTRY, one SMS, made by the card issuer; room for 256 banks. Off unless the card issuer loads a key for it; by default the list is fixed as in v0.5.1 | PROTOCOL 3; `InsiderTest`, `AppletTest` |
| 33 | SIM keys were in the memory of the network-facing platform | Closed: the platform and the card issuer have no key of any customer. The owner decided on 22 December: no key hardware, SIM only. What is left on the platform is its own signing and disk key, in a file closed with a passphrase | PROTOCOL 2, CLUSTER; `InsiderTest`, `KeyFileTest` |
| 34 | Any certificate of the cluster could do everything | Closed: one role per certificate (node, operator, bank) | `NodeAccess`, `NodeAccessTest` |
| 35 | The SMS centre link had no protection | Closed: TLS, post-quantum or classical; no start without it beyond the same machine | `SmsLinkTest` |
| 36 | The portal's sign-in was a stand-in | Closed: password, one-time code, lock-out, a fresh code for every change, HTTPS. Passkeys are the bank's next step | JOURNEYS_R8_PORTAL; `PortalTest` |
| 37 | The guard saw one payment at a time and missed slow theft | Partly closed: daily theft is noticed (87% on made-up data), weekly theft mostly not | SECURITY_PQ_AI 3; `SlowTheftWatchTest` |
| 38 | Anyone who may send SIM-data SMS could show a false setup question, now that no platform key marks the real ones | Limited to 3 in a row; it gives no code and no key. **For the operator agreement:** accept SIM-data SMS to the applet from the platform only | SECURITY_PQ_AI 5; `InsiderTest` |
| 39 | The Java version lacked parts of v0.5.1: Bangla, alert styles, time on screen, code format, "Add a bank" in the SIM menu, the SMS keyword, the shared USSD code | Built, with the texts of v0.5.1 word for word | PROTOCOL 7, 8; `AppletTest`, `ScreenTextsTest`, `EndToEndTest` |
| 40 | The 4 spare records added in 3.1 shared a keystream with slots 0 to 3 when both had been written equally often, so someone who read the SIM's stored memory could combine two records. Found while building the P-384 edition | Closed: the record number is two bytes in the keystream. No key or message on the network was affected | PROTOCOL 8; `RecordKeystreamTest` |
| 41 | A setup proof is 9 SMS. If the phone could not send one of them, the setup was lost | Closed on the SIM: it sends that part again. The virtual phone in the lab also gave up too early when it lost its radio connection, which stopped a journey on GitHub three times; it now waits longer | PROTOCOL 4; `AppletTest` |

## Cannot be settled on paper (gates with pass criteria)

| # | Issue | Gate and pass criterion | Stage |
|---|---|---|---|
| 18 | Speed and memory on the SIM (AES and SHA-384 per code, ML-KEM-768 and P-256 once per setup; about 25 KB of program, 28 KB of data, 5.5 KB of RAM) | On 3 card models: a sealed code opens in under 1 second, the ML-KEM step takes under 30 seconds, and the applet fits in the RAM. `CardProbe`, `CardBenchmark` | S1 |
| 19 | Java Card support for P-256 point multiplication | Needed again, once per setup: a P-256 key pair and `KeyAgreement` with the X coordinate as output. SHA-384 and AES-256 are needed too. `CardProbe` tests all of them on 3 card models | S1 |
| 20 | Bangla screens are built and each fits the SIM's limit. Real phones may still differ, also in the idle-screen count, the tone and the time limit. USSD in Bangla fits about 70 characters | Every Bangla screen readable on the 20 most common handsets; the operator says how it splits long USSD | Validation |
| 21 | SIM Toolkit display on iPhones, HarmonyOS and eSIM-only phones | Per-operator handset test on the top 20 models; decides who needs the bank's own method (#16) | Validation |
| 22 | Customers understanding setup code vs PIN, and the report button | Unaided study, target 90% correct, median under 15 s to see a code | Validation |
| 23 | Operator OTA access and eSIM profile inclusion | One operator agreement in principle | Now (commercial) |
| 24 | Real network, real SIMs | Pilot gate: 1 operator, 1 bank, 1,000 users, 3 months, 99% delivery, no open security finding | Pilot |
