# SecureOTP: one solution for every phone that takes a SIM

**Confidential until the patent application is filed.** Version 1.3, 9 December 2026 (protocol 2.0, reference code 0.5.1).

## The decision (settled 9 December 2026)

**Keys live on the SIM only.** The owner decided to drop the SecureOTP phone app, whose keys would have lived in the
phone's secure hardware rather than the SIM. There is one kind of endpoint: the SecureOTP applet on a SIM or an
eSIM profile. The platform and the bank hold public keys only, and SecureOTP delivers OTPs only (the bank confirms
payments itself).

Why: the app broke the core rule that every customer key lives in the SIM, it would have needed three extra apps,
push services and device-integrity checks, and it was a separate patent embodiment. The cost is reach, below.

## Device matrix

| Phone | Works? | Keys held in | Message arrives by | User sees |
|---|---|---|---|---|
| Feature phone (button phone) | Yes | SIM chip | SMS data download to the SIM | SIM Toolkit screens |
| Android, applet SIM or eSIM | Yes | SIM chip | SMS data download | SIM Toolkit screens |
| Huawei on EMUI, HarmonyOS 2–4 or NEXT | Yes where the handset shows SIM Toolkit screens (handset test) | SIM chip | SMS data download | SIM Toolkit screens |
| iPhone, physical SIM with applet | Yes where the operator's SIM Applications menu shows (handset test) | SIM chip | SMS data download | SIM Applications menu |
| eSIM whose operator profile has no applet | No: the operator must add the applet to the profile | — | — | the bank's own method |
| Tablet or second device with no SIM for the number | No | — | — | the bank's own method |

The handset test (gate S3: SIM Toolkit display on the top 20 models in Bangladesh, iPhones included) decides the
two "where" rows before the pilot.

## How the platform chooses

1. Registration starts from the bank: its USSD menu ("Enable SecureOTP"), a branch, agent, ATM slip or letter,
   the SIM menu (SecureOTP > Add a bank) or an SMS keyword (docs/JOURNEYS.md).
2. The operator tells the KGES which SIMs carry the applet. If the number's SIM has none, the bank is told and
   keeps using its own method for that customer.
3. Each bank's service sits on one SIM at a time; `recipients_check` tells the bank whether a customer has it.

## Moving to a new SIM

Losing everything on a new SIM is what ended Norway's SIM-based BankID. SecureOTP keeps the move simple:

1. **New SIM and number, old SIM still working.** The customer sets up the bank on the new SIM with a fresh setup
   code. The new SIM waits ("Approve this change on your old phone"); the old SIM asks "Demo Bank: move SecureOTP
   to a new SIM? Approve move / I didn't request this". Approve + PIN signs the release with the old SIM's key, the
   bank checks that signature itself, and both SIMs are told the outcome. "I didn't request this" blocks the new
   SIM and tells the bank.
2. **Old SIM lost or not answering.** Bank-assisted recovery: the bank re-verifies the customer itself (branch,
   agent with NID biometric, call-back) and confirms the new SIM.
3. **SIM swap at the operator (same number).** The old SIM is gone, so no handover is possible: 48 hours of
   cooling-off are reported to the bank, which applies its own extra checks, and the phone says so.
4. **eSIM moved to a new phone.** The endpoint id includes the chip id (EID), so it counts as a new SIM: case 3.

Keys never move. Every SIM makes its own; that is what makes copying impossible.

## Fallback ladder

1. SIM applet (no install, works without mobile data, reaches feature phones).
2. Where the SIM route is not available: the bank's own method (its app or plain SMS OTP), which SecureOTP flags to
   the bank as not SecureOTP so it can set its own limits. Never silent.

## What this changes in the plan

| Item | Effort | When |
|---|---|---|
| Protocol 2.0 (keys on the SIM only, OTP only); app endpoint removed | done in reference code 0.5.1 | now |
| Operators add the applet to their eSIM profiles | commercial (operator agreement) | before pilot |
| Handset test: SIM Toolkit display on top 20 models incl. iPhones and HarmonyOS | 4 weeks | validation stage |
| Push adapters, Android / iOS / HarmonyOS apps, device-integrity checks | dropped | — |

## Reference implementation

- `secureotp/applet_sim.py`: the applet model; `secureotp/kges.py`: SIM endpoints, routing, HANDOVER between SIMs.
- `tests/test_universal.py`: no app endpoint, move to a new SIM, fraud blocked by "I didn't request this", SIM swap,
  two banks on one SIM, eSIM identity.
- `python -m secureotp.demo_universal`: feature phone, smartphone, move to a new SIM, fraud attempt, SIM swap, Bangla.

## Sources

- Apple CryptoKit, Secure Enclave P-256: https://developer.apple.com/documentation/cryptokit/secureenclave/p256
- Secure Enclave limited to P-256 for classical curves (summary of Apple docs): https://tessl.io/registry/dpearson2699/swift-ios-skills/3.6.1/files/skills/swift-security/references/secure-enclave.md
- iOS SIM Toolkit limitations, developer request: https://developer.apple.com/forums/thread/805964
- HarmonyOS NEXT runs native apps only: https://www.theregister.com/2024/10/23/huaweis_harmonyos_next_launch/
- HUKS key agreement (ECDH) and ECC key sizes: https://gitcode.com/openharmony/docs/blob/OpenHarmony-5.0.2-Release/en/application-dev/security/UniversalKeystoreKit/huks-key-agreement-ndk.md
- HarmonyOS Push Kit: https://dev.to/qingkouwei/best-practices-for-pushkit-in-assisting-im-message-notification-scenarios-2jg4
- Huawei phones outside China on EMUI keep Android apps: https://m.gsmarena.com/huawei_will_keep_android_app_support_for_overseas_devices-news-60644.php
- GSMA note on applets inside eSIM profiles: https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/07/AN-2025-07-v1.0-Preventing-misuse-of-an-eUICC-Profile-and-installation-of-malicious-Java-Card-Application.docx
- BankID on mobile shutdown (the risk of a SIM-only design; see "Moving to a new SIM"): https://bankid.no/en/company/bankid-on-mobile-will-be-turned-off-september-1-2024
