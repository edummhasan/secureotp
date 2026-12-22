# Post-quantum and AI-driven security (protocol 3.1)

22 December 2026. The owner asked for the old security to be replaced by a post-quantum one, with AI-driven protection, and nothing else changed:
the finalized SIM-only system (reference 0.5.1) keeps its journeys, its roles and its rule that **only the SIM and the bank have a customer's key**.
No key hardware is used anywhere: the SIM is the only secure device.

## 1. What protects what

| Job | Finalized system (0.5.1) | Now (3.1) | Standard |
|---|---|---|---|
| Agree a key between bank and SIM | P-256 ECDH, for every message | **ML-KEM-768 and P-256 together**, once per setup | FIPS 203, SP 800-56A |
| Seal a code | AES-128-CCM, 8-byte tag | **AES-256-CCM**, 16-byte tag, a new key per message | FIPS 197, SP 800-38C |
| Hash and key derivation | SHA-256 | **SHA-384** | FIPS 180-4, SP 800-56C |
| Bank approves a setup | P-256 ECDSA | **ML-DSA-65** | FIPS 204 |
| Platform signs catalog and events | P-256 ECDSA; events unsigned | **ML-DSA-65**; every event signed | FIPS 204 |
| SIM proves something to the bank | P-256 ECDSA | HMAC-SHA-384 with the key only the two share | FIPS 198 |
| Links between servers | none required | **TLS 1.3 with X25519 + ML-KEM-768 or nothing** | SP 800-227 |
| Unusual payments | fixed limits | the same limits, and a **machine-learning guard** inside the bank | |

| Attacker | Result |
|---|---|
| Records SMS now, has a quantum computer later | safe: ML-KEM-768 holds |
| Breaks ML-KEM one day | safe: P-256 holds, as it did in 0.5.1 |
| Inside the platform, or steals all its keys | reads no code, makes no code, cannot say "ready", "removed" or "moved" to a SIM, cannot put a key of its own under a bank's name |
| Inside the card issuer's computer after the cards are out | the same: it has no customer's key. With the optional issuer key it could spoil a bank's entry, so new setups with that bank fail |
| Quantum computer forging bank or platform signatures | ML-DSA |

### Who has which key

| Key | Where | With it alone a thief could | Read a code? |
|---|---|---|---|
| The customer's bank key | that SIM and that bank | read and forge that bank's codes for that customer | yes, that is what it is for |
| Card secret, PIN | that SIM only | nothing without the card | no |
| Bank's setup key pair | that bank | open recorded setups with that bank, and so its customers' keys | **yes**: guard it like the list below |
| Bank's list of customer keys | that bank | read and forge that bank's codes | **yes**. The bank makes the codes, so it must guard this list like the codes themselves |
| Platform's own two keys | a file closed with a passphrase | send false events to banks; read the platform's disk (numbers, not codes) | no |
| Issuer key, optional | the card issuer | spoil or add entries in the list of banks on cards made that way | no |

## 2. Can a SIM do this?

The applet contains ML-KEM-768 key encapsulation written for Java Card 3.0.5 Classic (bytes and 16-bit numbers only). It
gives the same bytes as BouncyCastle in `MlKemTest`, and it converts to a CAP file for the 3.0.5 target. P-256 uses the card's own `KeyAgreement`,
which 0.5.1 needed too.

**What is not known until it runs on a real card:**

- **Time.** Rough expectation: seconds to tens of seconds for the ML-KEM step, once per bank, while the SIM says it is setting
  up. The step costs about 21 million bytecodes (counted), since it uses no look-up tables. Opening a code uses only AES and SHA-384 and should be
  faster than in 0.5.1. `CardProbe` estimates both, `CardBenchmark` measures both.
- **Memory.** About 25 KB of program on the card (the CAP file is 73 KB, but most of it is not loaded onto the SIM), about 28 KB of records, bank
  list and buffers, and 2.7 KB of RAM (5.5 KB until 22 December 2026). All screens of 0.5.1 fit, Bangla included. RAM is the tight one: the common J3R180
  developer card has 3.2 to 4.1 KB (docs/LAB_SETUP.md). An incoming message waits in permanent memory as it came, sealed, and is opened in
  RAM only; the ML-KEM step works in the memory of the screens, which are empty then, and wipes it.
- **Side channels.** The ML-KEM code has no branch, no table look-up and no division that depends on a secret. `MlKemLeakTest`
  records every step and every memory position for different secrets and compares them; the earlier table version fails it. A test on a
  computer cannot see a chip's power use, so a certification laboratory must still measure a real card. A card whose operating system has ML-KEM built in
  is the other way: Java Card 3.2 adds the API as a preview.
- **SMS.** A setup takes 13 SMS to the SIM and 9 back, 22 in all, once per bank, plus the status. On the virtual GSM network that takes about 1 minute
  45 seconds, because phones send and receive SMS one at a time. A code stays at one SMS.

## 3. AI-driven protection: the guard

`sotp-guard` looks at each payment before a code is sent: amount against this customer's habit, hour, new payee, time since
the SIM, setup or PIN changed, codes in the last hour, wrong codes, payees today. An isolation forest in plain Java scores how unusual the
whole is. Fixed rules sit beside it.

- **It can only make the bank stricter.** It says allow, ask the customer another way, or hold. It never opens a code, never
  replaces the PIN, and never lifts a limit.
- Every stop has a reason a person can read.
- Payments under Tk 1,000 are not stopped just for being unusual.
- It runs inside the bank. No customer data goes to an outside AI service.

**It has only seen made-up data.** On made-up payments it questions 0.55% of ordinary ones, all SIM-swap cash-outs, all mule bursts,
74% of scam-call payments and **none** of the slow, careful thefts. Those figures say the code works. They say nothing about real
customers. A bank must train it on its own history, watch it silently first, and set its own thresholds.

**Slow theft.** `SlowTheftWatch` looks at the last 30 days instead of one payment: how often and how much goes to new payees, against
what this customer usually does. On made-up customers it wrongly questions 0.9% in a month. Within a month it notices 87% of thieves who pay a new
mule every day, half of them within 10 payments, 47% of those who do it every second day, and 4% of those who do it weekly. The first
ordinary-looking payment of a thief cannot be told from a real one; the watch limits how much goes before someone asks.

## 4. AI-driven attacks

| Attack | What stops or limits it |
|---|---|
| Cloned voice: "read me the code" | amount and payee are shown before the PIN; "Never tell anyone this code"; the guard asks for a second check |
| Cloned voice: "approve the move" | the first large payment after a move needs a check another way |
| Fake bank page relaying codes | the SIM shows the bank's payee, not the page's; three minutes, one use |
| SIM swap with forged papers | 48-hour limit that belongs to the number and survives off, on and new setups |
| Bots guessing or flooding | one try per setup code; limits per account; PIN three tries |
| Text that pretends to be a bank | only the bank's own key can put wording on the SIM; look-alike bank names are refused; texts carry the caller's own name |
| Reading traffic | fixed message sizes hide amount and payee; that a code was sent, and to which number, still shows |

## 5. What differs from the finalized system besides the algorithms

Everything not in this list works as in 0.5.1. Each line says why it stays.

| Difference | Why |
|---|---|
| The bank keeps one shared key per customer; in 0.5.1 it kept only the SIM's public keys | forced: a post-quantum key pair for every message adds 8 SMS to every code |
| A setup takes 22 SMS | forced: post-quantum keys are large |
| The platform checks the bank's signature on a setup, and the card issuer's computer checks the one on the list of banks; in 0.5.1 the SIM did both | forced: one ML-DSA signature is 3,309 bytes. The bank now sees through the setup proof whether the SIM was told the right account and rules |
| "Ready", "removed", "blocked" and "moved" carry a tag from the bank, and the bank seals the question about a move | closes an attack: before, the platform or anyone who could send such an SMS could show them |
| At most 3 setup questions in a row that no bank accepted | closes an attack: endless false questions |
| Simple mode, where the platform sealed the code, is gone | closes an attack: the platform could read and make codes |
| The 48-hour limit belongs to the number; limits on codes, setup codes and reports; a slot belongs to one account | close attacks shown in `RedTeamTest` |
| TLS on every link, a role in every certificate, signed events, encrypted disk, a real sign-in on the portal | close attacks shown in `RedTeamInfraTest` |
| The guard | the AI-driven part that was asked for |
| At most 3 "Add a bank" requests per number per hour | closes a nuisance: anyone with the phone could flood a bank |
| Extending the list of banks on a card already sold | optional and **off** unless the card issuer loads a key for it |
| "Change PIN" shows once there is a PIN; long lists go on to a second screen | small repairs |

**What an extra key on the platform would have added, and why it is not there.** An earlier draft (3.0) had a second key per SIM, on the platform. It
would have helped in two cases. Without it:

1. **Codes rest on one combined lock.** Someone who breaks ML-KEM-768 *and* P-256 and has recorded the setup SMS can read that customer's codes. Breaking
   one of them is not enough.
2. **Someone who can send SIM-data SMS to a phone can show a false setup question,** three at most. It gives them no code and no key: the answer goes to the
   real bank, which refuses it. The operator must accept SIM-data SMS only from the platform's connection, which also stops the question itself.

## 6. Still open

| Item | Why | Next step |
|---|---|---|
| Speed and memory on real SIMs | only a real card tells | gate #18 with `CardProbe` and `CardBenchmark` |
| SIM-data SMS from others | the operator decides who may send them | put the filter in the operator agreement (#38) |
| An SMS centre without ML-KEM | `--smpp-tls classical` protects against today's attackers only | contents are sealed anyway; ask the operator for TLS 1.3 with X25519MLKEM768 |
| A SIM's report proves nothing to a court | HMAC: the bank could have made it too | accept, or add hash-based signatures later |
| Someone who can inject SMS from the customer's number can waste a setup code | the network decides who may send; the same was true in 0.5.1 | a repeat works; limits are in place |
| The portal's password and code can be typed into a false page | true of every typed code | passkeys, the bank's step. What a thief can do there is limited: no key or PIN passes through the portal |
| Slow theft of one ordinary payment a week | it looks like normal life | the bank's own history may show more |
| Personalisation in the lab is in the clear | lab only | the card issuer's secure channel; `ant cap` switches lab commands off |
| Outside review | we checked our own work | an independent laboratory before any pilot |

## 7. Patent

Claims in Addendum B must follow 3.1 before filing. New against 0.5.1: a key agreed by an **ML-KEM encapsulation made on the SIM together with an
elliptic-curve agreement**, held by the SIM and the bank only; a SIM that shows "ready", "removed" or "moved" **only with a tag the bank makes with that
key**; a setup proof that also covers **what the SIM was told**; and a platform that **cannot seal anything**. A key per SIM shared with the platform is
no longer part of the design.
