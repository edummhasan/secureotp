# Post-quantum and AI-driven security (protocol 3.0)

22 December 2026. The owner asked for the old security to be replaced by a post-quantum one with post-quantum
encryption, decryption and keys, and AI-driven protection. This replaces the hybrid of 15 December (2.1), which kept P-256
on the SIM.

## 1. What protects what

| Job | Before (2.1) | Now (3.0) | Standard |
|---|---|---|---|
| Agree a key between bank and SIM | P-256 ECDH, for every message | **ML-KEM-768**, once per setup | FIPS 203 |
| Seal a code | AES-256-CCM, 8-byte tag | AES-256-CCM, 16-byte tag, a new key per message | FIPS 197, SP 800-38C |
| Bank approves a setup | P-256 ECDSA | **ML-DSA-65** | FIPS 204 |
| Platform signs catalog and events | P-256 ECDSA; events unsigned | **ML-DSA-65**; every event signed | FIPS 204 |
| SIM proves something to the bank | P-256 ECDSA | HMAC-SHA-384 with the key only the two share | FIPS 198 |
| Links between servers | TLS, or none | **TLS 1.3 with X25519 + ML-KEM-768 or nothing** | SP 800-227 |
| Platform keys derived from one master | HMAC-SHA-384 | the same, now for every key the platform has | |

| Attacker | 2.1 | 3.0 |
|---|---|---|
| Records SMS now, has a quantum computer later | safe | safe |
| Inside the platform | could put a code and payee of its choice on the bank's screen | cannot seal a code at all, and cannot put its own key under a bank's name: banks sign their entry and only the card issuer can change a SIM's list |
| Breaks into the platform program | could take SIM keys and the signing key from its memory | finds no keys there: they are in a separate key service. While inside it can still ask for notices, never for a code |
| Quantum computer **and** inside the platform | open | safe: ML-KEM still holds |
| Breaks ML-KEM one day | not used | still needs the SIM's own AES key |
| Quantum computer forging bank or platform signatures | possible | ML-DSA |

A code is worthless three minutes after it is sent, so recorded codes were never the main danger. The gain is against an
attacker who can break P-256 while the system is in use, and against the platform itself.

## 2. Can a SIM do this?

The applet contains ML-KEM-768 key encapsulation written for Java Card 3.0.5 Classic (bytes and 16-bit numbers only). It
gives the same bytes as BouncyCastle in `MlKemTest`, and it converts to a CAP file for the 3.0.5 target.

**What is not known until it runs on a real card:**

- **Time.** Rough expectation: seconds to tens of seconds for the ML-KEM step, once per bank, while the SIM says it is setting
  up. The step costs 20.4 million bytecodes (counted), since it no longer uses look-up tables. Opening a code uses only AES and SHA-384 and should be faster than before. `CardProbe` estimates both, `CardBenchmark`
  measures both.
- **Memory.** The CAP is about 55 KB, with about 29 KB of records, bank list and buffers, and about 5 KB of RAM. RAM is the tight one on a SIM.
- **Side channels.** The ML-KEM code has no branch, no table look-up and no division that depends on a secret. `MlKemLeakTest`
  records every step and every memory position for different secrets and compares them; the earlier table version fails it. A test on a
  computer cannot see a chip's power use, so a certification laboratory must still measure a real card. A card whose operating system has ML-KEM built in
  is the other way: Java Card 3.2 adds the API as a preview.
- **SMS.** A setup takes about 22 SMS (13 to the SIM, 9 back) plus the status. On the virtual GSM network a setup takes about 1 minute 45 seconds, because phones send and receive SMS one at a time. A code stays at one.

If real cards turn out too slow, the fall-back is AES-only setup keys from the platform. That is also quantum-safe, but the
platform could then read codes. It is not built.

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

## 5. Still open

| Item | Why | Next step |
|---|---|---|
| Speed and memory on real SIMs | only a real card tells | gate #18 with `CardProbe` and `CardBenchmark` |
| The platform's keys are in software | the owner's decision: no key hardware | accepted, see the table below |
| The key service believes the first keys it is given for a bank | someone inside the platform on the day a bank joins could give their own. SIMs refuse that bank's setups then, since the card issuer checks the bank's own signature | compare the key's fingerprint with the bank when it joins |
| An SMS centre without ML-KEM | `--smpp-tls classical` protects against today's attackers only | contents are sealed anyway; ask the operator for TLS 1.3 with X25519MLKEM768 |
| A SIM's report proves nothing to a court | HMAC: the bank could have made it too | accept, or add hash-based signatures later |
| Someone who can inject MO SMS from the customer's number can delay a setup | the network decides who may send | a repeat works; limits are in place |
| The portal's password and code can be typed into a false page | true of every typed code | passkeys, the bank's step. What a thief can do there is limited: no key or PIN passes through the portal |
| Slow theft of one ordinary payment a week | it looks like normal life | the bank's own history may show more |
| Personalisation in the lab is in the clear | lab only | the card issuer's secure channel; `ant cap` switches lab commands off |
| Outside review | we checked our own work | an independent laboratory before any pilot |

### Keys outside the SIM, all in software, and what a thief could do

| Key | For | With it alone a thief could | Read a code? |
|---|---|---|---|
| Platform master (makes every SIM's key and the platform's signing key) | protects setup messages and notices; second lock on the bank key; signs events to banks | send false setup prompts and "removed" notices, and false events to banks | no |
| Card issuer's master | adds banks, or new bank keys, on SIMs in use | with a way to send SIM messages: spoil a bank's entry, so that new setups fail | no |
| **Both masters, and control of the SMS path** | | stand between SIM and bank at a **new** setup: the short setup code can then be guessed from the proof | **yes, for customers set up from then on.** Not for those already set up |
| Bank's ML-KEM private key | the bank's end of a setup | nothing without the slot keys | with the platform master and recorded setup SMS: yes |
| Bank's list of customer keys | sealing codes | read and forge that bank's codes | **yes**. The bank makes the codes, so it must protect this list like the codes themselves |

The keys of a SIM itself, its card secret and the PIN are nowhere else.

**Against the first SIM-only design (2.0, reference 0.5.1).** There, each SIM made key pairs from its card secret and only public halves left it:
the platform had no customer key and the bank kept no secret per customer. 2.1 added a key per SIM on the platform. 3.0 replaced the key pairs, since
P-256 falls to a quantum computer and a post-quantum key pair per message needs 8 more SMS per code. So the SIM now makes the secret and sends it once to
the bank, which must keep it.

## 6. Patent

Claims in Addendum B cite the ECDH and pre-shared-key design. The patent agent should see 3.0 before filing: a key agreed by an
**ML-KEM encapsulation made on the SIM and combined with a per-SIM key**; a SIM that shows "ready" **only with
a tag the bank makes with that key**; and a platform that **cannot seal a code**.
