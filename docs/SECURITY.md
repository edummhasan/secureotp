# Security of SecureOTP Classic-384 1.0

22 December 2026. The owner asked for the old SIM-only version with P-384 and AES-256, under its own name. This page says what
that gives, what it does not, and what is still open.

## 1. Not quantum-safe

**P-384 falls to a large quantum computer, as P-256 does.** AES-256 and SHA-384 do not. Someone who records SMS today and gets such
a computer later could open the recorded messages. The codes in them are worthless after three minutes, but amounts and payee names are
readable. Someone who has the computer while the system is in use could pose as a bank.

NIST's transition plan ([IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)) deprecates elliptic-curve keys, P-384
included, after 2030 and **disallows them after 2035**. For a system meant to run beyond that, use the post-quantum version.

## 2. What changed against 0.5.1

| Job | 0.5.1 (protocol 2.0) | Classic-384 |
|---|---|---|
| Key pairs of the SIM, the banks and the platform | P-256 (128-bit strength) | **P-384** (192-bit strength) |
| Sealing a code | AES-128-CCM, 8-byte tag | **AES-256-CCM**, 16-byte tag |
| Hash and key derivation | SHA-256 | **SHA-384** |
| Links between servers | TLS, or none | TLS 1.3 with P-384 and AES-256, or no start |
| Who can seal a code | anyone who had the SIM's public key, the platform included | only the bank: its shared key is mixed into every message |
| Bank's key stolen | recorded codes stay closed | the same |

Against today's attackers P-256 with AES-128 was not broken and is not now. The larger keys give more margin; most of the real improvement
comes from the red-team fixes in section 3.

The system's strength is 192 bits, set by P-384. AES-512 does not exist, and P-512 or P-1024 are not standard curves; P-521 is, but few SIMs
have it and it would make messages longer still.

## 3. Attacks tried

The attacks found on version 2.1 in the December review were tried on this edition. Each is a test that passes only if the attack
fails (`RedTeamTest`, `RedTeamInfraTest`, `InsiderTest`, `SmsLinkTest`, `LinkSecurityTest`).

| Attack | Result here |
|---|---|
| Turn SecureOTP off and on, set up again, or set up first after a SIM swap, to escape the 48-hour payment limit | fails: the limit belongs to the number |
| Two banks setting up at once get the same place on the SIM | fails |
| A bank uses up another bank's ticket | fails |
| Starting a setup switches off the working one | fails |
| Guess codes without end | stops after 5 codes in 10 minutes |
| The platform puts a code and payee of its choice on the bank's screen | fails: it has no key |
| One bank resets the PIN unnoticed by the others | the others are told and limit payments |
| Cash-out just after the customer reported fraud | payments above Tk 5,000 are refused for 48 hours |
| Open node port, forged SMS parts, texts in another bank's name | fail |
| A key slipped in under a bank's name before SIMs are made | fails: banks sign their entry, the card issuer checks |
| A false "ready", "removed" or "moved" from inside the platform | fails: the SIM wants the bank's tag |
| Old setup messages sent again to pester the customer | at most three questions; the working bank is untouched |
| A weaker TLS connection forced on a link | refused |

**Found while building this edition:** the encrypted records on the SIM used one byte of the record number for the keystream, and
the new version has more than 256 records, so two records could have shared a keystream. It uses two bytes now.

**Not carried over** from the post-quantum version, because it belongs to that version or needs a key this edition must not have: the
machine-learning fraud guard and slow-theft watch, and adding banks to SIMs in use.

## 4. What a thief of each key could do

| Key | Where | With it a thief could | Read a code? |
|---|---|---|---|
| Card secret, K_sign, K_box, PIN | the SIM only | (a laboratory attack on one stolen SIM) | that SIM's |
| Bank's P-384 private key | the bank, in software | pose as that bank to its SIMs: seal codes and wording, start setups. The bank must change its key, **which needs new SIMs** or the issuer's card management | recorded codes: **no**. A code is made by the bank, so whoever controls the bank's servers sees new ones |
| Platform key file | the platform, in software | sign false events to banks, and a false list of banks, which the card issuer refuses | **no** |
| Card issuer's list of bank keys | the issuer | nothing: public keys. An issuer who swaps one can put a false bank on new SIMs | no |

No key hardware (HSM) is needed or used. The owner decided that on 22 December 2026.

## 5. Still open

| Item | Why | Next step |
|---|---|---|
| Not run on a real SIM | jCardSim only. One P-384 operation opens a code and four make a setup | `CardProbe`, then `CardBenchmark` on real cards (#18, #19) |
| Not every SIM has P-384 | see [LAB_SETUP.md](LAB_SETUP.md) | ask the SIM vendor in writing before ordering |
| Two SMS per code | the 97-byte public key | twice the SMS cost, and both must arrive. With P-256 one was enough |
| The list of banks is fixed when a SIM is made | same as 0.5.1 | plan which banks join before ordering SIMs |
| Slow, careful theft by someone who holds the phone and the PIN | looks like normal life | the bank's own fraud checks |
| Side channels | the card's own P-384 and AES do the secret work; a test on a computer cannot see a chip's power use | a certified card, and a laboratory check |
| Personalisation in the lab is in the clear | lab only | the card issuer's secure channel; `ant cap` switches lab commands off |
| Outside review | we checked our own work | an independent laboratory before any pilot |

## 6. Patent

The claims of 0.5.1 (the SIM makes the key pairs, and only public halves leave it) describe this edition. Two details are new and the patent agent should
see them: the bank's shared key is mixed into every message key, and the SIM says "ready" only with a tag the bank makes with that key.
