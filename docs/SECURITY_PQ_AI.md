# Post-quantum and AI attacks (protocol 2.1, hybrid)

Decided 15 December 2026: **hybrid**. Keep the SIM's own keys and add a 256-bit key per SIM from the platform HSM.
A code can be opened only by someone who has **both**.

## 1. What changed from 2.0

| | 2.0 | 2.1 (hybrid) |
|---|---|---|
| Keys on the SIM | card secret, slot ECDH/ECDSA keys | the same, plus **SIM PSK** (32 bytes, loaded at personalisation) |
| Message key (OTP, status, move request) | HKDF-SHA-256(ECDH), AES-128-CCM | **HKDF-SHA-384**(salt = slot PSK, ikm = ECDH), **AES-256-CCM** |
| Setup proof | HMAC-SHA-256, key from ECDH + setup code | **HMAC-SHA-384**, key from ECDH + setup code + slot PSK |
| Plain MT (ACTIVATE, UNLOCK) | bank ECDSA only | bank ECDSA **+ 16-byte MAC** under the slot PSK |
| MO (setup proof, fraud report, move answer) | ECDSA by the SIM | ECDSA **+ 16-byte MAC** under the slot PSK |

Key hierarchy:

    PSK master (in the HSM, never leaves)                      -- Hsm.simPsk
      SIM PSK   = HMAC-SHA-384(master, "SOTP v3 SIM psk" || sim_id)[0..32]   -> loaded into the SIM once
        slot PSK  = HKDF-SHA-384(SIM PSK, "SOTP v3 slot psk" || sid || ver, 32) -> given to that bank only
          message key = HKDF-SHA-384(salt = slot PSK, ikm = ECDH(eph, K_box), "SOTP v3 box" || eph || box_pub, 32)
          MAC         = HMAC-SHA-384(slot PSK, "SOTP-MAC" || sim_id || message)[0..16]

A bank gets only its own slot's PSK (in `slot.activated`, over the bank link), never the SIM PSK, so one bank
cannot read another bank's codes.

## 2. Why both are needed

| Attacker | Has | Lacks | Result |
|---|---|---|---|
| Records SMS today, quantum computer later ("harvest now, decrypt later") | every public key, so every ECDH secret | slot PSK | cannot open codes |
| Inside the platform (classical) | slot PSK (it can derive it) | the SIM's ECDH key (never leaves the SIM) | cannot open end-to-end codes |
| Fake SMS / SIM-box injecting messages | nothing | PSK | dropped: bad tag or bad MAC, counter not advanced |
| Quantum + platform insider | both | nothing | **not covered**; this is the residual risk of hybrid |

Symmetric keys are 256-bit, so Grover's algorithm leaves about 128 bits of security. HKDF/HMAC with SHA-384 meet
the advice given. The card needs `MessageDigest.ALG_SHA_384` and AES-256 (common on Java Card 3.0.4+; to be confirmed
on the 3 card models in tier 2a).

## 3. What is not post-quantum yet, and the plan

| Item | Today | Risk | Next step |
|---|---|---|---|
| Bank signatures checked by the SIM (ACTIVATE, UNLOCK, wording) and the catalog root signature | ECDSA P-256 | a quantum attacker could forge them | already backed by the PSK MAC (ACTIVATE, UNLOCK) or the PSK seal (wording), so an outsider still fails. Later: **LMS** (RFC 8554, hash-based) for the catalog root, which the SIM can check with SHA-256 only |
| Bank-to-platform link | TLS (planned) | harvest-now of slot PSKs in transit | **hybrid ML-KEM TLS** (X25519MLKEM768) for the bank API, mutual TLS |
| Platform HSM | SoftHSM2 / PKCS#11 | none for the PSK (symmetric) | ML-DSA for platform-to-bank webhooks once the HSM supports FIPS 204 |
| PSK delivery to the SIM | lab APDU (INS 20 P1=07) | lab only | production: wrapped by the HSM for the personalisation bureau, or SCP03 (AES-256) |
| Python reference and frozen vectors | protocol 2.1 (reference 0.6.0, `v21_hybrid` vectors) | none: Java and Python agree byte for byte | done 16 December 2026 |

## 4. AI-driven attacks

AI makes social engineering cheap, fluent and personal. What SecureOTP does about each:

| Attack | How AI helps the attacker | What stops or limits it |
|---|---|---|
| Voice deepfake / scam call: "read me the code" | cloned voice of bank staff or family, scripts that adapt in real time | the code screen shows **amount and payee before the PIN**; built-in wording ends "Never tell anyone this code"; "I didn't request this" needs no PIN and reaches the bank signed |
| Phishing SMS / site relaying codes in real time | perfect Bangla/English text, cloned bank pages, bots that relay instantly | codes never arrive in the Messages inbox; the PIN screen names the real payee from the bank, not the phishing page; codes live 3 minutes, single use |
| Fake "bank wording" | AI writes convincing text ("call 01... to stop fraud") | a bank's own wording must be **signed by that bank**; the SIM puts the **catalog name** first; unsigned wording is dropped (WordingTest) |
| SIM-swap fraud with AI-made ID documents | forged NID images, deepfake video KYC | 48-hour cooling-off with payment limit after a swap; the old SIM, if alive, must approve a move with the PIN; "not me" on the old SIM blocks the new SIM (HandoverTest) |
| Automated guessing of setup codes or PINs | bots at scale | one try per setup code at the bank; PIN 3 tries on the SIM, then only an in-person bank unlock |
| AI analysis of traffic metadata | learns who banks where, when | alerts show the bank name only on the phone; payloads are sealed; (open) padding to a fixed length to hide amount/payee size |

Further steps (not built): pad sealed messages to fixed lengths; let banks flag high-risk payees so the SIM adds a
fixed warning line; rate-limit `startRegistration` per number; tell the customer on the SIM when a bank is being set
up on another SIM (the old SIM already sees the move request).

## 5. Patent (Addendum B)

A small addition for the patent agent: a dependent claim where **the message key is derived from both an
ephemeral-static ECDH secret with a key generated on the SIM and a pre-shared symmetric key provisioned to the SIM
from a hardware security module, diversified per service**, and where **messages without a valid MAC under that
diversified key are discarded by the SIM before any display**. Addendum B must be reviewed by the patent agent before
filing; the repository stays private until then.
