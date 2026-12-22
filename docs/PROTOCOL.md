# SecureOTP-SIM protocol, version 3.0

22 December 2026. Implemented in Java (`sotp-protocol`, `sotp-applet`). **Confidential until the patent application is
filed.** Where this text and the code disagree, `testvectors/v30.json` decides and the text is corrected. The older
protocols are in [PROTOCOL_2.md](PROTOCOL_2.md); reasons and limits are in [SECURITY_PQ_AI.md](SECURITY_PQ_AI.md).

**In one paragraph.** At setup the SIM makes a fresh secret and sends it to the bank inside an ML-KEM-768 ciphertext.
From then on that bank and that SIM share an AES-256 key which nobody else has, the platform included. Every code is
sealed with it. There are no elliptic curves anywhere on the SIM or in a message. The platform can move, remove and
announce, but it cannot make up a code, read one, make a SIM say "ready", or put a key of its own under a bank's name. SecureOTP delivers and shows codes only;
the bank confirms payments itself.

All integers are big-endian. `||` joins bytes. `H(x)` is SHA-384. `HMAC` is HMAC-SHA-384 and `HKDF(salt, ikm, info)` is
HKDF-SHA-384 with 32 bytes out; no salt means 48 zero bytes. `who = sim_id(8) || sid(4) || ver(1)`: one service, on one
SIM, in one key version.

## 1. Layers

| Layer | To the SIM (MT) | From the SIM (MO) |
|---|---|---|
| Bearer | SMS-DELIVER, PID 0x7F (USIM data download), DCS 0xF6 (8-bit, class 2) | SMS-SUBMIT from SEND SHORT MESSAGE, DCS 0x04, to the short code |
| Card | ENVELOPE (SMS-PP DOWNLOAD) | proactive SEND SHORT MESSAGE |
| OTA | TS 31.115 command packet, TAR `534F54`. Lab: SPI 00 00 | none |
| SOP | header, then sealed or MAC-protected body | header, body, MAC |

A SecureOTP message never appears in the Messages inbox. Long messages use SMS concatenation (IEI 00).

## 2. Keys

| Key | Held by | How it is made |
|---|---|---|
| Master (48 B) | the platform's key service, from a key file closed with a passphrase. No hardware | random, used only through HMAC |
| Issuer master (48 B) | the card issuer's personalisation system. The platform never has it | random |
| **Issuer key (32 B)** | card issuer, that SIM | `HMAC(issuer master, "SOTP v4 issuer" || sim_id)[0..32]`, loaded at personalisation |
| SIM key (32 B) | key service (derives it), that SIM | `HMAC(master, "SOTP v4 SIM psk" || sim_id)[0..32]`, loaded at personalisation |
| Slot key (32 B) | derived by the platform's key service and the SIM; given to that bank only, closed with its ML-KEM key (section 4) | `HKDF(-, SIM key, "SOTP v4 slot psk" || sid || ver)` |
| Platform key (32 B) | platform, SIM | `HKDF(-, SIM key, "SOTP v4 platform" || sid || ver)` |
| **Bank key (32 B)** | **that bank and that SIM, nobody else** | `HKDF(slot key, ML-KEM secret, "SOTP v4 bank" || who || H(ek || ct))` |
| Card secret (32 B) | SIM only | random at install; encrypts the SIM's own records |
| SecureOTP PIN | SIM only | chosen at the first setup, 3 tries |
| Bank ML-KEM-768 key | the bank; its hash is in the catalog | `ek` is 1,184 bytes |
| Bank ML-DSA-65 key | the bank | signs its own catalog entry and its activations |
| Platform ML-DSA-65 key | derived from the master, used in the key service | signs the catalog and every webhook |

To open or forge a code an attacker needs the ML-KEM secret **and** the slot key. Breaking ML-KEM alone, or sitting inside
the platform alone, is not enough. After setup the SIM keeps the bank key (encrypted under its card secret) and forgets
the ML-KEM secret.

## 3. Catalog

`catalog = count(2) || for each bank: name_len(1) || name(UTF-8) || H(ek)[0..32]`, signed by the platform with ML-DSA-65
over `"SOTP-CATALOG-4" || catalog`. **Each bank signs its own entry** with its ML-DSA-65 key, over
`"SOTP-ENTRY-4" || name_len(1) || name || H(ek)[0..32]`. The card issuer has every bank's ML-DSA-65 public key **from the bank itself**, not
from the platform. Its personalisation system checks the platform's signature and every bank's, refuses an entry without one, then
gives the catalog to the SIM with `HMAC(SIM key, "SOTP-CATALOG-4" || catalog)[0..32]`, which the SIM checks before it locks. A SIM therefore needs no
signature check: ML-DSA signatures are 3,309 bytes and slow to check on a card. `name_idx` is the position in the catalog. The SIM has room
for 12,000 bytes: 256 banks with names of 13 bytes on average.

**Adding a bank, or changing a bank's ML-KEM key, on a SIM already issued.** One SMS, made by the card issuer:

```
CATALOG_ENTRY  MT   header || name_idx(2) || name_len(1) || name (1 to 40 bytes) || H(ek)[0..32] || mac(16)
               mac = HMAC(issuer key, "SOTP-ENTRY-4" || sim_id || everything before the mac)[0..16]
```

The issuer checks the bank's signature first. The platform only carries the message. The SIM checks the MAC, and that the
counter in the header is higher than the last one it accepted from the issuer. `name_idx` equal to the number of entries adds
one; a lower one replaces the hash, and only if the name is the same. Bank keys already agreed stay valid; the new hash counts from the next setup.

**Personalisation** ends with: SIM key, issuer key (step 8), catalog and its MAC, then lock. A SIM without an issuer key does not lock.

## 4. Setup

```
BANK_KEY       MT, MAC   4 parts, 3 SMS each: sid(4) ver(1) name_idx(2) part(1) || 296 bytes of ek
ACTIVATE_SLOT  MT, MAC   sid(4) ver(1) || name_idx(2) hint(4) policy(1)                              1 SMS
SLOT_PROOF     MO, MAC   ct(1088) || proof(32)                                                       9 SMS
SLOT_STATUS    MT, sealed with the platform key: status(1), then confirm_tag(16) for ready and cooling
```

1. The bank checks its customer, issues a setup code of 6 to 8 digits through its own channel and keeps it. It signs
   `"SOTP-ACTIVATE-4" || who || name_idx(2) || slot(1) || hint(4) || policy(1) || H(ek)[0..32]` with ML-DSA-65. The platform
   checks the signature. It never sees the setup code.
2. The SIM collects the four key parts, in any order, and accepts them only if their hash is the one in its catalog. It asks
   for the setup code and, for the first bank, a new PIN twice. A setup that arrives while the screen is busy waits.
3. The SIM encapsulates to `ek`, derives the bank key, and sends the ciphertext with
   `proof = HMAC(HKDF(setup code, bank key, "SOTP v4 slot proof"), "SOTP-SLOT-4" || who || H(ct))[0..32]`.
4. The platform passes ciphertext, proof and slot key to the bank (`slot.activated`). It can check neither. The slot key
   travels closed with the bank's own ML-KEM key: `ct'(1088) || AES-256-CCM(k', 13 zero bytes, slot key)`, 48 bytes with its tag,
   `k' = HKDF(-, ML-KEM secret', "SOTP v4 slot key wrap" || who || H(ek || ct'))`. The ML-KEM randomness is
   `HMAC(slot key, "SOTP v4 slot key wrap" || ek)[0..32]`, so every node of a cluster makes the same bytes, and `k'` seals only this one value.
5. The bank decapsulates, derives the same bank key, and checks the proof with the code it issued. One try per code. If it
   fits, the bank calls `confirmSlot` with `confirm_tag = HMAC(bank key, "SOTP-READY-4" || who)[0..16]`.
6. The SIM says "ready" only if that tag is right. A platform that skips the bank cannot produce it.

`H(ct)[0..16]` names a slot's key without revealing it. The platform returns it with every ticket and the bank compares.

## 5. Messages

Header, 11 bytes: `version(1)=03 || type(1) || slot(1) || counter(4) || time(4)`. Counters to the SIM only go up.

**Sealed (MT):** `header || salt(16) || AES-256-CCM(k, nonce, body, aad = header || salt) || tag(16)` with a key used once,
`k = HKDF(salt, key, "SOTP v4 msg" || who || header)`. The nonce is `00 || slot || counter(4) || type || 00*6`. `key` is the bank key
for codes and unlocks, the platform key for the rest. The SIM uses the key that belongs to the type, so a message sealed
with the wrong one does not open.

**MAC (MT in the clear, and all MO):** 16 bytes, `HMAC(slot key, "SOTP-MAC-4" || sim_id || message)[0..16]`.

| Type | Name | Way | Protected with | Body |
|---|---|---|---|---|
| 01 | ACTIVATE_SLOT | MT | MAC | section 4 |
| 02 | SLOT_PROOF | MO | MAC, proof for the bank | section 4 |
| 03 | OTP_DELIVER | MT | **bank key** | 45 bytes, or 45 + 162 with the bank's wording. Always these two sizes |
| 06 | FRAUD_REPORT | MO | MAC, tag(32) for the bank | reason(1) ref(4), tag over `"SOTP-MO-4" || who || header || body` |
| 08 | REVOKE_SLOT | MT | platform key | 01 |
| 09 | UNLOCK | MT | **bank key** | 01; the SIM then asks for a new PIN twice |
| 0E | HANDOVER_REQUEST | MT | platform key | kind(1) new_sim_id(8) new_key_name(16) text |
| 0F | HANDOVER_RESPONSE | MO | MAC, tag(32) for the bank | decision(1): 1 approve, 3 not me; tag over `"SOTP-HANDOVER-4" || who || counter(4) || request[0..25] || decision` |
| 10 | SLOT_STATUS | MT | platform key | 1 ready, 2 ready with limits (both with confirm_tag), 3 waiting for the old SIM, 4 blocked, 5 code wrong, 6 moved |
| 12 | BANK_KEY | MT | MAC, hash in the catalog | section 4 |
| 13 | CATALOG_ENTRY | MT | MAC with the **issuer key** | section 3 |

The code body is `digits(1) otp(4, BCD) ttl(2) amount_poisha(4) currency(1) text ref(4)`, filled with zeros to 45 bytes, so the
length of an SMS says nothing about the amount or the payee. The bank's own wording is optional, up to 160 characters
(70 in Bangla), with `{code}` exactly once; the SIM puts the catalog name in front. A code is one SMS, or two with the
bank's wording.

## 6. Moving, removing, unlocking

**Another SIM while the old one answers.** After the bank accepts the setup on the new SIM, the old SIM asks "move
SecureOTP to a new SIM?". *Approve* needs the PIN. *I didn't request this* does not, and blocks the new SIM at once. The
old SIM's tag is made with the old bank key, so only the bank can check it, and the platform waits for the bank's
`confirmEndpointChange` before it moves anything.

**Same number, new SIM (SIM swap).** The new SIM works in a 48-hour cooling-off that belongs to the **number**. Turning
SecureOTP off and on, setting up again, or setting up for the first time just after a swap does not shorten it.

**Turned off online.** The bank falls back to its own weaker method, so its payments stay limited for 48 hours.

**PIN locked.** Any bank on the SIM can send UNLOCK after an in-person check. Because one PIN guards all banks, the
platform tells the others (`sim.pin_reset`) and they limit payments for 48 hours.

**A new bank key for one SIM.** A new setup with the next key version. The working key stays in use until the bank accepts the new one.

## 7. Bank API

`startRegistration`, `activationToSign`, `registrationSim`, `institutionConfirm`, `confirmSlot`, `rejectSlot`,
`confirmEndpointChange`, `prepareOtp` and `prepareUnlock` (each reserves a header and returns ticket, header and key name),
`deliverPrepared` (the bank's sealed bytes), `rekeySender` (a new ML-KEM key with the bank's signature over its entry), `revoke`, `sendInboxText`, `slotState`. Every call is checked against the bank
that makes it. There is no call through which the platform can seal a code, and none that returns a SIM's key.

Inside the platform, everything that needs a key is a request to a separate process, the key service (`PlatformKeys`): seal a notice,
add or check a slot MAC, wrap a slot key for its bank, sign the catalog or a webhook. It answers only for the message types in
section 5 that carry the platform's protection, and never returns a SIM key.

Webhooks carry `SOTP-Signature: t=<time>,v1=<ML-DSA-65>` over `"SOTP webhook v1" 00 event id 00 time 00 body`. A bank checks
it with the platform's pinned key (`WebhookSignature`) and ignores a repeated event id.

## 8. On the SIM

256 records of 44 bytes: `sid(4) status(1) ver(1) counter(4) name_idx(2) bank_key(32)`, encrypted with AES-256 under a key from
the card secret, with a fresh keystream for every write. Codes are held in RAM only, at most 16, and are wiped 5 minutes
(10 by choice) after they arrive.

## 9. Values

| Value | Default |
|---|---|
| PIN tries | 3 |
| Code valid at the bank | 180 s, once, 3 tries |
| Codes per account | 5 in 10 minutes; none after 9 wrong entries in a day |
| Setup codes per account | 5 a day, one try each |
| Payment limit during a cooling-off | Tk 5,000 for 48 h |
| Banks per SIM | 256 |
