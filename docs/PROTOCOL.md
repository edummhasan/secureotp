# SecureOTP-SIM protocol, version 3.1

22 December 2026. Implemented in Java (`sotp-protocol`, `sotp-applet`). **Confidential until the patent application is
filed.** Where this text and the code disagree, `testvectors/v31.json` decides and the text is corrected. The older
protocols are in [PROTOCOL_2.md](PROTOCOL_2.md); reasons and limits are in [SECURITY_PQ_AI.md](SECURITY_PQ_AI.md).

**In one paragraph.** This is the finalized SIM-only system (v0.5.1) with new methods. The journeys, the roles and who holds a customer's
key are as they were: **the SIM and the bank, nobody else.** At setup the SIM makes a fresh secret and sends it to the bank under two locks at
once, ML-KEM-768 and P-256. From then on that bank and that SIM share an AES-256 key. The platform and the card issuer have no key of any
customer. The platform carries messages; it cannot read a code, make one up, or tell a SIM "ready", "removed" or "moved" by itself. No key
hardware is needed: the SIM is the only secure device. SecureOTP delivers and shows codes only; the bank confirms payments itself.

All integers are big-endian. `||` joins bytes. `H(x)` is SHA-384. `HMAC` is HMAC-SHA-384 and `HKDF(salt, ikm, info)` is
HKDF-SHA-384 with 32 bytes out; no salt means 48 zero bytes. `who = sim_id(8) || sid(4) || ver(1)`: one service, on one
SIM, in one key version.

## 1. Layers

| Layer | To the SIM (MT) | From the SIM (MO) |
|---|---|---|
| Bearer | SMS-DELIVER, PID 0x7F (USIM data download), DCS 0xF6 (8-bit, class 2) | SMS-SUBMIT from SEND SHORT MESSAGE, DCS 0x04, to the short code |
| Card | ENVELOPE (SMS-PP DOWNLOAD) | proactive SEND SHORT MESSAGE |
| OTA | TS 31.115 command packet, TAR `534F54`. Lab: SPI 00 00 | none |
| SOP | header, then a sealed body, or a body in the clear with the bank's tag | header, body, tag for the bank |

A SecureOTP message never appears in the Messages inbox. Long messages use SMS concatenation (IEI 00).

## 2. Keys

| Key | Held by | How it is made |
|---|---|---|
| **Bank key (32 B)**, one per setup | **that bank and that SIM, nobody else** | `HKDF(-, ML-KEM secret || ECDH secret, "SOTP v4 bank" || who || H(ek || ct))` |
| Card secret (32 B) | SIM only | random at install; encrypts the SIM's own records |
| SecureOTP PIN | SIM only | chosen at the first setup, 3 tries |
| Bank setup key pair | the bank; its hash is in the catalog | `ek` = ML-KEM-768 key (1,184) || P-256 point (64) = 1,248 bytes |
| Bank ML-DSA-65 key | the bank | signs its own catalog entry and its activations |
| Platform's own keys | the platform, from a key file closed with a passphrase | two: an ML-DSA-65 key (catalog, webhooks) and the key that encrypts its disk. Neither touches a customer's key or a code |
| Issuer key (32 B), **optional** | card issuer, that SIM | `HMAC(issuer master, "SOTP v4 issuer" || sim_id)[0..32]`. Only for cards whose list of banks can be extended later. It opens nothing |

`ct` = ML-KEM-768 ciphertext (1,088) || the SIM's one-time P-256 key (64) = 1,152 bytes. The ECDH secret is the 32-byte X coordinate. An
attacker who recorded a setup must break ML-KEM-768 **and** P-256 to get the bank key. So this is never weaker than v0.5.1, which had P-256
alone. After setup the SIM keeps the bank key (encrypted under its card secret) and forgets both secrets and its one-time key.

A curve point that is not on P-256 is refused by the bank.

## 3. Catalog

`catalog = count(2) || for each bank: name_len(1) || name(UTF-8) || H(ek)[0..32]`, signed by the platform with ML-DSA-65
over `"SOTP-CATALOG-4" || catalog`. **Each bank signs its own entry** with its ML-DSA-65 key, over
`"SOTP-ENTRY-4" || name_len(1) || name || H(ek)[0..32]`. The card issuer has every bank's ML-DSA-65 public key **from the bank itself**, not
from the platform. Its personalisation system checks the platform's signature and every bank's, refuses an entry without one, then writes the
list to the SIM and locks it. A SIM needs no signature check: ML-DSA signatures are 3,309 bytes and slow to check on a card. `name_idx` is the
position in the catalog. The SIM has room for 12,000 bytes: 256 banks with names of 13 bytes on average.

**Fixed by default, as in v0.5.1.** Without an issuer key the list cannot be changed once the card is locked, by anyone.

**Optional: extending the list on a SIM already issued.** Only if the issuer loaded an issuer key. One SMS, made by the card issuer:

```
CATALOG_ENTRY  MT   header || name_idx(2) || name_len(1) || name (1 to 40 bytes) || H(ek)[0..32] || mac(16)
               mac = HMAC(issuer key, "SOTP-ENTRY-4" || sim_id || everything before the mac)[0..16]
```

The issuer checks the bank's signature first. The platform only carries the message. The SIM checks the MAC, and that the
counter in the header is higher than the last one it accepted from the issuer. `name_idx` equal to the number of entries adds
one; a lower one replaces the hash, and only if the name is the same. Bank keys already agreed stay valid; the new hash counts from the next setup.

## 4. Setup

```
BANK_KEY       MT, clear   4 parts, 3 SMS each: sid(4) ver(1) name_idx(2) part(1) || 312 bytes of ek      331 bytes with header
ACTIVATE_SLOT  MT, clear   sid(4) ver(1) || name_idx(2) hint(4) policy(1)                                 1 SMS
SLOT_PROOF     MO          ct(1152) || proof(32)                                                          9 SMS, 1,195 bytes
SLOT_STATUS    MT, clear   status(1) || tag(16), the tag made by the bank                                 1 SMS
```

A setup is 12 + 1 SMS to the SIM and 9 from it: **22, once per bank**, and one status after it.

1. The bank checks its customer, issues a setup code of 6 to 8 digits through its own channel and keeps it. It signs
   `"SOTP-ACTIVATE-4" || who || name_idx(2) || slot(1) || hint(4) || policy(1) || H(ek)[0..32]` with ML-DSA-65. The platform
   checks the signature. It never sees the setup code.
2. The SIM collects the four key parts, in any order, and accepts them only if their hash is the one in its catalog. It asks
   for the setup code and, for the first bank, a new PIN twice. A setup that arrives while the screen is busy waits.
3. The SIM encapsulates to the ML-KEM key, makes a one-time P-256 key pair for the ECDH, derives the bank key and sends `ct` with
   `proof = HMAC(HKDF(setup code, bank key, "SOTP v4 slot proof"), "SOTP-SLOT-4" || who || H(ct) || hint(4) || policy(1))[0..32]`.
   `hint` and `policy` are what this SIM was told in ACTIVATE_SLOT.
4. The platform passes `ct` and `proof` to the bank (`slot.activated`). It can check neither.
5. The bank derives the same bank key and checks the proof with the code it issued and the account ending and policy it asked for. One try per
   code. If someone changed the activation on its way, the proof does not fit. If it fits, the bank calls `confirmSlot` with
   `confirm_tag = HMAC(bank key, "SOTP-READY-4" || who)[0..16]`.
6. The SIM says "ready" only if that tag is right. A platform that skips the bank cannot produce it.

**A part that the phone could not send goes again,** up to 9 more times in one setup, since the proof is useless with one SMS missing.

**A new setup never disturbs a working one.** The new key waits in one of 4 spare records, and the old key stays in use until the bank's tag for
the new one arrives. **Setup questions stop after 3** in a row that no bank accepted; the next one shows only when the customer opens the menu.

`H(ct)[0..16]` names a slot's key without revealing it. The platform returns it with every ticket and the bank compares.

## 5. Messages

Header, 11 bytes: `version(1)=03 || type(1) || slot(1) || counter(4) || time(4)`. Counters to the SIM only go up.

**Sealed (MT):** `header || salt(16) || AES-256-CCM(k, nonce, body, aad = header || salt) || tag(16)` with a key used once,
`k = HKDF(salt, key, "SOTP v4 msg" || who || header)`. The nonce is `00 || slot || counter(4) || type || 00*6`. `key` is always the bank key.

**In the clear (MT):** what the SIM must be able to read before it has a key, and short notices. A notice carries the bank's tag,
`HMAC(bank key, "SOTP-NOTICE-4" || who || status)[0..16]`; `status` is 4, 5, 6 or, for REVOKE_SLOT, 8. The bank makes the tags and the platform
delivers them. Every setup has a new key, so an old notice cannot be used again.

| Type | Name | Way | Protected with | Body |
|---|---|---|---|---|
| 01 | ACTIVATE_SLOT | MT | clear; proved to the bank by SLOT_PROOF | section 4 |
| 02 | SLOT_PROOF | MO | proof for the bank | section 4 |
| 03 | OTP_DELIVER | MT | sealed by the bank | 45 bytes, or 45 + 162 with the bank's wording. Always these two sizes |
| 06 | FRAUD_REPORT | MO | tag(32) for the bank | reason(1) ref(4), tag over `"SOTP-MO-4" || who || header || body` |
| 08 | REVOKE_SLOT | MT | the bank's tag | tag(16) |
| 09 | UNLOCK | MT | sealed by the bank | 01; the SIM then asks for a new PIN twice |
| 0B | REGISTER_REQUEST | MO | none: it only asks the bank to contact its customer | `03 0B name_idx(2) channel(1)`, 5 bytes, no header |
| 0E | HANDOVER_REQUEST | MT | sealed by the bank | kind(1) new_sim_id(8) new_key_name(16) text |
| 0F | HANDOVER_RESPONSE | MO | tag(32) for the bank | decision(1): 1 approve, 3 not me; tag over `"SOTP-HANDOVER-4" || who || counter(4) || request[0..25] || decision` |
| 10 | SLOT_STATUS | MT | the bank's tag | status(1) tag(16). With confirm_tag: 1 ready, 2 ready with limits, 3 waiting for the old SIM. With a notice tag: 4 blocked, 5 code wrong, 6 moved |
| 12 | BANK_KEY | MT | clear; hash in the catalog | section 4 |
| 13 | CATALOG_ENTRY | MT | issuer key, optional | section 3 |

The code body is `digits(1) otp(4, BCD) ttl(2) amount_poisha(4) currency(1) text ref(4)`, filled with zeros to 45 bytes, so the
length of an SMS says nothing about the amount or the payee. The bank's own wording is optional, up to 160 characters
(70 in Bangla), with `{code}` exactly once; the SIM puts the catalog name in front. A code is one SMS, or two with the
bank's wording.

## 6. Moving, removing, unlocking

**Another SIM while the old one answers.** After the bank accepts the setup on the new SIM, the old SIM asks "move
SecureOTP to a new SIM?". *Approve* needs the PIN. *I didn't request this* does not, and blocks the new SIM at once. The
question itself is sealed by the bank (`prepareHandover`), so nobody else can show it. The old SIM's tag is made with the old bank key, so only
the bank can check it, and the platform waits for the bank's `confirmEndpointChange` before it moves anything.

**Same number, new SIM (SIM swap).** The new SIM works in a 48-hour cooling-off that belongs to the **number**. Turning
SecureOTP off and on, setting up again, or setting up for the first time just after a swap does not shorten it.

**Turned off online.** The bank falls back to its own weaker method, so its payments stay limited for 48 hours.

**PIN locked.** Any bank on the SIM can send UNLOCK after an in-person check. Because one PIN guards all banks, the
platform tells the others (`sim.pin_reset`) and they limit payments for 48 hours.

**A new bank key for one SIM.** A new setup with the next key version. The working key stays in use until the bank accepts the new one.

## 7. Who starts a setup, and the bank API

| Route | How | Starts with |
|---|---|---|
| R1 | the bank's own USSD menu | the bank (`UssdMenu.ofBank`) |
| R2 | one shared USSD code for all banks; the bank checks its own USSD PIN | the bank (`UssdMenu.shared`) |
| R3 | branch or call centre | the bank |
| R5 | "Add a bank or service" in the SIM menu | REGISTER_REQUEST, channel 1 |
| R6 | the SMS `SECUREOTP DEMOBANK` (or `REG DEMOBANK`) to the short code, Latin or Bangla SMS | the platform, channel 3 |
| R8 | the bank's app or internet banking | [JOURNEYS_R8_PORTAL.md](JOURNEYS_R8_PORTAL.md) |

R5 and R6 give the bank the event `registration.requested` (channel in `reference`) and nothing else. The bank then checks its customer and hands
over the setup code in its own way. At most 3 requests per number per hour. A bank ignores a request for a SIM it already serves.

Calls: `startRegistration`, `activationToSign`, `registrationSim`, `institutionConfirm`, `confirmSlot`, `rejectSlot` (with the bank's notice tags),
`confirmEndpointChange` (with the tag for "moved"), `prepareOtp`, `prepareUnlock` and `prepareHandover` (each reserves a header and returns
ticket, header and key name), `deliverPrepared` (the bank's sealed bytes), `rekeySender` (a new setup key with the bank's signature over its
entry), `revoke` (with the bank's tag), `sendInboxText`, `slotState`. Every call is checked against the bank that makes it. There is no call
through which the platform can seal anything.

Webhooks carry `SOTP-Signature: t=<time>,v1=<ML-DSA-65>` over `"SOTP webhook v1" 00 event id 00 time 00 body`. A bank checks
it with the platform's pinned key (`WebhookSignature`) and ignores a repeated event id.

## 8. On the SIM

256 records and 4 spare ones, of 44 bytes: `sid(4) status(1) ver(1) counter(4) policy(1) name_idx(1) bank_key(32)`, encrypted with AES-256 under a key
from the card secret, with a fresh keystream
for every write of every record (AES of `index(2) || write count(4) || block(1) || 00*9`). Codes are held in RAM only, at most 16, and are wiped 5 minutes
(10 by choice) after they arrive.
An incoming message waits in permanent memory as it came, sealed; what is in it is opened in RAM only.

**The screens are those of v0.5.1, word for word, in English and Bangla** (`sotp-applet/screens/en.txt` and `bn.txt`; `ScreenTexts` turns them into
the applet's tables). Settings: language, how a code announces itself (ask, open directly, details at once if the
bank's policy byte has 04 set, silent with a count on the idle screen), how long a code stays on screen (until closed, 30 or 60 seconds),
code format (482 615 or 482615), how long codes are kept, change PIN. "Change PIN" shows once there is a PIN. A text or list too long for one screen goes on to a second.

| What a phone must support | If it does not |
|---|---|
| Bangla in UCS2 (coding 80, and 81 in lists) | the customer keeps English |
| SET UP IDLE MODE TEXT | no count on the idle screen; the codes are in the menu |
| PLAY TONE | no sound with the alert |
| a time limit on DISPLAY TEXT | the code stays until the customer closes it |

## 9. Values

| Value | Default |
|---|---|
| PIN tries | 3 |
| Code valid at the bank | 180 s, once, 3 tries |
| Codes per account | 5 in 10 minutes; none after 9 wrong entries in a day |
| Setup codes per account | 5 a day, one try each |
| Payment limit during a cooling-off | Tk 5,000 for 48 h |
| Banks per SIM | 256 |
| Setup questions in a row without a bank accepting | 3 |
| "Add a bank" requests per number | 3 an hour |
