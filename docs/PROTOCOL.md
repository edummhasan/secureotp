# SecureOTP Classic-384 protocol, version C384 1.0

22 December 2026. Implemented in Java (`sotp-protocol`, `sotp-applet`). **Confidential until the patent application is
filed.** Where this text and the code disagree, `testvectors/classic384.json` decides and the text is corrected. Reasons and
limits are in [SECURITY.md](SECURITY.md).

**This is the first SIM-only SecureOTP (0.5.1, protocol 2.0) with P-384 and AES-256 in place of P-256 and AES-128.** The
journeys, the roles and who holds which key are the same: the SIM makes its own keys, and only public halves leave it. It is a
separate edition. It does not replace the post-quantum version, and **it is not safe against a large quantum computer.** Its
messages start with the byte `C3`, so a SIM of one edition ignores the messages of another.

**In one paragraph.** At setup the SIM makes two P-384 key pairs for that bank, one to sign and one to receive codes, and sends
the two public halves with a proof that the customer typed the bank's setup code. The bank and the SIM can then both work out a
shared AES-256 key; the platform in between cannot. Every code is sealed for that one SIM with a key made for that one message.
There is no key hardware anywhere except the SIM itself.

All integers are big-endian. `||` joins bytes. `H(x)` is SHA-384, `HMAC` is HMAC-SHA-384, and `HKDF(salt, ikm, info, n)` is
HKDF-SHA-384 with `n` bytes out; no salt (`-`) means 48 zero bytes. `who = sim_id(8) || sid(4) || ver(1)`: one service, on one SIM, in one
key version. Public keys are uncompressed points (97 bytes). Signatures are ECDSA with SHA-384, `r || s` (96 bytes).

## 1. Layers

| Layer | To the SIM (MT) | From the SIM (MO) |
|---|---|---|
| Bearer | SMS-DELIVER, PID 0x7F (USIM data download), DCS 0xF6 (8-bit, class 2) | SMS-SUBMIT from SEND SHORT MESSAGE, DCS 0x04, to the short code |
| Card | ENVELOPE (SMS-PP DOWNLOAD) | proactive SEND SHORT MESSAGE |
| OTA | TS 31.115 command packet, TAR `534F54`. Lab: SPI 00 00 | none |
| SOP | header, then a sealed, signed or tagged body | header, body, signature or proof |

A SecureOTP message never appears in the Messages inbox. Long messages use SMS concatenation (IEI 00).

**What the longer keys cost in SMS** (`VectorsTest.smsPerMessage` checks this table):

| Message | Bytes | SMS here | SMS with P-256 (0.5.1, wording from 0.6) |
|---|---|---|---|
| A code, SIM's own wording | 169 | **2** | 1 or 2 |
| A code, bank's own wording | 331 | **3** | 2 or 3 |
| Setup, to the SIM | 216 | 2 | 2 |
| Setup, from the SIM | 237 | 2 | 2 |
| PIN unlock; question about a move | 125; 151 to 175 | 2 | not compared |
| "Ready", "removed" and other notices | 28 | 1 | 1 |
| Fraud report; answer to a move | 112; 108 | 1 | 1 |

## 2. Keys

| Key | Held by | How it is made |
|---|---|---|
| Card secret (32 B) | the SIM only | random at install |
| **K_sign, K_box** (P-384) | the SIM only; made again from the card secret whenever needed | `HKDF(R, card secret, "SOTP C384 SIGN" or "SOTP C384 BOX" || who, 48)`, with 16 random bytes R for each setup. If the number is not between 1 and n - 1, the SIM takes a new R |
| `sign_pub`, `box_pub` | that bank (the platform sees them pass) | public halves |
| Institution key (P-384) | the bank | its public half is in every setup; its hash is in the SIM's list of banks |
| **Bank key (32 B)** | that bank and that SIM, nobody else | `HKDF(-, ECDH(K_box, institution key), "SOTP C384 bank" || who || H(institution_pub || sign_pub || box_pub), 32)` |
| SecureOTP PIN | the SIM only | chosen at the first setup, 3 tries |
| Platform signing key (P-384) | the platform, in software | from its master in a key file closed with a passphrase; signs the list of banks and every webhook. SIMs, banks and the card issuer pin the public half |

The platform holds no customer key and no part of one.

## 3. The list of banks on the SIM

`catalog = count(2) || for each bank: name_len(1) || name(UTF-8) || H(institution_pub)[0..32]`.

The platform signs `"SOTP-C384-CATALOG" || catalog`. **Each bank signs its own entry**, `"SOTP-C384-ENTRY" || name_len(1) || name ||
H(institution_pub)[0..32]`. The card issuer has every bank's public key **from the bank itself**, checks the platform's signature and every
bank's, and refuses to make a SIM otherwise. The SIM gets the platform's public key, the catalog and the signature, checks it, and
locks: nothing in the list can change afterwards. Room: 12,000 bytes, 256 banks with names of 13 bytes on average.

**So a new bank, or a bank's new key, needs new SIMs**, or an update by the card issuer through the card's own management
channel. This is as in 0.5.1. (The post-quantum version can add banks to SIMs in use; it does so with a key per SIM kept by the card
issuer, which this edition was asked not to have.)

## 4. Setup

```
ACTIVATE_SLOT  MT  header(16) || name_idx(2) || institution_pub(97) || signature(96) || hint(4) || policy(1)
SLOT_PROOF     MO  header(11) || sign_pub(97) || box_pub(97) || proof(32)
SLOT_STATUS    MT  header(11) || status(1) || tag(16)
```

1. The bank checks its customer, issues a setup code of 6 to 8 digits through its own channel and keeps it. It signs
   `"SOTP-C384-ACTIVATE" || who || name_idx(2) || slot(1) || hint(4) || policy(1)`. The platform never sees the setup code.
2. The SIM checks that the hash of `institution_pub` is the one in its list for `name_idx`, then the signature. Anything else is dropped
   without a word on the screen. It asks for the setup code and, for the first bank, a new PIN twice.
3. The SIM makes K_sign and K_box, works out the bank key, and sends both public keys with
   `proof = HMAC(HKDF(setup code, bank key, "SOTP C384 slot proof", 32), "SOTP-C384-SLOT" || who || H(sign_pub || box_pub) || hint(4) || policy(1))[0..32]`.
   `hint` (the account ending) and `policy` are what this SIM was told in ACTIVATE_SLOT.
4. The platform passes keys and proof to the bank (`slot.activated`). It can check neither, and cannot try setup codes against the
   proof, because it does not know the bank key.
5. The bank works out the bank key from its own private key and `box_pub`, and checks the proof with the code it issued and the account ending and
   policy it signed. One try per code. If it fits it answers with `tag = HMAC(bank key, "SOTP-C384-READY" || who)[0..16]`.
6. The SIM says "ready" only if that tag is right. If not accepted, the bank sends a notice tag instead (section 5).

After three setup questions without a bank accepting one, the SIM shows the next only when the customer opens the menu. A setup for a bank
already in use waits beside it, and the working keys stay until the bank accepts the new ones.

## 5. Messages

Header, 11 bytes: `version(1)=C3 || type(1) || slot(1) || counter(4) || time(4)`; ACTIVATE_SLOT adds `sid(4) || ver(1)`. Counters to the SIM only go up.

**Sealed by the bank:** `header || eph_pub(97) || AES-256-CCM(k, nonce, body, aad = header || eph_pub) || tag(16)`. The bank makes a P-384 key pair for this one
message and forgets it.

```
k     = HKDF(-, ECDH(one-time key, box_pub) || bank key, "SOTP C384 msg" || who || header || eph_pub, 32)
nonce = 00 || slot || counter(4) || type || 00*6
```

Two halves, two reasons. The one-time half means that a bank key stolen later opens no recorded code. The bank key half means that nobody but
the bank can seal, although `box_pub` is not a secret.

**Tagged by the bank:** `status(1) || tag(16)`, `tag = HMAC(bank key, "SOTP-C384-NOTICE" || who || status)[0..16]`.

**Signed by the SIM:** with K_sign, so it is evidence that the bank could not have made itself.

| Type | Name | Way | Protected with | Body |
|---|---|---|---|---|
| 01 | ACTIVATE_SLOT | MT | bank's signature | section 4 |
| 02 | SLOT_PROOF | MO | proof with the setup code | section 4 |
| 03 | OTP_DELIVER | MT | **sealed** | 45 bytes, or 45 + 162 with the bank's wording. Always these two sizes |
| 06 | FRAUD_REPORT | MO | SIM's signature over `"SOTP-C384-MO" || who || header || body` | reason(1) ref(4) |
| 08 | REVOKE_SLOT | MT | tag | status 08 |
| 09 | UNLOCK | MT | **sealed** | 01; the SIM then asks for a new PIN twice |
| 0B | REGISTER_REQUEST | MO | none: it only asks the bank to contact its customer | `C3 0B name_idx(2) channel(1)`, 5 bytes, no header |
| 0E | HANDOVER_REQUEST | MT | **sealed** | kind(1) new_sim_id(8) H(new keys)[0..16] text |
| 0F | HANDOVER_RESPONSE | MO | SIM's signature over `"SOTP-C384-HANDOVER" || who || counter(4) || request[0..25] || decision` | decision(1): 1 approve, 3 not me |
| 10 | SLOT_STATUS | MT | tag | 1 ready, 2 ready with limits, 3 waiting for the old SIM (these three with the tag of section 4), 4 blocked, 5 code wrong, 6 moved |

The code body is `digits(1) otp(4, BCD) ttl(2) amount_poisha(4) currency(1) text ref(4)`, filled with zeros to 45 bytes, so the
length of an SMS says nothing about the amount or the payee. The bank's own wording is optional, up to 160 characters
(70 in Bangla), with `{code}` exactly once; the SIM puts the bank's name from its list in front.

## 6. Moving, removing, unlocking

**Another SIM while the old one answers.** After the bank accepts the setup on the new SIM, the old SIM asks "move SecureOTP to a
new SIM?". *Approve* needs the PIN. *I didn't request this* does not, and blocks the new SIM at once. The old SIM signs its answer, and
the bank checks the signature itself before anything moves.

**Same number, new SIM (SIM swap).** The new SIM works in a 48-hour cooling-off that belongs to the **number**. Turning SecureOTP off
and on, setting up again, or setting up for the first time just after a swap does not shorten it.

**Fraud report.** "I didn't request this" on a code makes that code useless and limits the account's payments for 48 hours.

**Turned off online.** Payments stay limited for 48 hours.

**PIN locked.** Any bank on the SIM can send UNLOCK after an in-person check. Because one PIN guards all banks, the platform tells the
others (`sim.pin_reset`) and they limit payments for 48 hours.

**New keys for one SIM.** A new setup with the next key version.

## 7. Who starts a setup, and the bank API

| Route | How | Starts with |
|---|---|---|
| R1 | the bank's own USSD menu | the bank (`UssdMenu.ofBank`) |
| R2 | one shared USSD code for all banks; the bank checks its own USSD PIN | the bank (`UssdMenu.shared`) |
| R3 | branch or call centre | the bank |
| R5 | "Add a bank" in the SIM menu | REGISTER_REQUEST, channel 1 |
| R6 | the SMS `SECUREOTP DEMOBANK` (or `REG DEMOBANK`) to the short code | the platform, channel 3 |
| R8 | the bank's app or internet banking | [JOURNEYS_R8_PORTAL.md](JOURNEYS_R8_PORTAL.md) |

R5 and R6 give the bank the event `registration.requested` and nothing else. The bank checks its customer and hands over the setup code in its
own way. At most 3 requests per number per hour. A bank ignores a request for a SIM it already serves.

`startRegistration`, `activationToSign`, `registrationSim`, `institutionConfirm`, `confirmSlot`, `rejectSlot`, `confirmEndpointChange`,
`prepareOtp`, `prepareUnlock` and `prepareHandover` (each reserves a header and returns ticket, header and key name), `deliverPrepared`
(the bank's sealed bytes), `revoke`, `sendInboxText`, `slotState`. Every call is checked against the bank that makes it. The platform has no key with
which it could seal, open or tag anything for a SIM.

Webhooks carry `SOTP-Signature: t=<time>,v1=<ECDSA P-384>` over `"SOTP webhook v1" 00 event id 00 time 00 body`. A bank checks it with
the platform's pinned key (`WebhookSignature`) and ignores a repeated event id.

Links between servers: TLS 1.3 with secp384r1 and TLS_AES_256_GCM_SHA384 only (`Tls384`). An SMS centre that cannot do that needs
`--smpp-tls other`.

## 8. On the SIM

260 records of 60 bytes, encrypted with AES-256 under a key from the card secret, with a fresh keystream for every write: 256 banks, and
4 places for a new setup of a bank already in use. A record is `sid(4) status(1) ver(1) counter(4) policy(1) name_idx(1) R(16) bank_key(32)`; it never
holds K_sign or K_box. Codes are held in RAM only, at
most 16, and are wiped 5 minutes (10 by choice) after they arrive.
An incoming message waits in permanent memory as it came, sealed; what is in it is opened in RAM only.

**The screens are those of v0.5.1, word for word, in English and Bangla** (`sotp-applet/screens/en.txt` and `bn.txt`; `ScreenTexts` turns them into
the applet's tables). Settings: language, how a code announces itself (ask; go straight to the PIN screen; show bank, amount and payee, if
that bank's policy allows it; silently, with a count on the idle screen), how long a code stays on screen, code format (482 615 or 482615), how long
codes are kept, change PIN. A text or list too long for one screen goes on to a second.

**The card must have** Java Card 3.0.5, SHA-384, AES-256, ECDH on P-384 (`ALG_EC_SVDP_DH_PLAIN` and `ALG_EC_SVDP_DH_PLAIN_XY`), ECDSA with SHA-384
(`ALG_ECDSA_SHA_384`), and at least 2,900 bytes of free RAM (the toolkit version for a SIM
takes 300 more). [LAB_SETUP.md](LAB_SETUP.md) lists cards known to have it, and some that do not.

## 9. Values

| Value | Default |
|---|---|
| PIN tries | 3 |
| Code valid at the bank | 180 s, once, 3 tries |
| Codes per account | 5 in 10 minutes; none after 9 wrong entries in a day |
| Setup codes per account | 5 a day, one try each |
| Payment limit during a cooling-off | Tk 5,000 for 48 h |
| Banks per SIM | 256 |
