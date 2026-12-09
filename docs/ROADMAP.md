# Roadmap

What the Java code does today, and what is next, in order. Python reference = `reference-python/` (v0.5.1).

## Done (0.6.0, 9 December 2026)

- **Protocol library** (`sotp-protocol`): SOP 2.0 messages, P-256, HKDF, CCM, box seal/open, SMS-DELIVER,
  SMS-SUBMIT, ENVELOPE, lab OTA command packet. Reproduces the Python vectors.
- **Applet** (`sotp-applet`), Java Card 3.0.5 Classic, converts to a CAP file:
  - HMAC/HKDF from SHA-256, AES-CCM from AES-ECB, encrypted 256-record table, slot keys derived from the card secret.
  - ACTIVATE_SLOT checks (catalog, bank signature, counter), setup code, PIN chosen on the first setup,
    SLOT_PROOF (byte-exact with the reference), SLOT_STATUS outcomes, REVOKE.
  - OTP_DELIVER: discreet alert, one PIN screen with amount and payee, grouped code, exact poisha, Bangla payee.
  - "I didn't request this" with no PIN, signed FRAUD_REPORT. 3 wrong PINs lock; bank-signed UNLOCK.
  - Codes wiped 5 minutes (or 10 by choice) after arrival; Pending requests menu; Settings (keep time).
- **Platform** (`sotp-platform`): catalog, registration, ACTIVATE_SLOT, proof relay, confirm/reject, end-to-end
  OTP (prepare + deliver) and simple mode, REVOKE, UNLOCK, fraud reports, SMPP client, `SoftHsm` and `Pkcs11Hsm`.
- **Mock bank** (`sotp-mockbank`): 6-digit setup code, signs activation, checks the proof, seals OTPs itself,
  TTL / single use / 3 tries, inbox receipt without the code, PIN unlock after an in-person check.
- **Lab network** (`sotp-smpp-sim`, `sotp-tests`): SMPP 3.4 SMSC, virtual handsets (ENVELOPE, FETCH,
  TERMINAL RESPONSE), 34 tests, `LabDemo`.

## Next, in order

1. **Port the rest of the Python journeys** to the Java platform and applet: HANDOVER between two SIMs and
   SIM-swap cooling-off (`kges.py` 488-556, `applet_sim.py` `_on_handover`), REGISTER_REQUEST from the SIM menu
   "Add a bank or service", the SMS keyword route, settings for alert style, screen time and code format,
   Bangla screens (#20).
2. **Tier 2a on real cards** (docs/LAB_SETUP.md): measure #18 (open a code in under 1 s) and #19 (P-256 point
   multiplication) on 3 card models. If #19 fails, store the two public keys per slot (130 bytes).
3. **Toolkit shell**: compile `src/toolkit/java` against the vendor's `uicc.toolkit`, run tier 2b.
4. **Production hardening of the applet**: take the trust anchor and catalog from install parameters, remove the
   lab personalisation APDU, use transient EC keys where the card offers them, a timer per code.
5. **Platform as a service**: REST API for banks with mutual TLS, a database for the slot directory, webhooks over
   HTTPS, and SoftHSM2 in CI.
6. **Tier 3** private network, after BTRC permission.

## Not settled on paper (gates)

See [OPEN_ISSUES.md](OPEN_ISSUES.md) #18 to #24.
