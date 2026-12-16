# Changelog

## 0.6.0 (16 December 2026), protocol 2.1

Brings the reference up to the Java code (commits 4d84615 and 8ca6ae7), so the two match again.

Hybrid post-quantum (the project owner's choice: SIM keys + per-SIM AES-256 key)
- `SoftHsm` keeps a 48-byte master and derives each SIM's 32-byte key (`sim_psk`, HMAC-SHA-384). `World.add_sim`
  writes it into the card at personalisation (`Kges.personalisation_psk`); `SimApplet(..., sim_psk=...)`.
- Each bank slot gets its own share (`crypto.slot_psk`, HKDF-SHA-384). Codes and every sealed MT message use
  AES-256-CCM under HKDF-SHA-384(salt = slot key, ECDH): `sop.box_seal(..., slot_psk=...)`. The 2.0 seal (no
  `slot_psk`) is kept only for the frozen 2.0 vectors; a 2.1 card drops it.
- Setup proof: `crypto.slot_proof3_key` / `proof3` (HMAC-SHA-384, slot key mixed in). The bank receives its slot key
  in `slot.activated` (`slot_key`) and needs it to check the proof and to seal codes end to end.
- 16-byte MAC (`sop.with_mac` / `check_mac`) on ACTIVATE_SLOT and UNLOCK from the platform and on every MO message
  from the card (SLOT_PROOF, FRAUD_REPORT, HANDOVER_RESPONSE). The platform drops an MO with a bad MAC
  (`mo_rejected_bad_mac`) before checking its signature.

Code wording chosen per bank
- `Kges.set_wording_mode(sender, "built_in" | "bank_wording")`; `Institution.use_own_wording(template)`.
- Bank wording: `sop.encode_wording` (160 ASCII or 70 Bangla characters, `{code}` exactly once, `{amount}`,
  `{payee}`), signed by the bank over `sop.wording_signing_message`, carried after the OTP body. The card checks the
  signature with the bank key from that slot's ACTIVATE, shows `<catalog name>: <wording>`, and drops the whole code
  if the signature does not check. The platform refuses a message bigger than the bank's setting allows
  (`OTP_MAX_BUILT_IN` 126, `OTP_MAX_BANK_WORDING` 352 bytes).

Vectors and tests
- New `v21_hybrid` section in `testvectors/vectors.json` (SIM and slot keys, hybrid-sealed OTP, setup proof, MACs on
  ACTIVATE and FRAUD_REPORT, wording). All earlier sections are unchanged. The Java `VectorsTest` and `AppletTest`
  reproduce them byte for byte; the applet opens the Python-sealed 2.1 OTP.
- `tests/test_v06_hybrid_and_wording.py`: 14 tests. 109 tests in all.

## 0.5.1 (9 December 2026), protocol 2.0

The last two open issues are settled (docs/OPEN_ISSUES.md #16 and #17).

- The SecureOTP phone app is dropped: keys on the SIM only, with no exception. Removed `app_endpoint.py`, the push
  gateway and virtual app phone, `World.add_app`, `Kges.register_app` / `remove_app` / `on_app_mo`, the biometric
  unlock setting and its screens, and the app routes R4 (bank app handoff) and R7 (SecureOTP app). Endpoint kind 02,
  REGISTER_REQUEST channel 2 and policy bit 1 are reserved. `DEFAULT_POLICY` is now 04.
- HANDOVER now moves a bank between SIMs (a new SIM and number while the old SIM still works); tests and demos
  rewritten on SIMs. `VirtualPhone.endpoint_id` added.
- Test vectors: only the `v20_sim_only` section changed (default policy 04 in the activation message); the 1.x
  sections are unchanged, with the 1.3 default policy frozen at 06.
- Docs: PROTOCOL 5a and 5c, JOURNEYS, UNIVERSAL_SOLUTION (rewritten for SIM only), README, OPEN_ISSUES.
- Patent Addendum B finalized as the claim rewrite, for the patent agent's review before filing.
- 95 tests, 8 fewer: app-only tests removed, the handover tests moved to a second SIM, and a check that no app endpoint remains.

## 0.5.0 (9 December 2026), protocol 2.0

Four rules from the project owner: keys on the SIM only; OTP only; one master PIN for every code; codes
removed from the SIM after 5 to 10 minutes.

Keys on the SIM only
- No shared master, K_enc or K_proof; ENROLL_INIT/RESPONSE withdrawn. The platform HSM keeps only its root key.
- Each slot has K_sign and a new receiving key K_box, both derived from the card secret. SLOT_PROOF carries both
  public keys. MT messages are sealed to K_box with a one-time key (`sop.box_seal`); only the SIM can open them.
- The setup code stays with the bank. The SIM's proof is keyed by ECDH(K_box, bank key) salted with the code, and
  the bank checks it (`Institution.check_setup_proof`, `Kges.reject_slot`). This closes the 1.x residual risk of
  a platform substituting the first key.
- End-to-end OTP: `Kges.prepare_otp` + `deliver_prepared`, used by `Institution.send_otp`. HPKE sealed mode removed.
- ACTIVATE_SLOT is plain and the bank's signature now covers the hint and policy byte. Header version byte 02.

OTP only
- Payment approval removed: APPROVAL_REQUEST, APPROVAL_RESPONSE, APPROVAL_RESULT withdrawn, with their screens,
  amount-digit re-entry and the platform's approval checks. The bank confirms payments in its own systems.
- SIM-swap cooling-off now informs the bank, which applies its own checks; the screen says so.
- "I didn't request this" stays, without PIN, now signed by the SIM's K_sign.

PIN and display
- Every code needs the SecureOTP PIN (biometric on the app; app dropped in 0.5.1). "No PIN for sign-in codes" and policy bit 0 withdrawn.
- New setting "When codes are deleted from the SIM": 5 minutes (default) or 10 after arrival, shown or not.
- Codes arrive by SIM data download and never in the inbox; banks can send a plain receipt SMS without the code.

Open issues settled (docs/OPEN_ISSUES.md)
- PIN unlock with keys on the SIM: any bank on the card re-verifies the customer in person and sends a signed
  UNLOCK (0x09); the card checks the signature against its own record and asks for a new PIN (`Institution.unlock_pin_after_check`).
- Key rotation is a fresh setup with the next key version; ROTATE_KEY stays reserved.
- Measured message sizes: one SMS for sign-in codes and payees up to 19 Latin or 9 Bangla characters.

Tests: 103 (approval tests replaced by OTP-only, key-location, wipe, receipt and unlock tests). 1.x vectors unchanged;
2.0 vectors under `v20_sim_only`. Java Card skeleton and its porting order updated.

## 0.4.0 (8 December 2026), protocol draft 1.3

Every registration route and every way of seeing a code, on the simple flow (docs/JOURNEYS.md).

Registration
- Shared SecureOTP short code: choose the bank, the bank's own USSD signs the customer in, then the same flow as "Enable SecureOTP" (`ussd.SharedUssdMenu`).
- SIM menu "Add a bank or service", SecureOTP app "Add a bank" and SMS keyword `SECUREOTP <BANK>`: one choice; a plain REGISTER_REQUEST (0x0B) goes to the bank, which uses an account it has already verified and sends the setup code through its own channel (`Institution.kyc_accounts`, `code_channel`). A forged request cannot complete.
- Bank app handoff on the same smartphone: the code passes app to app; the customer confirms and sets the PIN (`AppEndpoint.accept_handoff`).
- Branch, agent, ATM slip and letter use 8-digit codes; bank USSD routes 6 digits.
- eSIM transfer handled as a SIM change with cooling-off; the bank can lift the limit after re-verifying (`approve_replacement_after_check`).

Seeing codes (SecureOTP > Settings, PIN required)
- How requests appear: ask first (default) · straight to the PIN screen · details on the alert · silently.
- How to unlock: PIN (default) · biometric on app endpoints with PIN fallback · no PIN for sign-in codes (payments always need it).
- Screen time (until closed, 30 s, 60 s), code format (grouped or plain), language, change PIN.
- Bank policy byte in ACTIVATE_SLOT bounds the choices per bank (no-PIN off by default).
- "Last code": a shown code can be shown again from Pending requests until it expires.
- New SIM Toolkit main menu: Pending requests · Add a bank or service · Settings.

Docs: System Design v1.1 (sections 4.6, 4.7, 5.1 note, 5.2, 13.5, 17.3, document control), patent Addendum A, spec 5c, JOURNEYS v0.4.
Tests: 74 to 98 (`tests/test_v04_journeys.py`). New vectors under `v13_additions`.

## 0.3.0 (8 December 2026), protocol draft 1.2

Response to the external feasibility and UX review. Every finding was confirmed in 0.2 and is fixed here.

Fixed
- Amounts were truncated to whole taka on screen (Tk 125 for Tk 125.75) while the signature covered poisha. Now exact everywhere (`screens.format_amount`).
- The phone said "Approved." before the bank had seen the answer. It now says "Sent to <bank>. Waiting for confirmation" and shows the bank's outcome from the new APPROVAL_RESULT message.
- A new phone said "<bank> added to SecureOTP." even after the old phone refused the move. Setup now ends in "Waiting for <bank> to confirm", and the new SLOT_STATUS message brings ready, waiting for old device, blocked, failed or moved.
- The sample institution had no OTP expiry. It now checks expiry, single use and 3 attempts. The KGES now refuses approval replies after their TTL (the SIM clock is the handset's) and duplicate approval requests for the same payment reference.
- The institution took a new signing key from any `slot.activated` webhook and replaced the old one at once, even when the move was then blocked, so its own check accepted the blocked device's signatures. It now accepts a key only for an endpoint it signed an activation for, and holds a replacement key until it verifies the old key's handover signature itself or re-verifies the customer (`approve_replacement_after_check`). After a SIM swap the key is used with the 48-hour limit.
- Found during the check: during a pending move the KGES already routed OTPs to the new phone. The new slot is now `pending_handover` and receives nothing until the move is confirmed; the old phone keeps working.
- A wrong amount-digit entry sent a signed rejection. Now nothing is sent and the request stays open. Digit entry is off by default and used only for payments the bank marks higher-risk.
- Java Card skeleton status constants disagreed with the spec (ACTIVE 1, REVOKED 3). Aligned to 0..4.

Changed journeys (docs/JOURNEYS.md)
- Registration: "Enable SecureOTP" in the bank's own USSD menu, masked account choice, 6-digit setup code, SIM prompt that names the bank and account and says the code is not the PIN. Branch, agent and bank app go straight to the SIM prompt. SIM menu and SMS keyword channels deferred.
- Show code: Show code, then one PIN screen that explains the request (was View now, Enter PIN to view code, PIN).
- Payment: Review payment, Approve payment, PIN, then the bank's answer (was View now, Approve, two digits, PIN).
- Pending requests menu with 24 hours of history and each request's state; cancelling the PIN screen costs no try.
- All screens in English and Bangla (`set_language("bn")`), one table for SIM and app.

Protocol 1.2
- New MT types 0x10 SLOT_STATUS and 0x11 APPROVAL_RESULT.
- Optional 6-byte setup context in ENROLL_INIT (covered by the root signature) and 4-byte account hint after ACTIVATE_SLOT.
- KGES calls `confirm_slot`, `finish_approval`, `confirm_endpoint_change`; webhook `account.endpoint_change_requested`.
- All 1.0/1.1 test vectors unchanged; new vectors under `v12_additions`.

Tests: 46 to 74 (`tests/test_v03_review_fixes.py`).
