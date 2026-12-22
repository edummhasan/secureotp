# Roadmap

What the Java code does today, and what is next, in order. Older entries describe the state at their date.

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

## Done (16 December 2026): moving a bank to another SIM

- **Second SIM (old SIM still answers)**: the bank sets the same account up on the new SIM; after the bank accepts
  the setup proof the old SIM asks "<bank>: move SecureOTP to a new SIM?". *Approve move* needs the PIN, *I didn't
  request this* does not. The old SIM signs its answer with the slot's key; the bank checks that signature itself,
  and that the request names exactly the new SIM and its new key. Approve: new SIM ready, old SIM "moved".
  Not me: new SIM blocked, codes stay on the old SIM.
- **SIM swap (same number, old SIM gone)**: the new SIM works at once, in a 48-hour cooling-off; the bank is told
  (`account.endpoint_changed`) and the mock bank refuses payments above Tk 5,000 until it ends.
- **Bank recovery**: when the old SIM never answers, the bank confirms the move itself after an in-person check
  (`Platform.confirmEndpointChange`, `DemoBank.approveReplacementAfterCheck`).
- Keys now belong to the bank's **account** (`startRegistration(..., accountRef)`), not to a phone number.
- `HandoverTest`: 4 journeys on the real applet over the lab network.

## Done (16 December 2026): code wording, chosen per bank

- **Built-in** (default, recommended): the SIM's own approved wording; one SMS per code.
- **Bank's own wording**: up to 160 characters (70 in Bangla) with `{code}` (exactly once), `{amount}`, `{payee}`,
  sent inside each code message and signed by the bank, so the SIM shows only text that bank wrote. The SIM puts the
  bank's catalog name in front, keeps its own PIN screen, and drops a message whose wording is not signed by the
  slot's bank. Up to 3 SMS. Nothing is stored on the SIM ahead of time.
- Setting per bank: `Platform.setWordingMode` (`BUILT_IN` / `BANK_WORDING`), `DemoBank.useOwnWording(template)`.
  The platform refuses a code message bigger than the bank's setting allows.
- RAM on the SIM grew by about 340 bytes (3-part reassembly, one wording buffer); only the newest held code keeps
  its bank wording, older held codes fall back to the built-in wording. Measure on real cards (tier 2a).
- `WordingTest`: 6 tests.

## Done (16 December 2026): hybrid post-quantum (protocol 2.1)

- Per-SIM AES-256 pre-shared key derived in the HSM (`Hsm.simPsk`, SoftHsm and PKCS#11), loaded at personalisation,
  diversified per bank slot. Codes are sealed with AES-256-CCM under HKDF-SHA-384(ECDH, slot PSK): both are needed.
- Setup proof uses HMAC-SHA-384 and the slot PSK; ACTIVATE, UNLOCK and every MO carry a 16-byte MAC under it.
- Applet: SHA-384 HMAC/HKDF and AES-256 in the Kit; converts to a CAP file. 2 new applet tests (no PSK, no MAC).
- docs/SECURITY_PQ_AI.md: threat table, what is not post-quantum yet, AI-driven attacks, patent note.
- 47 tests run locally (plus the SoftHSM2 test in CI).

## Done (16 December 2026): high-availability platform in core Java

- New module `sotp-cluster`: the platform on 3 or 5 nodes with Raft written in plain Java (no framework). Leader
  election with pre-vote, stickiness and check-quorum; replicated, fsynced, AES-256-GCM encrypted log; exactly-once
  bank calls; at-least-once SMS and webhooks from the leader with ordered lanes; TCP between nodes (optional mutual
  TLS); per-bank rate limits and backpressure; `/health`, `/leader`, `/status`.
- `PlatformApi` interface: `Platform` (one process) and `ClusterClient` (cluster) are interchangeable; the mock bank
  uses the interface. Webhooks get an event id; the mock bank ignores repeats.
- `ClusterEndToEndTest` runs the real applet against a 3-node cluster and kills leaders between payments;
  `ClusterLabDemo` shows it. Details: docs/CLUSTER.md.
- Also done the same day: snapshots and log compaction (chunked InstallSnapshot), adding and removing nodes while
  running (learner, then voter), ReadIndex reads, the HTTPS/JSON bank API with API keys and idempotency keys
  (`BankApiServer`, `HttpPlatformClient`), Prometheus metrics, and mutual TLS between nodes.

## Done (16 December 2026): Python reference on protocol 2.1

- `reference-python/` 0.6.0: hybrid keys, MACs and per-bank wording, matching the Java code. 109 Python tests.
- Frozen `v21_hybrid` vectors; `VectorsTest` (15) and `AppletTest` reproduce them byte for byte.

## Done (16 December 2026): field lab (docs/FIELD_LAB.md)

- **Virtual GSM network** (lab/virtual-gsm): OsmoMSC with SMPP, OsmoBSC, osmo-bts-virtual, OsmoHLR and OsmocomBB
  phones, no radio; one-command build and start, Docker image. `VirtualPhoneBridge` joins a virtual phone to the
  applet. `VirtualGsmTest` (setup, code, receipt; moving a bank to a second SIM) passes, also in CI.
- **Found and fixed on the real MSC**: receipts as GSM 7-bit or UCS-2 (Latin-1 refused), destination TON/NPI,
  alphanumeric sender IDs (a failed one blocked the subscriber's SMS queue).
- **Card probe** (`SotpProbe.cap`, `CardProbe`): algorithms, P-256 checked against BouncyCastle (#19), memory,
  timing; `CardBenchmark` for #18. `-Dsotp.card=pcsc` runs any journey on a real card.

## Done (16 December 2026): SIM Toolkit simulator (docs/STK_SIMULATOR.md)

- **sotp-uicc-sim**: our copy of the TS 102 241 `uicc.toolkit` API and `UiccSimulator` (card OS and toolkit
  framework on jCardSim). The toolkit shell now compiles in Maven and runs every journey (`-Dsotp.card=uicc`),
  also over the virtual GSM network. `Handset` handles SET UP MENU and TIMER MANAGEMENT.
- Fixed a buffer overflow in the shell for 3-SMS codes with the bank's own wording.
- OpenBTS not added: Osmocom covers the virtual network now and the radio later.

## Done (19 December 2026): route R8, SecureOTP from the bank's app or web (docs/JOURNEYS_R8_PORTAL.md)

- No USSD needed: the bank's app or internet banking turns SecureOTP on (8-digit code, 30 minutes), shows status,
  sets up a new SIM on the same number, turns it off or reports a lost phone. Keys, code entry and PIN stay on the SIM.
- Foreign residents: the bank records NID or passport; NID checks are refused for passport holders, who recover
  and unlock at a branch with passport and visa or work permit.
- `BankPortal`, `PortalServer` (plain JDK), `PortalTest` (8 tests over HTTP), `PortalLabDemo`.

## Done (22 December 2026): red-team review, protocol 3.0, fraud guard

- A red-team review of the whole system: 13 attacks were shown to work on the old version (`RedTeamTest`, `RedTeamInfraTest`). All 13 now
  fail, and the tests stay as a guard. More weaknesses were found by reading and closed.
- **Protocol 3.0** ([PROTOCOL.md](PROTOCOL.md)) replaces 2.1: ML-KEM-768 on the SIM, ML-DSA-65 signatures, no elliptic curves in any
  message, and a key per bank that the platform does not have. SIMs set up with 2.x must be set up again.
- **Servers**: hybrid post-quantum TLS or no start, signed webhooks, log always encrypted with a key from the HSM, limits everywhere.
- **`sotp-guard`**: fraud guard in plain Java, trained on made-up data so far.
- The Python reference stays at 2.1 as history.
- **Later the same day, the gaps left open**: banks sign their own entry and the card issuer checks it; banks can be added or re-keyed on
  SIMs in use (CATALOG_ENTRY); ML-KEM on the SIM without secret-dependent steps; a separate key service; certificate roles; TLS to
  the SMS centre; a real sign-in on the portal; a watch for slow theft. OPEN_ISSUES #29 to #37.

## Done (22 December 2026, evening): protocol 3.1, the finalized system with new methods only

- The owner's decision: no key hardware, SIM only, and only the methods change. The platform and the card issuer gave up every customer key; the key
  is agreed by ML-KEM-768 and P-256 together. The key service and the HSM code were removed.
- The rest of v0.5.1 is now in Java: Bangla screens, alert styles, time on screen, code format, "Add a bank" (R5), the SMS keyword (R6), the shared
  USSD code (R2).
- What still differs from v0.5.1, and why: [SECURITY_PQ_AI.md](SECURITY_PQ_AI.md) section 5.

## Next, in order

1. **Real cards** (docs/LAB_SETUP.md, tier 2a): `CardProbe`, then `CardBenchmark`, on 3 card models. This decides whether ML-KEM in the
   applet is fast and small enough (#18).
2. **Outside review** of the applet (power measurements on a real card) and of protocol 3.1.
3. **Guard on real history**: a bank trains it on its own payments and lets it watch silently first.
4. **Bangla on real phones** (#20), and the filter for SIM-data SMS in the operator agreement (#38).
5. **Toolkit shell on a card**: build `ant cap` against the official `uicc.toolkit` exports, run tier 2b.
6. **Personalisation** through the card issuer's secure channel (`CardIssuer` shows the checks it must make).
7. **Tier 3** private network, after BTRC permission.

## Not settled on paper (gates)

See [OPEN_ISSUES.md](OPEN_ISSUES.md) #18 to #24.
