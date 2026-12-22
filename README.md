# SecureOTP

**Confidential until the patent application is filed. Keep this repository private.**

One-time codes delivered to the SIM card, not the SMS inbox. The finalized SIM-only system, with post-quantum methods (protocol 3.1):

- **Only the SIM and the bank have a customer's key.** They agree it at setup with ML-KEM-768 and P-256 together. The platform in between and the card
  issuer have none: they cannot read a code or make one up.
- **Post-quantum signatures and links.** ML-DSA-65 for banks and platform, TLS with ML-KEM between servers, AES-256 for every code.
- **A fraud guard** (machine learning, inside the bank) that can only make the bank stricter.
- **No key hardware.** The SIM is the only secure device in the system.
- **English and Bangla screens**, and every way to start: the bank's USSD, a shared USSD code, branch, the SIM menu, an SMS keyword, the bank's app or web.
- **The PIN never leaves the SIM.**
- **OTP only.** The bank confirms payments itself.
- **One SecureOTP PIN** for every code from every bank.
- **Codes arrive by SIM data download** (TP-PID 7F, class 2), never in the Messages inbox, and are wiped from
  the SIM 5 minutes after arrival (10 by choice).
- **Bank-led setup** with a setup code that only the bank and the customer see.
- **No phone app.** The bank's own app or internet banking can still turn SecureOTP on and off (route R8, no USSD
  needed, built for foreign residents): it is a control panel; keys, setup code entry and PIN stay on the SIM
  (docs/JOURNEYS_R8_PORTAL.md).

## Modules

| Module | What |
|---|---|
| `sotp-protocol` | SOP messages, crypto, SMS / OTA / ENVELOPE codecs |
| `sotp-applet` | The SIM applet (Java Card 3.0.5), its screens in English and Bangla (`screens/`), and `build.xml` for CAP files |
| `sotp-platform` | The SecureOTP platform, SMPP client, and the card issuer's checks (`CardIssuer`) |
| `sotp-guard` | The fraud guard: an isolation forest, fixed rules and a watch for slow theft, in plain Java ([docs/SECURITY_PQ_AI.md](docs/SECURITY_PQ_AI.md)) |
| `sotp-mockbank` | A fictional bank, and its SecureOTP web app (`BankPortal`, `PortalServer`, route R8) |
| `sotp-uicc-sim` | SIM Toolkit simulator: our `uicc.toolkit` API copy and a simulated UICC on jCardSim (docs/STK_SIMULATOR.md) |
| `sotp-smpp-sim` | Lab SMSC (SMPP server) and virtual handsets |
| `sotp-cluster` | High-availability platform: 3 or 5 nodes, Raft consensus in core Java, fail-over, snapshots, live membership changes, HTTPS/JSON bank API, metrics ([docs/CLUSTER.md](docs/CLUSTER.md)) |
| `sotp-tests` | Applet tests in jCardSim, end-to-end tests (single platform and cluster), `LabDemo`, `ClusterLabDemo`, `PortalLabDemo` (R8 in a browser), field lab (`FieldLabDemo`, `CardProbe`, `CardBenchmark`) |
| `lab/virtual-gsm` | Virtual GSM network (Osmocom, no radio): scripts, configs, lab patches, Docker image |
| `reference-python` | History: the Python reference of protocol 2.1, frozen. The Java code has moved on to 3.1 |
| `testvectors` | Test vectors, test keys only: `v31.json` for protocol 3.1, `vectors.json` for the older ones |

## Quick start

```
mvn install                                   # build and run all tests (JDK 17+)
mvn -q -pl sotp-tests exec:java               # the demo
mvn -q -pl sotp-tests exec:java -Dexec.mainClass=bd.secureotp.lab.ClusterLabDemo   # 3 nodes, leader killed
```

The whole system is Java. You do not need Python to build, run or change anything.

Eclipse: [docs/ECLIPSE_SETUP.md](docs/ECLIPSE_SETUP.md). Real cards and networks: [docs/LAB_SETUP.md](docs/LAB_SETUP.md).
Dummy GSM network, card probe and real-card runs: [docs/FIELD_LAB.md](docs/FIELD_LAB.md).
What is next: [docs/ROADMAP.md](docs/ROADMAP.md). Protocol: [docs/PROTOCOL.md](docs/PROTOCOL.md).
Security: [docs/SECURITY_PQ_AI.md](docs/SECURITY_PQ_AI.md).
Decisions and gates: [docs/OPEN_ISSUES.md](docs/OPEN_ISSUES.md).
