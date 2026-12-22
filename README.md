# SecureOTP Classic-384 1.0

**Confidential until the patent application is filed. Keep this repository private.**

One-time codes delivered to the SIM card, not the SMS inbox. **This branch is a separate edition**: the first SIM-only version (0.5.1) with
**P-384** and **AES-256** in place of P-256 and AES-128. The post-quantum version is another edition, on its own branch; neither replaces the
other. **Classic-384 is not safe against a large quantum computer** ([docs/SECURITY.md](docs/SECURITY.md)).

- **The keys live on the SIM.** The SIM makes its own P-384 key pairs for each bank, and only the public halves leave it.
- **Only the bank and the SIM can open a code.** The platform in between cannot read a code or make one up.
- **Nobody inside the platform can pose as a bank.** Banks sign their own keys, and the card issuer and the SIM check them.
- **No key hardware.** No HSM: the SIM is the only secure device in the system.
- **The PIN never leaves the SIM.** One SecureOTP PIN for every code from every bank.
- **OTP only.** The bank confirms payments itself.
- **Codes arrive by SIM data download** (TP-PID 7F, class 2), never in the Messages inbox, and are wiped from
  the SIM 5 minutes after arrival (10 by choice). A code takes 2 SMS.
- **Bank-led setup** with a 6-digit setup code that only the bank and the customer see.
- **English and Bangla screens**, and every way to start: the bank's USSD, a shared USSD code, branch, the SIM menu, an SMS keyword,
  the bank's app or web.
- **No phone app.** The bank's own app or internet banking can still turn SecureOTP on and off (route R8, no USSD
  needed, built for foreign residents): it is a control panel; keys, setup code entry and PIN stay on the SIM
  (docs/JOURNEYS_R8_PORTAL.md).

## Modules

| Module | What |
|---|---|
| `sotp-protocol` | SOP messages, crypto, SMS / OTA / ENVELOPE codecs |
| `sotp-applet` | The SIM applet (Java Card 3.0.5), its screens in English and Bangla (`screens/`), and `build.xml` for CAP files |
| `sotp-platform` | The SecureOTP platform, its key file, SMPP client, and the card issuer's checks (`CardIssuer`) |
| `sotp-mockbank` | A fictional bank, and its SecureOTP web app (`BankPortal`, `PortalServer`, route R8) |
| `sotp-uicc-sim` | SIM Toolkit simulator: our `uicc.toolkit` API copy and a simulated UICC on jCardSim (docs/STK_SIMULATOR.md) |
| `sotp-smpp-sim` | Lab SMSC (SMPP server) and virtual handsets |
| `sotp-cluster` | High-availability platform: 3 or 5 nodes, Raft consensus in core Java, fail-over, snapshots, live membership changes, HTTPS/JSON bank API, metrics ([docs/CLUSTER.md](docs/CLUSTER.md)) |
| `sotp-tests` | Applet tests in jCardSim, end-to-end tests (single platform and cluster), `LabDemo`, `ClusterLabDemo`, `PortalLabDemo` (R8 in a browser), field lab (`FieldLabDemo`, `CardProbe`, `CardBenchmark`) |
| `lab/virtual-gsm` | Virtual GSM network (Osmocom, no radio): scripts, configs, lab patches, Docker image |
| `reference-python` | History: the Python reference of protocol 2.1, frozen |
| `testvectors` | Test vectors, test keys only: `classic384.json` for this edition, `vectors.json` for the older protocols |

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
Security: [docs/SECURITY.md](docs/SECURITY.md).
Decisions and gates: [docs/OPEN_ISSUES.md](docs/OPEN_ISSUES.md).
