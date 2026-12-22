# Lab tiers: from laptop to real SIMs

You have no operator network, so the work climbs these tiers. Each keeps the previous tier's tests passing.

| Tier | Runs | Hardware | Status | Exit test |
|---|---|---|---|---|
| 0 | Python reference (`reference-python/`) | laptop | history (protocol 2.1) | `pytest` |
| 1 | Java applet in jCardSim, platform, bank, SMPP SMSC sim | laptop | **done** (34 tests) | `mvn install` |
| 1b | Same journeys over a real GSM core: OsmoMSC, OsmoBSC, virtual BTS, OsmocomBB phones (docs/FIELD_LAB.md) | laptop or Docker | **done** (2 journeys) | `VirtualGsmTest` |
| 1c | The SIM Toolkit applet (uicc.toolkit shell) in a simulated UICC, on all journeys, also over 1b (docs/STK_SIMULATOR.md) | laptop | **done** | `-Dsotp.card=uicc` |
| 2a | Lab CAP on a Java Card over a USB reader | Java Card 3.0.5 with SHA-384 and AES-256, about 5 KB of free RAM + reader | next | applet tests pass on the card |
| 2b | SIM CAP (toolkit shell) on a programmable USIM | test USIM + reader | after 2a | ENVELOPE / FETCH flow on the card |
| 3 | Private 2G network in a shielded box | SDR or small BTS, RF shield box, phones | needs BTRC permission | real SMS-PP to a phone, STK screens |
| 4 | Operator staging, then pilot | operator lab | needs an operator | operator acceptance |

## Tier 2a: the applet on a real card, over a cable

1. **Buy**: two or three Java Card 3.0.5 cards with SHA-384 and AES-256, about 5 KB of free RAM,
   and known GlobalPlatform keys (developer cards, for example NXP JCOP4 J3R180 or similar), and any CCID USB
   reader. Ask the seller about SHA-384 and free RAM. Elliptic curves are no longer needed.
2. **Install**: [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) (`gp.jar`).
3. **Build and load**: in `sotp-applet/`, `ant lab-cap`, then
   `java -jar gp.jar --install build/SecureOtpLab.cap` (add `--key` if the card's keys are not the default).
4. **Check the card first**: load `SotpProbe.cap` (`ant probe-cap`) and run `CardProbe` (docs/FIELD_LAB.md part B):
   algorithms, correct answers, memory and timing.
5. **Run**: add `-Dsotp.card=pcsc` to any journey test or demo; the first SIM is then the real card
   (docs/FIELD_LAB.md part C).
6. **Measure** open issue #18 with `CardBenchmark -Dsotp.card=pcsc` (a code under 1 s; the ML-KEM step at setup under 30 s) on each card model.

## Tier 2b: the SIM toolkit version

Needs programmable USIMs with toolkit support and their card-manager keys, for example sysmocom sysmoISIM-SJA5
(check the shop for the current model), plus the `uicc.toolkit` export files and jar for `exports/`.
`ant cap` builds `SecureOtpSim.cap`. The toolkit shell (`src/toolkit/java`) already runs every journey in the
toolkit simulator (tier 1c, docs/STK_SIMULATOR.md), but against our own copy of the API: the first build with
the official export files and the first load on a card are the real check. Install with toolkit parameters (TAR `534F54`,
one menu entry, minimum security level 00 on lab cards only). Use pySim or a script to send the ENVELOPEs that
`Handset` builds.

A cable proves the applet; it does not prove that a phone hands SMS-PP to the SIM. That is tier 3.

## Optional: an HSM for the platform's master key

**Not needed.** The platform's master key lives in a file closed with a passphrase ([CLUSTER.md](CLUSTER.md)). This section is only for an operator
that has an HSM and wants to use it.

The platform has one master key. Everything else is derived from it: the SIM keys, the ML-DSA-65 signing key and the key of the
cluster's log. Only the key service uses it. `Pkcs11Hsm` uses the JDK's SunPKCS11 provider, so the lab can use SoftHSM2 and production a network HSM with no
code change.

On Ubuntu/WSL:

```
sudo apt install softhsm2
softhsm2-util --init-token --free --label sotp --pin 1234 --so-pin 5678
java -cp <classpath> bd.secureotp.cluster.ClusterNodeMain --pkcs11 /usr/lib/softhsm/libsofthsm2.so:0:1234:master --create-master
```

Create the master **once**, and back it up the way the HSM's maker describes: without it every SIM must be replaced. A node that does not find
the key stops with an error; it never makes a new one by itself. In Java,
`new Pkcs11Hsm("/usr/lib/softhsm/libsofthsm2.so", 0, "1234".toCharArray(), "master")` replaces `SoftHsm` in `LabNetwork`.
`Pkcs11HsmTest` does this against SoftHSM2 on every push; locally it runs when `SOFTHSM2_LIB` points at `libsofthsm2.so` and a token `sotp`
with PIN 1234 exists, and is skipped otherwise.

## Tier 3: private 2G network

Osmocom (OsmoBTS/OsmoBSC/OsmoMSC/OsmoHLR) with an SDR or small BTS. The same core already runs without radio in
tier 1b (lab/virtual-gsm): for tier 3 replace osmo-bts-virtual with a real BTS and the OsmocomBB phones with real
phones; the platform side does not change.

**Radio law:** transmitting on mobile bands in Bangladesh needs BTRC permission. Until then use an RF shield box at
the lowest power, or a cabled setup with attenuators, and get written approval before any over-the-air test.

## Rules

- Development keys (every key in `testvectors/`, and the lab card secrets) never go to production.
- SPI 00 00 (no OTA security) and the lab commands (`Lab.ENABLED`, which `ant cap` switches off) only on
  lab cards.
- Fictional banks, accounts and numbers only.
- The repository stays private until the patent application is filed.
