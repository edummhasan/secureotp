# Lab tiers: from laptop to real SIMs

You have no operator network, so the work climbs these tiers. Each keeps the previous tier's tests passing.

| Tier | Runs | Hardware | Status | Exit test |
|---|---|---|---|---|
| 0 | Python reference (`reference-python/`) | laptop | history (protocol 2.1) | `pytest` |
| 1 | Java applet in jCardSim, platform, bank, SMPP SMSC sim | laptop | **done** (`mvn install`) | `mvn install` |
| 1b | Same journeys over a real GSM core: OsmoMSC, OsmoBSC, virtual BTS, OsmocomBB phones (docs/FIELD_LAB.md) | laptop or Docker | **done** (2 journeys) | `VirtualGsmTest` |
| 1c | The SIM Toolkit applet (uicc.toolkit shell) in a simulated UICC, on all journeys, also over 1b (docs/STK_SIMULATOR.md) | laptop | **done** | `-Dsotp.card=uicc` |
| 2a | Lab CAP on a Java Card over a USB reader | Java Card 3.0.5 with P-384, SHA-384 and AES-256, at least 2,900 bytes of free RAM + reader | next | applet tests pass on the card |
| 2b | SIM CAP (toolkit shell) on a programmable USIM | test USIM + reader | after 2a | ENVELOPE / FETCH flow on the card |
| 3 | Private 2G network in a shielded box | SDR or small BTS, RF shield box, phones | needs BTRC permission | real SMS-PP to a phone, STK screens |
| 4 | Operator staging, then pilot | operator lab | needs an operator | operator acceptance |

## Tier 2a: the applet on a real card, over a cable

1. **Buy**: two or three Java Card 3.0.5 cards with P-384, SHA-384 and AES-256, at least 2,900 bytes of free RAM,
   and known GlobalPlatform keys (developer cards, for example NXP JCOP4 J3R180 or similar), and any CCID USB
   reader. Ask the seller about P-384 and free RAM: see the table below.
2. **Install**: [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) (`gp.jar`).
3. **Build and load**: in `sotp-applet/`, `ant lab-cap`, then
   `java -jar gp.jar --install build/SecureOtpClassic384Lab.cap` (add `--key` if the card's keys are not the default).
4. **Check the card first**: load `SotpClassic384Probe.cap` (`ant probe-cap`) and run `CardProbe` (docs/FIELD_LAB.md part B):
   algorithms, correct answers, memory and timing.
5. **Run**: add `-Dsotp.card=pcsc` to any journey test or demo; the first SIM is then the real card
   (docs/FIELD_LAB.md part C).
6. **Measure** open issue #18 with `CardBenchmark -Dsotp.card=pcsc` (a code under 1 s, a setup under 3 s of card time) on each card model.

## Which cards can do P-384

From the public [JCAlgTest results](https://github.com/crocs-muni/jcalgtest_results) (150 card reports, read on 22 December 2026) and the makers'
data. A result there is for one sample of a card: run `CardProbe` on yours, and get it from the vendor in writing.

**RAM.** The applet reserves 2,262 bytes of clear-on-reset RAM when it is installed (counted from the source). The card's own SHA-384, signature
and AES objects take about 460 more on a J3R180, by the same public results: about 2,730 together. Until 22 December 2026 the applet alone reserved
4,180, which was more than any J3R180 below has. The figures are free RAM as the cards reported it. **None of these cards has run our
applet yet**, so buy one or two, run `CardProbe`, and order more only after that. `CardProbe` fails a card with too little RAM.

| Card | P-384 keys, ECDH (X, and X with Y), ECDSA with SHA-384 | Free RAM (bytes) | Use |
|---|---|---|---|
| NXP JCOP4 J3R180 | all | 3,208 to 4,150 | tier 2a: fits, with about 480 bytes to spare on the smallest. Not a SIM. Buy one with ECC: some J3R150 and J3R200 cards are sold without it |
| Infineon SECORA ID X (Java Card 3.0.5) | all | 6,605 | tier 2a: the most room. Not a SIM. Ask for open samples with known card keys |
| Comprion test eUICC | all | 6,598 | a test eSIM; applets go in through a profile, not as in this guide |
| Taisys SIMoME Vault (2019) | all | 11,202 | a real SIM shape |
| Taisys SIMoME Vault (2016) | no ECDH with Y | 12,252 | not usable as it is |
| sysmocom sysmoISIM-SJA5, SJA2, sysmoUSIM-SJS1 | no elliptic curves, no SHA-384 | | **not usable** |

Of the 150 reports, 63 show P-384 keys, 41 ECDH with X and Y, and 64 ECDSA with SHA-384. **Many SIMs sold today cannot run this edition.** On the
J3R180 one ECDH takes about 31 ms on P-384 against 20 ms on P-256, a signature 45 against 32, a check 48 against 30, so speed is not
expected to be the problem.

## Tier 2b: the SIM toolkit version

Needs programmable USIMs with toolkit support and their card-manager keys, **with P-384** (the table below; the usual
sysmocom test SIMs do not have it), plus the `uicc.toolkit` export files and jar for `exports/`.
`ant cap` builds `SecureOtpClassic384Sim.cap`. The toolkit shell (`src/toolkit/java`) already runs every journey in the
toolkit simulator (tier 1c, docs/STK_SIMULATOR.md), but against our own copy of the API: the first build with
the official export files and the first load on a card are the real check. Install with toolkit parameters (TAR `534F54`,
one menu entry, minimum security level 00 on lab cards only). Use pySim or a script to send the ENVELOPEs that
`Handset` builds.

A cable proves the applet; it does not prove that a phone hands SMS-PP to the SIM. That is tier 3.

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
