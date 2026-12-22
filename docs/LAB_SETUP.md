# Lab tiers: from laptop to real SIMs

You have no operator network, so the work climbs these tiers. Each keeps the previous tier's tests passing.

| Tier | Runs | Hardware | Status | Exit test |
|---|---|---|---|---|
| 0 | Python reference (`reference-python/`) | laptop | history (protocol 2.1) | `pytest` |
| 1 | Java applet in jCardSim, platform, bank, SMPP SMSC sim | laptop | **done** (34 tests) | `mvn install` |
| 1b | Same journeys over a real GSM core: OsmoMSC, OsmoBSC, virtual BTS, OsmocomBB phones (docs/FIELD_LAB.md) | laptop or Docker | **done** (2 journeys) | `VirtualGsmTest` |
| 1c | The SIM Toolkit applet (uicc.toolkit shell) in a simulated UICC, on all journeys, also over 1b (docs/STK_SIMULATOR.md) | laptop | **done** | `-Dsotp.card=uicc` |
| 2a | Lab CAP on a Java Card over a USB reader | Java Card 3.0.5 with SHA-384, AES-256 and P-256 key agreement, at least 3,100 bytes of free RAM + reader | next | applet tests pass on the card |
| 2b | SIM CAP (toolkit shell) on a programmable USIM | test USIM + reader | after 2a | ENVELOPE / FETCH flow on the card |
| 3 | Private 2G network in a shielded box | SDR or small BTS, RF shield box, phones | needs BTRC permission | real SMS-PP to a phone, STK screens |
| 4 | Operator staging, then pilot | operator lab | needs an operator | operator acceptance |

## Tier 2a: the applet on a real card, over a cable

1. **Buy**: two or three Java Card 3.0.5 cards with SHA-384, AES-256 and P-256 key agreement, at least 3,100 bytes
   of free RAM and known GlobalPlatform keys (for example NXP JCOP4 J3R180), and any CCID USB reader. See "Which card"
   below, and get the seller's answer on SHA-384, P-256, free RAM and card keys in writing before you pay.
2. **Install**: [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) (`gp.jar`).
3. **Build and load**: in `sotp-applet/`, `ant lab-cap`, then
   `java -jar gp.jar --install build/SecureOtpLab.cap` (add `--key` if the card's keys are not the default).
4. **Check the card first**: load `SotpProbe.cap` (`ant probe-cap`) and run `CardProbe` (docs/FIELD_LAB.md part B):
   algorithms, correct answers, memory and timing.
5. **Run**: add `-Dsotp.card=pcsc` to any journey test or demo; the first SIM is then the real card
   (docs/FIELD_LAB.md part C).
6. **Measure** open issue #18 with `CardBenchmark -Dsotp.card=pcsc` (a code under 1 s; the ML-KEM step at setup under 30 s) on each card model.

### Which card

The applet reserves 2,688 bytes of RAM when it is installed (`AppletTest` counts it). The card's own SHA-384 and AES
objects take about 250 more on a J3R180, by the same public results: about 2,940 together. Until 22 December 2026 the applet
alone reserved 5,554, more than any J3R180 below has. `CardProbe` fails a card with less than 3,100. The table is from the public [JCAlgTest results](https://github.com/crocs-muni/jcalgtest_results/tree/main/javacard/Profiles/results),
read on 22 December 2026. They are measurements by volunteers on single cards; **none of these cards has run
our applet**, so buy one or two, run `CardProbe`, and order more only after that.

| Card | SHA-384, AES-256, P-256 key agreement | Free RAM (clear-on-reset) | For protocol 3.1 |
|---|---|---|---|
| Infineon SECORA ID X (Java Card 3.0.5) | all | 6,605 bytes | fits, with the most room. Not a SIM. Ask for open samples with known card keys |
| NXP JCOP4 J3R180 | all | 3,208 to 4,150 bytes | fits, with about 270 bytes to spare on the smallest. Not a SIM. The easiest to find for tier 2a. Ask for one with ECC: a J3R200 in the same results has none |
| Taisys SIMoME Vault, 2019 sample | all | 11,202 bytes | the only SIM product found with everything on paper. See tier 2b |
| Taisys SIMoME Vault, 2016 sample | all | 12,252 bytes | reports Java Card 3.0.4, and our CAP is built for 3.0.5 |
| Comprion test eUICC | all | 6,598 bytes | an eSIM test chip: applets go in through a profile, not as in this guide |
| sysmocom sysmoISIM-SJA5 (9FV and S17) | no SHA-384, no elliptic curves | 9,790 and 10,760 bytes | **cannot run it** |
| sysmocom sysmoISIM-SJA2 | no SHA-384, no P-256 keys | 6,640 bytes | **cannot run it** |
| sysmocom sysmoUSIM-SJS1 | none of them | 2,724 bytes | **cannot run it** |

## Tier 2b: the SIM toolkit version

**No SIM on sale is confirmed yet, so do not buy SIMs for this tier now.** It needs programmable USIMs with toolkit
support, their card-manager keys and everything in "Which card", plus the `uicc.toolkit` export files and jar for
`exports/`. The sysmocom SIMs named here before cannot run protocol 3.1; the
[SJA5 manual](https://www.sysmocom.de/manuals/sysmoisim-sja5-manual.pdf) also lists Java Card 3.0.4 and hashes only up to
SHA-256. The Taisys SIMoME Vault is the one to ask about. We found no shop that sells it, and the maker must first confirm
in writing: Java Card 3.0.5, loading our own toolkit applet with `uicc.toolkit`, the export files, the card keys, and
3,400 bytes of free RAM (the toolkit version takes 300 more). Then test one sample with `CardProbe` before ordering more.

`ant cap` builds `SecureOtpSim.cap`. The toolkit shell (`src/toolkit/java`) already runs every journey in the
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
