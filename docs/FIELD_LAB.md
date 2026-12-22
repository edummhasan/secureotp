# Field lab: a dummy GSM network and real-card checks

This lab answers "will it work on a real network, a real SIM and a real phone?" before an operator is involved.
It has three parts, each usable on its own:

| Part | What it proves | Needs |
|---|---|---|
| **A. Virtual GSM network** | the platform's SMPP traffic goes through a real MSC, BSC and BTS stack to a phone and back, byte for byte | Ubuntu 24.04 (native or WSL2) or Docker Desktop |
| **B. Card probe** | a card you may buy has every algorithm, gives correct answers and is fast enough (#18) | a Java Card + USB reader |
| **C. Real card as the SIM** | every journey (tier 1 tests, part A) runs on the real card instead of jCardSim | part B passed, lab CAP loaded |

Nothing here transmits on radio, so none of it needs a BTRC licence. Fictional banks, numbers and test keys only.

## A. Virtual GSM network

```
platform --SMPP--> OsmoMSC --A (SCCP over IPA)--> OsmoBSC --Abis--> osmo-bts-virtual
                     |  \--GSUP--> OsmoHLR                              |
                     |                                    GSMTAP over UDP multicast (loopback)
                     |                                                  |
                     |                         OsmocomBB virtphy + "mobile" (the phone's radio and stack)
                     |                                                  |  VTY: raw SMS TPDUs in and out
                     |                                 VirtualPhoneBridge -> Handset -> SIM (applet)
```

The core is real Osmocom software, the same that runs small operator networks. Ubuntu packages are used where
possible; two programs are built from source with small lab patches (`lab/virtual-gsm/patches/`):

- **osmo-msc 1.9.0**: SCCP over IPA/TCP instead of M3UA/SCTP (WSL2, Docker Desktop and many VMs have no SCTP),
  SGs optional, and alphanumeric sender IDs (TON 5) as operator SMSCs deliver them.
- **OsmocomBB mobile**: prints every received SMS TPDU on its VTY (`% SOTP-MT <hex>`) and accepts
  `sms-tpdu 1 <hex>` to send the exact SMS-SUBMIT the SIM built. The phone logic in between (ENVELOPE to the
  SIM, FETCH, TERMINAL RESPONSE, screens) is our `Handset`, the same class the tier 1 tests use.

There are two virtual cells (6969 and 6970, each its own osmo-bts-virtual on its own multicast groups): odd
phones camp on the first, even phones on the second. On a single virtual cell two phones on dedicated channels at
the same time hear each other and their link layer breaks (a virtual radio artefact, found while testing).

Phone N has IMSI `00101000000000N`, MSISDN `880171100000N` and its VTY on port `4246+N`. SMPP is on port 2775,
ESME `sotp`, password `sotp`.

### Run it on Ubuntu 24.04 or WSL2

```
sudo lab/virtual-gsm/build-osmocom.sh        # once, about a minute: packages + 2 patched builds into /opt/osmocom
lab/virtual-gsm/run-lab.sh 2                 # core + 2 phones, waits until both are registered
```

Then, from Eclipse or Maven on the same machine:

- `FieldLabDemo` (Run As > Java Application; the setup takes well under a minute): setup, a sealed code and the receipt, and a list of what went over
  the air.
- `VirtualGsmTest`: set the environment variable `SOTP_VGSM=1` in the run configuration (or
  `SOTP_VGSM=1 mvn -pl sotp-tests test -Dtest=VirtualGsmTest`). Two journeys: setup, code and receipt with checks
  on every TPDU; and moving a bank from the SIM in phone 1 to a new SIM in phone 2.

Logs: `/tmp/vgsm/*.log`, `/tmp/vgsm/phone_N/mobile.log`. VTYs for poking around: MSC `telnet 127.0.0.1 4254`
(`show subscriber cache`, `show smpp esme`), HLR 4258, BSC 4242, phone N `4246+N` (`show ms 1`).
`lab/virtual-gsm/stop.sh` stops everything.

### Run it on Windows with Docker Desktop

```
cd lab\virtual-gsm
docker compose up --build
```

The container publishes 2775 and 4247 to 4250 on localhost, so `FieldLabDemo` and `VirtualGsmTest` run unchanged
from Eclipse on Windows. GitHub Actions builds this image on every push.

### What it found (fixed in this change)

| Finding | Fix |
|---|---|
| OsmoMSC refused the bank's plain receipt: data_coding 3 (Latin-1) is not supported ("SMPP Unknown Data Coding 0x03"); many operator SMSCs refuse it too | `SmppGateway.sendText` sends GSM 7-bit (data_coding 0) or UCS-2 (8) |
| Destination sent with TON/NPI unknown ("Unsupported NPI: 0") | destination is TON international, NPI ISDN |
| A bank's alphanumeric sender ID could not be encoded and the failed SMS **blocked every later SMS to that subscriber** in the MSC queue | source TON 5 for sender IDs; MSC patched to encode them; lab Handset decodes them |
| OsmoMSC upper-cases sender IDs | nothing relies on their case |

Confirmed working through the real stack: TP-PID 7F and DCS F6 kept, the user data header with the command
packet IE (70 00) and concatenation kept, 2-part MO setup proof delivered to the platform by SMPP deliver_sm and
reassembled, about 2.8 s from the bank's request to the code on the SIM screen.

### Limits (what this does not prove)

- The phone is OsmocomBB plus our `Handset`, not a commercial phone: whether a given Android or feature phone
  passes class 2 / PID 7F to the SIM and shows STK screens is tier 3 (real phones, shielded box, BTRC approval).
- The OTA layer is the lab one (SPI 00 00). An operator's OTA platform adds KIc/KID security.
- The virtual phone cannot start an MO SMS while a connection is still open; the bridge retries after the
  network's answer ("MO SMS failed, try 1 of 8" in the output is that, not an error). Real phones queue.
- Two cells, no handover between them, no load. It is a compatibility check, not a capacity test.

## B. Card probe (before you buy cards in quantity)

```
cd sotp-applet && ant probe-cap                       # build/SotpClassic384Probe.cap (also a CI artifact)
java -jar gp.jar --install build/SotpClassic384Probe.cap        # GlobalPlatformPro, add --key if needed
```

Run `bd.secureotp.lab.CardProbe` (Eclipse: Run As > Java Application, program argument = part of the reader name,
or none for the first reader; `jcardsim` shows a sample report). It prints and saves `card-report-*.md`:

- Java Card version and free persistent and transient memory;
- every algorithm the applet needs (P-384 keys, ECDH and ECDSA, SHA-384, AES-256, secure random);
- SHA-384, AES-256 and P-384 answers checked against the computer;
- time per hash, AES block and P-384 operation, and rough estimates of opening a code and of a setup (**#18**);
- a verdict line.

Remove it afterwards (`gp --delete F0534F543899`).

## C. A real card as the SIM

Load the lab CAP (`ant lab-cap`, `gp --install build/SecureOtpClassic384Lab.cap`) and add `-Dsotp.card=pcsc` (or
`pcsc:<reader name part>`) to any run configuration. The first SIM of the run is then the real card; other SIMs
stay in jCardSim. Works for the tier 1 tests (`EndToEndTest`, `HandoverTest`, `WordingTest`), `LabDemo`,
`FieldLabDemo` and `VirtualGsmTest`.

Personalisation works once per install, so reinstall the CAP before each run, or let the lab do it:
`-Dsotp.gp=C:\tools\gp.jar -Dsotp.cap=...\SecureOtpClassic384Lab.cap` (plus `-Dsotp.gp.args="--key ..."` if needed).

`bd.secureotp.lab.CardBenchmark` with `-Dsotp.card=pcsc` measures open issue #18 on the real applet: time spent
inside the card from the ENVELOPE that brings a sealed code to the screen that shows it, for 10 codes (median and
worst).

## What to buy

| Item | Why | Example |
|---|---|---|
| 2 or 3 Java Card 3.0.5 developer cards, P-384, SHA-384 and AES-256, at least 2,900 bytes of free RAM, known GP keys | parts B and C (tier 2a) | NXP JCOP4 J3R180 or Infineon SECORA ID X (LAB_SETUP.md, "Which cards can do P-384") |
| CCID USB reader | parts B and C | any CCID reader |
| Programmable test USIMs with toolkit and their keys | tier 2b (toolkit shell) | ask for P-384 first; sysmocom sysmoISIM-SJA5 does not have it (LAB_SETUP.md) |
| Later, for tier 3: SIMtrace2 | traces what a real phone sends to the SIM (TERMINAL PROFILE, ENVELOPE) | sysmocom SIMtrace2 |
