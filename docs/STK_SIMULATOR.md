# SIM Toolkit simulator: the real SIM version of the applet, on the PC

Before any SIM arrives, the SIM version of the applet (the `uicc.toolkit` shell in
`sotp-applet/src/toolkit/java`) runs on the PC exactly as a phone would drive it: SMS-PP DOWNLOAD, SELECT ITEM,
GET INPUT, DISPLAY TEXT, SEND SHORT MESSAGE, TIMER MANAGEMENT and the SIM menu. Everything is Java.

```
bank -> platform -> SMPP -> SMSC (lab, or OsmoMSC) -> phone (Handset, or the OsmocomBB virtual phone)
     -> ENVELOPE / FETCH / TERMINAL RESPONSE APDUs -> UiccSimulator (card OS + toolkit framework)
     -> processToolkit -> SecureOtpToolkitApplet -> ProactiveHandler.send() -> back to the phone
```

## What is in it

| Part | Where | What it does |
|---|---|---|
| `uicc.toolkit` API | `sotp-uicc-sim/src/main/java/uicc/toolkit` | Our own Java copy of the ETSI TS 102 241 classes the shell uses (same names, methods and constants). Maven compiles the shell against it. |
| `UiccSimulator` | `sotp-uicc-sim/.../uiccsim` | Plays the card OS and toolkit framework on top of jCardSim: registry, menu, timers, SMS-PP checks (TAR, SPI, joining up to 8 SMS parts), handlers, and pausing the applet inside `send()` until the phone answers. |
| `Handset` | `sotp-smpp-sim` | The phone: TERMINAL PROFILE (`powerOn()`), SET UP MENU, TIMER MANAGEMENT with real terminal timers, plus the commands it already handled. |
| `-Dsotp.card=uicc` | `Cards` | Any test or demo runs on the toolkit applet instead of the lab applet. |

## How to run it

In Eclipse, add `-Dsotp.card=uicc` to the VM arguments of any JUnit run or demo. On the command line:

```
mvn install                                         # includes ToolkitAppletTest and UiccSimulatorTest
mvn test -pl sotp-tests -Dsotp.card=uicc            # every journey on the toolkit applet
mvn test -pl sotp-tests -Dsotp.card=uicc -Dsotp.uicc.trace=1 -Dtest=EndToEndTest   # print each ENVELOPE, event, command
```

Over the virtual GSM network (docs/FIELD_LAB.md part A): `lab/virtual-gsm/run-lab.sh 2`, then
`SOTP_VGSM=1 mvn test -pl sotp-tests -Dtest=VirtualGsmTest -Dsotp.card=uicc`. The SMS goes through OsmoMSC,
OsmoBSC and the OsmocomBB phone, and the phone's SIM is the toolkit applet.

CI runs the whole suite on both applets, and the virtual GSM journeys on both.

## What it found

- The shell copied an SMS-PP's secured data into a 300-byte buffer. A code with the bank's own wording (3 SMS,
  up to 360 bytes) would have crashed the applet on a real SIM. The shell now copies straight into the applet's
  360-byte message buffer, which also saves 300 bytes of RAM on the SIM.
- `ToolkitAppletTest` checks that the toolkit applet gives the phone the same commands and the person the same
  screens as the lab applet, apart from SET UP MENU and the 60-second timer, which only a real SIM uses.

## Limits (what only a real SIM can prove)

- **OTA security is not simulated.** Only command packets with SPI `00 00` are accepted, as on the lab cards.
  KIc/KID ciphering and MAC, counters and response packets come from the SIM vendor's card OS.
- **The API is our own copy, not ETSI's.** Names and behaviour follow TS 102 241 (for example, the secured data
  offset is counted in the SMS TPDU TLV's value). `ant cap` still compiles the shell against the official
  `uicc.toolkit` export files (free from ETSI with TS 102 241, or from the SIM vendor), and the card then tells
  us if a call differs. Never put `sotp-uicc-sim` into a CAP file.
- **Joining concatenated SMS-PP is done by the simulated card OS.** Check on the target card that it joins the
  parts before the applet is triggered (TS 102 241 behaviour); if not, the lab applet's own joining code is ready.
- A phone's real behaviour (which handsets pass class 2 / PID 7F SMS to the SIM, menu display, timer accuracy)
  needs tier 3.

## OpenBTS or Osmocom?

Keep Osmocom; don't add OpenBTS. OpenBTS has had no real maintenance for years, only does GSM with a radio
(USRP-class hardware, no radio-less virtual mode like osmo-bts-virtual), and its SMS path (smqueue over SIP) has no
SMPP for the platform. Osmocom already runs our virtual network in CI. When tier 3 comes, the same OsmoMSC,
OsmoBSC and OsmoHLR configs work with a real radio through osmo-bts-trx and osmo-trx (USRP B200/B210 or
LimeSDR), inside an RF shield box and only with BTRC permission.
