# Development environment

Work moves through five tiers. Each tier keeps the previous one's tests passing.

| Tier | What runs | Hardware | Exit test |
|---|---|---|---|
| 0. Software network (this repo) | KGES, SoftHsm, virtual SMSC, virtual phone, simulated applet | laptop | `pytest` green, demo runs |
| 1. Applet in a simulator | Java Card applet in jCardSim, driven by the same test vectors | laptop | every vector reproduced by the applet |
| 2. Applet on a test SIM, cable | applet on a programmable USIM; ENVELOPEs sent over a PC/SC reader | test SIMs + USB reader | demo runs with the real card as `CardBackend` |
| 3. Private lab network | Osmocom 2G (OsmoBTS/OsmoBSC/OsmoMSC/OsmoHLR) or a licensed small cell, shielded | SDR/BTS, RF shield box, feature phone + smartphone | real SMS-PP reaches the phone, STK screens shown |
| 4. Operator staging, then pilot | operator SMSC + OTA platform, real SPI keys | operator lab | operator acceptance |

## Tier 0: this repository

```
python -m pip install -r requirements.txt   # Python 3.11+
python -m secureotp.demo        # end-to-end story
python -m pytest -q             # 46 tests
python -m testvectors.generate --check
```

The virtual SMSC log is what an aggregator would see; `test_only_ciphertext_on_the_network`
proves no OTP, amount text or payee text appears in it.

## Tier 1: jCardSim

- JDK 11, Apache Ant, ant-javacard, Oracle Java Card SDK 3.0.4/3.0.5 (classic kit).
- jCardSim does not emulate the ETSI toolkit, so call the handler methods directly from a
  JUnit test with the SOP bytes from `vectors.json`, and stub the proactive commands.

## Tier 2: test SIM over a cable

Yes, the applet can be loaded and exercised over a cable without any network:

1. Buy programmable USIMs with known card-manager keys (for example sysmocom sysmoISIM-SJA2
   or a SIM vendor's developer card that supports Java Card + toolkit).
2. A PC/SC reader (any CCID USB reader). Install `pcscd`, `GlobalPlatformPro` (`gp`) and `pySim`.
3. Install: `gp -key <KIC/KID/KIK from the card's data sheet> -install SecureOtpApplet.cap`
   with toolkit install parameters (TAR `534F54`, menu entry, minimum security level 00 for lab).
4. Send ENVELOPEs: write a `CardBackend` with `pyscard` that sends
   `phone.receive_sms()`-built APDUs to the card, answers `91 xx` with FETCH/TERMINAL RESPONSE,
   and maps proactive DISPLAY TEXT/GET INPUT/SELECT ITEM to the scripted UI.
5. A cable test proves the applet logic; it does not prove that a handset delivers SMS-PP to
   the card. That is tier 3.

## Tier 3: private 2G lab network

Osmocom gives a full core on a laptop: OsmoMSC exposes SMPP (point the KGES SMSC adapter at it)
and OsmoHLR handles subscribers and USSD (EUSE) for the registration menu.

**Radio law:** transmitting on mobile bands needs permission from BTRC. Use an RF shield box and
the lowest power, or a cabled setup (BTS to phone through attenuators), and get written approval
before any over-the-air test.

## Rules

- Development keys (including every key in `testvectors/`) never go to production.
- SPI 00 00 (no OTA security) only on lab cards and lab networks.
- Test data uses fictional institutions and numbers.
- The design is confidential until the patent application is filed: keep the repo private.
