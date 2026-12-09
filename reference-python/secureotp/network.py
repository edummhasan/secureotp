"""Software test network (design doc 14.5, "Option 1"): virtual SMS centre and virtual phone.

  KGES --submit_mt--> VirtualSmsc --TPDU--> VirtualPhone --ENVELOPE APDU--> card backend (applet)
  KGES <--on_mo------ VirtualSmsc <--SMS-SUBMIT-- VirtualPhone <--SEND SHORT MESSAGE-- applet

The SMSC keeps a log of every TPDU it carries: this is exactly what an
aggregator or operator can see, and the tests check that no OTP appears in it.
A real test SIM can replace the simulated applet by implementing CardBackend
with PC/SC (see docs/DEV_ENVIRONMENT.md).
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Protocol

from . import tpdu


class Clock:
    def __init__(self, start: int = 1_796_540_400):   # 2026-12-06 around 09:00 Dhaka, Unix seconds
        self.t = start

    def now(self) -> int:
        return self.t

    def advance(self, seconds: int) -> None:
        self.t += seconds


@dataclass
class Traffic:
    direction: str
    msisdn: str
    tpdu: bytes


class VirtualSmsc:
    def __init__(self):
        self.phones: dict[str, "VirtualPhone"] = {}
        self.kges = None
        self.log: list[Traffic] = []

    def attach(self, phone: "VirtualPhone") -> None:
        self.phones[phone.msisdn] = phone
        phone.smsc = self

    def submit_mt(self, msisdn: str, tpdus: list[bytes]) -> None:
        for t in tpdus:
            self.log.append(Traffic("MT", msisdn, t))
        phone = self.phones.get(msisdn)
        if phone:
            for t in tpdus:
                phone.receive_sms(t)

    def submit_mo(self, msisdn: str, tpdus: list[bytes]) -> None:
        for t in tpdus:
            self.log.append(Traffic("MO", msisdn, t))
        self.kges.on_mo(msisdn, tpdus)

    def submit_text(self, msisdn: str, to: str, text: str) -> None:
        self.log.append(Traffic("MO-text", msisdn, text.encode()))
        self.kges.on_keyword(msisdn, to, text)

    def everything_seen(self) -> bytes:
        return b"".join(x.tpdu for x in self.log)


class CardBackend(Protocol):
    def process_envelope(self, apdu: bytes, ui) -> bytes: ...


class VirtualPhone:
    """Plays the handset's part: wraps SIM data-download SMS in ENVELOPE, shows SIM Toolkit
    screens and answers them from a script (or interactively in the demo)."""

    def __init__(self, msisdn: str, card: CardBackend, clock: Clock, verbose: bool = False):
        self.msisdn = msisdn
        self.card = card
        self.clock = clock
        self.verbose = verbose
        self.smsc: VirtualSmsc | None = None
        self.answers: deque = deque()
        self.screens: list[str] = []
        self.idle_text: str | None = None
        self.apdu_log: list[tuple[bytes, bytes]] = []
        self.codes_received: list[str] = []       # setup codes the bank gave through its own channel (v0.4)
        self.last_clear_after = 0
        self.inbox: list[str] = []                # ordinary SMS in the Messages app; SecureOTP codes never land here

    # --- network side
    @property
    def endpoint_id(self) -> bytes:
        return self.card.sim_id

    def receive_sms(self, deliver_tpdu: bytes) -> None:
        d = tpdu.DeliverTpdu.decode(deliver_tpdu)
        if d.pid == tpdu.PID_USIM_DATA_DOWNLOAD and d.dcs & 0x03 == 0x02:
            apdu = tpdu.envelope_sms_pp_download(deliver_tpdu)
            sw = self.card.process_envelope(apdu, self)
            self.apdu_log.append((apdu, sw))
        else:
            self.inbox.append(repr(d.user_data))
            self._show(f"[inbox] {d.user_data!r}")

    # --- SIM Toolkit side (what a handset does for proactive commands)
    def _show(self, text: str) -> None:
        self.screens.append(text)
        if self.verbose:
            print(f"      📱 {self.msisdn} | {text}")

    @property
    def last_text(self) -> str:
        """Last screen the user saw, ignoring the idle-screen notice."""
        return next(s for s in reversed(self.screens) if not s.startswith("[idle screen]"))

    def _answer(self):
        ans = self.answers.popleft() if self.answers else None
        if ans == "<code>" and self.codes_received:       # the code the bank just gave by its own channel
            ans = self.codes_received[-1]
        return ans

    def display_text(self, text: str, clear_after: int = 0) -> None:
        """DISPLAY TEXT. clear_after > 0 = the screen clears itself after that many seconds
        (TS 102 223 DISPLAY TEXT with a duration); 0 = waits for the user."""
        self.last_clear_after = clear_after
        self._show(text.replace("\n", " | ") + (f" [clears after {clear_after} s]" if clear_after else ""))

    def select_item(self, title: str, items: list[str]) -> int | None:
        ans = self._answer()
        idx = items.index(ans) if isinstance(ans, str) else ans
        self._show(f"{title} {items} -> {items[idx] if idx is not None else 'cancel'}")
        return idx

    def get_input(self, prompt: str, hidden: bool, min_len: int, max_len: int) -> str | None:
        ans = self._answer()
        shown = "*" * len(ans) if (hidden and ans) else ans
        self._show(f"{prompt}: {shown}")
        return ans

    def set_idle_text(self, text: str | None) -> None:
        self.idle_text = text
        if text:
            self._show(f"[idle screen] {text}")

    def play_tone(self) -> None:
        pass

    def send_short_message(self, tpdus: list[bytes]) -> None:
        self.smsc.submit_mo(self.msisdn, tpdus)

    def now(self) -> int:
        return self.clock.now()

    # --- user opens the SIM menu (SIM Toolkit > SecureOTP > Pending requests)
    def open_pending_requests(self) -> None:
        self.card.menu_pending(self)

    open_secureotp_messages = open_pending_requests      # v0.2 name

    def open_secureotp_menu(self) -> None:
        self.card.menu_main(self)

    def open_settings(self) -> None:
        self.card.menu_settings(self)

    def open_add_bank(self) -> None:
        self.card.menu_add_bank(self)

    def send_text(self, to: str, text: str) -> None:
        """An ordinary text SMS typed by the user (SMS keyword route)."""
        self.smsc.submit_text(self.msisdn, to, text)
