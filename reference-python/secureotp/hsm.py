"""Software HSM for development (stand-in for a FIPS 140-3 Level 3 HSM).

Protocol 2.0 (v0.5): the platform HSM holds NO customer key. Every customer secret (signing key,
receiving key, PIN, storage key) is on the SIM. What is left here is the platform's own root key,
which signs the institution catalog the applet trusts, and the audit checkpoint key.

Protocol 2.1 (hybrid post-quantum) adds one more secret here: the master of the per-SIM pre-shared keys.
It never leaves the HSM; only each SIM's 32-byte key comes out (for personalisation and for sealing), and a
bank only ever gets its own slot's share of it.

Under 1.x this class also held each SIM's master secret and the per-service encryption keys, and opened
sealed OTPs. Those functions were removed with the shared master.
"""
from __future__ import annotations

import os

from . import crypto


class HsmError(Exception):
    pass


class SoftHsm:
    def __init__(self, root_private_key=None, psk_master: bytes | None = None):
        self._root = root_private_key or crypto.new_private_key()   # applet trust anchor (dev only)
        self._psk_master = psk_master or os.urandom(48)             # 2.1: master of the per-SIM keys (dev only)

    @property
    def root_public(self) -> bytes:
        return crypto.pub_bytes(self._root)

    def sign_with_root(self, message: bytes) -> bytes:
        # In production: root kept offline under M-of-N; only an operational key signs online.
        return crypto.sign(self._root, message)

    def sim_psk(self, sim_id: bytes) -> bytes:
        """2.1: the SIM's 32-byte pre-shared key, HMAC-SHA-384 inside the HSM (PKCS#11 CKM_SHA384_HMAC)."""
        return crypto.sim_psk(self._psk_master, sim_id)

    def customer_keys_held(self) -> int:
        """Always 0: no customer private key is held here (2.0). The 2.1 per-SIM keys are derived on demand
        from one master, never stored per customer, and are useless without the SIM's own ECDH key."""
        return 0
