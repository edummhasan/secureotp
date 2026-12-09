"""Software HSM for development (stand-in for a FIPS 140-3 Level 3 HSM).

Protocol 2.0 (v0.5): the platform HSM holds NO customer key. Every customer secret (signing key,
receiving key, PIN, storage key) is on the SIM. What is left here is the platform's own root key,
which signs the institution catalog the applet trusts, and the audit checkpoint key.

Under 1.x this class also held each SIM's master secret and the per-service encryption keys, and opened
sealed OTPs. Those functions were removed with the shared master.
"""
from __future__ import annotations

from . import crypto


class HsmError(Exception):
    pass


class SoftHsm:
    def __init__(self, root_private_key=None):
        self._root = root_private_key or crypto.new_private_key()   # applet trust anchor (dev only)

    @property
    def root_public(self) -> bytes:
        return crypto.pub_bytes(self._root)

    def sign_with_root(self, message: bytes) -> bytes:
        # In production: root kept offline under M-of-N; only an operational key signs online.
        return crypto.sign(self._root, message)

    def customer_keys_held(self) -> int:
        """Always 0 under 2.0: asserted by the tests."""
        return 0
