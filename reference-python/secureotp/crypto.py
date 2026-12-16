"""Cryptographic primitives for SecureOTP-SIM (reference implementation).

Everything here mirrors what the SIM applet and the HSM must compute, so the
two sides can be checked against the same test vectors.

Protocol 2.0 (v0.5): every secret key of a customer is on the SIM (or, for the app, in the phone's
secure hardware) and nowhere else. The platform and the bank hold only public keys:
  - K_sign (per slot): ECDSA P-256, signs approvals, handovers and reports
  - K_box  (per slot): ECDH P-256, opens messages sealed to it (OTPs, approval requests, results)
  - storage key: AES, encrypts the record table on the card
A message to the SIM is sealed with a fresh one-time key to K_box (box_seal); only the SIM can open it.
The setup code is checked by the bank itself: the SIM's proof is keyed by ECDH(K_box, bank key) salted
with the code, so neither the platform nor anyone reading the SMS can check or forge it.

Protocol 2.1 (v0.6, hybrid post-quantum): every slot key also needs a per-SIM AES-256 key from the platform HSM.
Derivations use HKDF/HMAC-SHA-384 and messages AES-256-CCM (see the "protocol 2.1" section below).

Algorithms (protocol v1, kept for the frozen v1 vectors; v2 reuses the same primitives):
  - ECDH and ECDSA on NIST P-256
  - HKDF-SHA-256 for every key derivation
  - AES-128-CCM with an 8-byte tag for SOP messages
  - HMAC-SHA-256 (truncated to 16 bytes) for proofs
  - HPKE (RFC 9180, DHKEM P-256, HKDF-SHA-256, AES-128-GCM) for sealed submission
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CURVE = ec.SECP256R1()
# Order n of the P-256 group.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

CCM_TAG_LEN = 8
CCM_NONCE_LEN = 13
PROOF_LEN = 16

# Domain-separation labels. Changing any of these changes every key: bump the
# protocol version if you do.
LBL_MASTER = b"SOTP v1 master"
LBL_ENC = b"ENC"
LBL_SIGN = b"SIGN"
LBL_PROOF = b"PROOF"
LBL_STORAGE = b"SOTP v1 storage"
CTX_ENROLL = b"SOTP-ENROLL"
CTX_ENROLL_PROOF = b"SOTP-ENROLL-PROOF"
CTX_ACTIVATE = b"SOTP-ACTIVATE"
CTX_SLOT_PROOF = b"SOTP-SLOT"
CTX_APPROVE = b"SOTP-APPROVE"
CTX_CATALOG = b"SOTP-CATALOG"
CTX_HANDOVER = b"SOTP-HANDOVER"
# protocol 2.0
LBL_BOX = b"BOX"
LBL_BOX_MT = b"SOTP v2 box"
LBL_SLOT_PROOF2 = b"SOTP v2 slot proof"
CTX_ACTIVATE2 = b"SOTP-ACTIVATE-2"
CTX_SLOT_PROOF2 = b"SOTP-SLOT-2"
CTX_MO2 = b"SOTP-MO-2"
CTX_UNLOCK2 = b"SOTP-UNLOCK-2"
CTX_WORDING = b"SOTP-WORDING"
# protocol 2.1 (hybrid post-quantum): every slot key also needs a per-SIM AES-256 key from the HSM
LBL_SIM_PSK = b"SOTP v3 SIM psk"
LBL_SLOT_PSK = b"SOTP v3 slot psk"
LBL_BOX3 = b"SOTP v3 box"
LBL_SLOT_PROOF3 = b"SOTP v3 slot proof"
CTX_MAC = b"SOTP-MAC"
MAC_LEN = 16

HPKE_SUITE = hpke.Suite(hpke.KEM.P256, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)


# --------------------------------------------------------------------------- EC
def private_key_from_int(value: int) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(value, CURVE)


def new_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def pub_bytes(key) -> bytes:
    """Uncompressed SEC1 point, 65 bytes (04 || X || Y)."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        key = key.public_key()
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def pub_from_bytes(data: bytes) -> ec.EllipticCurvePublicKey:
    if len(data) != 65 or data[0] != 0x04:
        raise ValueError("expected a 65-byte uncompressed P-256 point")
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)


def ecdh(private_key: ec.EllipticCurvePrivateKey, peer_pub: bytes) -> bytes:
    """ECDH shared secret: the 32-byte X coordinate (Java Card ALG_EC_SVDP_DH_PLAIN)."""
    return private_key.exchange(ec.ECDH(), pub_from_bytes(peer_pub))


def sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """ECDSA-SHA-256, returned as raw r || s (64 bytes) to save SMS space."""
    der = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        pub_from_bytes(public_key).verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------------------- KDF
def hkdf(ikm: bytes, info: bytes, length: int, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def derive_master(shared_secret: bytes, activation_code: str, sim_eph_pub: bytes, platform_eph_pub: bytes) -> bytes:
    """32-byte SIM master secret (design doc 6.6). The activation code is the HKDF salt,
    so a SIM that was never given the user's code cannot reach the same master."""
    info = LBL_MASTER + platform_eph_pub + sim_eph_pub
    return hkdf(shared_secret, info, 32, salt=activation_code.encode("ascii"))


def _svc_info(label: bytes, service_id: int, key_version: int) -> bytes:
    return label + service_id.to_bytes(4, "big") + bytes([key_version])


def derive_enc_key(master: bytes, service_id: int, key_version: int) -> bytes:
    return hkdf(master, _svc_info(LBL_ENC, service_id, key_version), 16)


def derive_proof_key(master: bytes, service_id: int, key_version: int) -> bytes:
    return hkdf(master, _svc_info(LBL_PROOF, service_id, key_version), 32)


def derive_sign_scalar(master: bytes, service_id: int, key_version: int) -> int:
    """Signing scalar in [1, n-1]. 40 bytes of HKDF output keep the modulo bias negligible."""
    raw = int.from_bytes(hkdf(master, _svc_info(LBL_SIGN, service_id, key_version), 40), "big")
    return raw % (P256_N - 1) + 1


def derive_sign_key(master: bytes, service_id: int, key_version: int) -> ec.EllipticCurvePrivateKey:
    return private_key_from_int(derive_sign_scalar(master, service_id, key_version))


def derive_box_key(card_secret: bytes, service_id: int, key_version: int) -> ec.EllipticCurvePrivateKey:
    """Per-slot receiving key (2.0), from the card-only secret like K_sign, with its own label."""
    raw = int.from_bytes(hkdf(card_secret, _svc_info(LBL_BOX, service_id, key_version), 40), "big")
    return private_key_from_int(raw % (P256_N - 1) + 1)


def box_key(shared: bytes, eph_pub: bytes, box_pub: bytes) -> bytes:
    """AES-128 key of one sealed message: HKDF(ECDH(eph, K_box), info = label || eph_pub || box_pub)."""
    return hkdf(shared, LBL_BOX_MT + eph_pub + box_pub, 16)


def slot_proof2_key(shared_with_bank: bytes, setup_code: str) -> bytes:
    """Key of the 2.0 setup proof: ECDH(K_box, institution key), salted with the setup code."""
    return hkdf(shared_with_bank, LBL_SLOT_PROOF2, 32, salt=setup_code.encode("ascii"))


# ------------------------------------------------------- protocol 2.1 (hybrid)
# Every slot key needs BOTH the SIM's own ECDH key (never leaves the SIM) and a 256-bit pre-shared key per SIM,
# derived inside the platform HSM and loaded at personalisation. A quantum computer that breaks P-256 on recorded
# SMS still lacks the pre-shared key. Derivations use HKDF/HMAC-SHA-384; messages use AES-256-CCM.
def hkdf384(ikm: bytes, info: bytes, length: int, salt: bytes | None = None) -> bytes:
    """RFC 5869 HKDF-SHA-384. salt None = 48 zero bytes."""
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt, info=info).derive(ikm)


def hmac384(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha384).digest()


def sim_psk(master: bytes, sim_id: bytes) -> bytes:
    """The per-SIM key, computed INSIDE the HSM: HMAC-SHA-384(master, "SOTP v3 SIM psk" || sim_id)[0..32]."""
    return hmac384(master, LBL_SIM_PSK + sim_id)[:32]


def slot_psk(sim_psk_: bytes, service_id: int, key_version: int) -> bytes:
    """A slot's share of the SIM key, the only part a bank ever gets: HKDF-SHA-384(sim_psk, label || sid || ver)."""
    return hkdf384(sim_psk_, _svc_info(LBL_SLOT_PSK, service_id, key_version), 32)


def box_key3(shared: bytes, slot_psk_: bytes, eph_pub: bytes, box_pub: bytes) -> bytes:
    """AES-256 message key: HKDF-SHA-384(salt = slot psk, ikm = ECDH X, "SOTP v3 box" || eph_pub || box_pub)."""
    return hkdf384(shared, LBL_BOX3 + eph_pub + box_pub, 32, salt=slot_psk_)


def slot_proof3_key(shared_with_bank: bytes, slot_psk_: bytes, setup_code: str) -> bytes:
    """Setup proof key: HKDF-SHA-384(salt = setup code, ikm = ECDH(K_box, bank) || slot psk, "SOTP v3 slot proof")."""
    return hkdf384(shared_with_bank + slot_psk_, LBL_SLOT_PROOF3, 32, salt=setup_code.encode("ascii"))


def proof3(key: bytes, *parts: bytes) -> bytes:
    """16-byte truncated HMAC-SHA-384."""
    return hmac384(key, b"".join(parts))[:PROOF_LEN]


def mac(slot_psk_: bytes, sim_id: bytes, message: bytes) -> bytes:
    """MAC on every plain MT or MO message: HMAC-SHA-384(slot psk, "SOTP-MAC" || sim_id || message)[0..16]."""
    return proof3(slot_psk_, CTX_MAC, sim_id, message)


def derive_storage_key(card_secret: bytes) -> bytes:
    return hkdf(card_secret, LBL_STORAGE, 16)


# ------------------------------------------------------------------------- MAC
def proof(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()[:PROOF_LEN]


def proof_ok(key: bytes, expected_tag: bytes, *parts: bytes) -> bool:
    return hmac.compare_digest(proof(key, *parts), expected_tag)


def key_hash16(public_key: bytes) -> bytes:
    """Truncated SHA-256 of an institution public key, as kept in a 28-byte service record."""
    return hashlib.sha256(public_key).digest()[:16]


# ------------------------------------------------------------------------- AEAD
def ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return AESCCM(key, tag_length=CCM_TAG_LEN).encrypt(nonce, plaintext, aad)


def ccm_decrypt(key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes | None:
    try:
        return AESCCM(key, tag_length=CCM_TAG_LEN).decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag:
        return None


# ------------------------------------------------------------------------- HPKE
@dataclass
class SealingKeyPair:
    key_id: str
    private_key: ec.EllipticCurvePrivateKey

    @property
    def public_bytes(self) -> bytes:
        return pub_bytes(self.private_key)


def seal_context(sender_id: str, service_id: int, msisdn: str) -> bytes:
    return b"SOTP-SEAL|" + sender_id.encode() + b"|" + service_id.to_bytes(4, "big") + b"|" + msisdn.encode()


def hpke_seal(recipient_pub: bytes, plaintext: bytes, info: bytes) -> bytes:
    return HPKE_SUITE.encrypt(plaintext, pub_from_bytes(recipient_pub), info=info)


def hpke_open(private_key: ec.EllipticCurvePrivateKey, sealed: bytes, info: bytes) -> bytes:
    return HPKE_SUITE.decrypt(sealed, private_key, info=info)
