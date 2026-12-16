"""Generate deterministic test vectors for protocol v1, 2.0 and 2.1 (spec/PROTOCOL.md).

The Java Card applet and any third-party implementation must reproduce these
bytes exactly. Run from the repository root:

    python -m testvectors.generate           # writes testvectors/vectors.json
    python -m testvectors.generate --check   # fails if the file is out of date

All keys below are fixed TEST keys. Never use them outside the lab.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from secureotp import crypto, ota, sop, tpdu

OUT = Path(__file__).with_name("vectors.json")

# Fixed test inputs
PLATFORM_EPH = crypto.private_key_from_int(0x1111_2222_3333_4444_5555_6666_7777_8888_9999_AAAA_BBBB_CCCC_DDDD_EEEE_FFFF_0001)
SIM_EPH = crypto.private_key_from_int(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10_1112_1314_1516_1718_191A_1B1C_1D1E_1F20)
CARD_SECRET = bytes(range(0x40, 0x60))
ACTIVATION_CODE = "48213977"
SIM_ID = bytes.fromhex("a1b2c3d4e5f60718")
SERVICE_ID, KEY_VERSION, SLOT = 1001, 1, 3


def build() -> dict:
    v: dict = {"_note": "TEST KEYS ONLY. Protocol v1. Hex strings, big-endian.", "inputs": {
        "platform_eph_priv": f"{PLATFORM_EPH.private_numbers().private_value:064x}",
        "sim_eph_priv": f"{SIM_EPH.private_numbers().private_value:064x}",
        "card_secret": CARD_SECRET.hex(), "activation_code": ACTIVATION_CODE,
        "sim_id": SIM_ID.hex(), "service_id": SERVICE_ID, "key_version": KEY_VERSION, "slot": SLOT}}

    plat_pub, sim_pub = crypto.pub_bytes(PLATFORM_EPH), crypto.pub_bytes(SIM_EPH)
    z = crypto.ecdh(SIM_EPH, plat_pub)
    assert z == crypto.ecdh(PLATFORM_EPH, sim_pub)
    master = crypto.derive_master(z, ACTIVATION_CODE, sim_pub, plat_pub)
    k_enc = crypto.derive_enc_key(master, SERVICE_ID, KEY_VERSION)
    k_proof = crypto.derive_proof_key(master, SERVICE_ID, KEY_VERSION)
    sign_key = crypto.derive_sign_key(CARD_SECRET, SERVICE_ID, KEY_VERSION)
    v["keys"] = {
        "platform_eph_pub": plat_pub.hex(), "sim_eph_pub": sim_pub.hex(), "ecdh_z": z.hex(),
        "master": master.hex(), "k_enc": k_enc.hex(), "k_proof": k_proof.hex(),
        "storage_key": crypto.derive_storage_key(CARD_SECRET).hex(),
        "sign_scalar_from_card_secret": f"{crypto.derive_sign_scalar(CARD_SECRET, SERVICE_ID, KEY_VERSION):064x}",
        "sign_pub": crypto.pub_bytes(sign_key).hex(),
        "enroll_proof": crypto.hkdf(master, b"SOTP enroll proof", 32).hex(),
    }

    # OTP_DELIVER
    body = sop.OtpBody("004817", 180, 500_000, "ABC Store", 7001).encode()
    header = sop.SopHeader(sop.MsgType.OTP_DELIVER, SLOT, 42, 1_796_540_400, version=sop.VERSION)
    msg = sop.seal(k_enc, header, body)
    v["otp_deliver"] = {"otp": "004817", "ttl_s": 180, "amount_poisha": 500_000, "payee": "ABC Store",
                        "reference": 7001, "counter": 42, "timestamp": 1_796_540_400,
                        "nonce": sop.nonce(sop.DIR_MT, SLOT, 42, sop.MsgType.OTP_DELIVER).hex(),
                        "body": body.hex(), "header": header.encode().hex(), "message": msg.hex()}

    # Bangla payee text (UTF-16 path)
    body_bn = sop.OtpBody("9021", 120, 0, "ঢাকা", 1).encode()
    v["otp_body_utf16"] = {"payee": "ঢাকা", "body": body_bn.hex()}

    # OTA command packet + SMS-PP + ENVELOPE (lab SPI)
    packet = ota.CommandPacket(ota.SECUREOTP_TAR, 7, msg).encode()
    tpdus = tpdu.secured_packet_to_tpdus("16999", packet)
    v["ota"] = {"command_packet": packet.hex(), "tpdus": [t.hex() for t in tpdus],
                "envelopes": [tpdu.envelope_sms_pp_download(t).hex() for t in tpdus],
                "note": "concatenation reference byte comes from a counter; compare segments after the UDH"}

    # Approval signature input (signature itself is randomised ECDSA: verify, don't compare)
    ab = sop.ApprovalBody(300, 1_234_500, "XYZ Traders", 9001, 2)
    v["approval"] = {"body": ab.encode().hex(),
                     "signing_message": sop.approval_signing_message(SIM_ID, SERVICE_ID, KEY_VERSION, 43, ab,
                                                                     sop.Decision.APPROVE).hex(),
                     "decision": int(sop.Decision.APPROVE), "counter": 43}
    hb = sop.handover_request_body(sop.EP_APP, bytes.fromhex("0102030405060708"), crypto.pub_bytes(sign_key), "an iPhone")
    v["handover"] = {"request_body": hb.hex(),
                     "signing_message": sop.handover_signing_message(SIM_ID, SERVICE_ID, KEY_VERSION, 44, hb,
                                                                      sop.Decision.APPROVE).hex()}
    v["activation"] = {"signing_message": sop.activation_signing_message(SIM_ID, SERVICE_ID, KEY_VERSION, 0, SLOT).hex()}

    # v0.3 (protocol 1.2): bank-confirmed outcomes and setup context
    ctx = sop.enroll_context(0, "4821")
    st = sop.seal(k_enc, sop.SopHeader(sop.MsgType.SLOT_STATUS, SLOT, 45, 1_796_540_460, version=sop.VERSION), bytes([sop.SlotStatus.READY]))
    res_body = bytes([sop.Outcome.CONFIRMED]) + (9001).to_bytes(4, "big")
    res = sop.seal(k_enc, sop.SopHeader(sop.MsgType.APPROVAL_RESULT, SLOT, 46, 1_796_540_520, version=sop.VERSION), res_body)
    v["v12_additions"] = {
        "enroll_context": ctx.hex(),
        "enroll_signing_message_with_context": sop.enroll_signing_message(bytes(8), plat_pub, ctx).hex(),
        "activate_hint_suffix": sop.encode_hint("4821").hex(),
        "slot_status_ready": {"counter": 45, "timestamp": 1_796_540_460, "message": st.hex()},
        "approval_result_confirmed": {"counter": 46, "timestamp": 1_796_540_520, "body": res_body.hex(),
                                      "message": res.hex()},
    }
    v["v13_additions"] = {
        "register_request_sim_menu": sop.register_request(0, sop.CH_SIM_MENU).hex(),
        "activate_policy_default": "06",   # the 1.3 default (biometric | details), frozen
        "policy_bits": {"no_pin_signin": sop.POL_NO_PIN_SIGNIN, "biometric": sop.POL_BIOMETRIC,
                        "details_on_alert": sop.POL_DETAILS_ON_ALERT},
    }
    # protocol 2.0 (v0.5): keys on the SIM only
    box = crypto.derive_box_key(CARD_SECRET, SERVICE_ID, KEY_VERSION)
    box_pub, sign_pub = crypto.pub_bytes(box), crypto.pub_bytes(sign_key)
    mt_eph = crypto.private_key_from_int(0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100_1F1E_1D1C_1B1A_1918_1716_1514_1312_1110)
    hdr2 = sop.SopHeader(sop.MsgType.OTP_DELIVER, SLOT, 42, 1_796_540_400)
    sealed = sop.box_seal(box_pub, hdr2, body, eph=mt_eph)
    inst = crypto.private_key_from_int(0x2222_3333_4444_5555_6666_7777_8888_9999_AAAA_BBBB_CCCC_DDDD_EEEE_FFFF_1111_2222)
    proof_key = crypto.slot_proof2_key(crypto.ecdh(box, crypto.pub_bytes(inst)), "48213977")
    proof_msg = sop.slot_proof2_message(SIM_ID, SERVICE_ID, KEY_VERSION, sign_pub, box_pub)
    fr_hdr = sop.SopHeader(sop.MsgType.FRAUD_REPORT, SLOT, 42, 0).encode()
    fr_body = bytes([1]) + (7001).to_bytes(4, "big")
    v["v20_sim_only"] = {
        "note": "Protocol 2.0: no master, no shared keys. Box key and sign key both from the card secret.",
        "activate_policy_default": f"{sop.DEFAULT_POLICY:02x}",   # v0.5.1: no biometric bit (no app)
        "box_scalar_from_card_secret": f"{box.private_numbers().private_value:064x}",
        "box_pub": box_pub.hex(), "sign_pub": sign_pub.hex(),
        "otp_deliver": {"mt_eph_priv": f"{mt_eph.private_numbers().private_value:064x}",
                        "header": hdr2.encode().hex(), "message": sealed.hex(), "length": len(sealed)},
        "activation_signing_message": sop.activation_signing_message2(SIM_ID, SERVICE_ID, KEY_VERSION, 0, SLOT,
                                                                      "4821", sop.DEFAULT_POLICY).hex(),
        "slot_proof": {"institution_priv": f"{inst.private_numbers().private_value:064x}",
                       "institution_pub": crypto.pub_bytes(inst).hex(), "setup_code": "48213977",
                       "key": proof_key.hex(), "message": proof_msg.hex(),
                       "tag": crypto.proof(proof_key, proof_msg).hex()},
        "unlock_signing_message": sop.unlock_signing_message(SIM_ID, SLOT, 47).hex(),
        "fraud_report_signing_message": sop.mo_signing_message(SIM_ID, SERVICE_ID, KEY_VERSION, fr_hdr, fr_body).hex(),
    }

    # protocol 2.1 (v0.6): hybrid post-quantum (SIM ECDH + per-SIM AES-256 key), MACs, bank wording
    psk_master = bytes(range(0x80, 0xB0))                       # 48 bytes, TEST ONLY: the HSM master in production
    sim_key = crypto.sim_psk(psk_master, SIM_ID)
    slot_key = crypto.slot_psk(sim_key, SERVICE_ID, KEY_VERSION)
    sealed3 = sop.box_seal(box_pub, hdr2, body, eph=mt_eph, slot_psk=slot_key)
    shared_mt = crypto.ecdh(mt_eph, box_pub)
    proof3_key = crypto.slot_proof3_key(crypto.ecdh(box, crypto.pub_bytes(inst)), slot_key, "48213977")
    act_hdr = sop.SopHeader(sop.MsgType.ACTIVATE_SLOT, SLOT, 1, 1_796_540_400, SERVICE_ID, KEY_VERSION)
    act_sig = bytes(range(64))                                   # placeholder signature: the MAC covers any bytes
    act_plain = sop.plain(act_hdr, (0).to_bytes(2, "big") + crypto.pub_bytes(inst) + act_sig
                          + sop.encode_hint("4821") + bytes([sop.DEFAULT_POLICY]))
    fr_sig = bytes(range(64, 128))
    fr_plain = fr_hdr + fr_body + fr_sig
    w_body = body + sop.encode_wording("{code} is your code for {amount} to {payee}. Never share it.")
    v["v21_hybrid"] = {
        "note": "Protocol 2.1 (header version byte stays 2). HKDF/HMAC-SHA-384, AES-256-CCM. TEST KEYS ONLY.",
        "psk_master": psk_master.hex(), "sim_psk": sim_key.hex(), "slot_psk": slot_key.hex(),
        "otp_deliver": {"box_key": crypto.box_key3(shared_mt, slot_key, crypto.pub_bytes(mt_eph), box_pub).hex(),
                        "message": sealed3.hex(), "length": len(sealed3)},
        "slot_proof": {"key": proof3_key.hex(), "tag": crypto.proof3(proof3_key, proof_msg).hex()},
        "activate": {"plain": act_plain.hex(), "with_mac": sop.with_mac(slot_key, SIM_ID, act_plain).hex(),
                     "length": len(act_plain) + crypto.MAC_LEN},
        "fraud_report": {"plain": fr_plain.hex(), "with_mac": sop.with_mac(slot_key, SIM_ID, fr_plain).hex(),
                         "length": len(fr_plain) + crypto.MAC_LEN},
        "wording": {"template": "{code} is your code for {amount} to {payee}. Never share it.",
                    "encoded": sop.encode_wording("{code} is your code for {amount} to {payee}. Never share it.").hex(),
                    "signing_message": sop.wording_signing_message(SIM_ID, SERVICE_ID, KEY_VERSION, hdr2.encode(),
                                                                   w_body).hex(),
                    "rendered": sop.render_wording("Demo Bank", "{code} is your code for {amount} to {payee}. "
                                                   "Never share it.", "004817", "Tk 5,000.00", "ABC Store")},
        "limits": {"otp_max_built_in": sop.OTP_MAX_BUILT_IN, "otp_max_bank_wording": sop.OTP_MAX_BANK_WORDING},
    }
    return v


def main() -> int:
    data = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        a, b = json.loads(current or "{}"), json.loads(data)
        for d in (a, b):
            d.get("ota", {}).pop("tpdus", None)
            d.get("ota", {}).pop("envelopes", None)
        if a != b:
            print("vectors.json is out of date: run python -m testvectors.generate")
            return 1
        print("vectors.json is up to date")
        return 0
    OUT.write_text(data, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
