"""Unit tests: crypto, SOP codec, OTA and TPDU encodings, and the frozen test vectors."""
import json
from pathlib import Path

import pytest

from secureotp import applet_sim, crypto, ota, sop, tpdu
from testvectors import generate

VECTORS = json.loads((Path(generate.__file__).with_name("vectors.json")).read_text(encoding="utf-8"))


def test_vectors_are_reproducible():
    fresh = generate.build()
    for section in ("inputs", "keys", "otp_deliver", "otp_body_utf16", "approval", "activation", "handover",
                    "v12_additions", "v13_additions", "v20_sim_only"):
        assert fresh[section] == VECTORS[section], section
    assert fresh["ota"]["command_packet"] == VECTORS["ota"]["command_packet"]


def test_vector_message_decrypts():
    k = bytes.fromhex(VECTORS["keys"]["k_enc"])
    header, body = sop.open_(k, bytes.fromhex(VECTORS["otp_deliver"]["message"]))
    otp = sop.OtpBody.decode(body)
    assert (otp.otp, otp.payee, otp.reference, header.counter) == ("004817", "ABC Store", 7001, 42)


def test_v20_vector_opens_only_with_the_card_box_key():
    v = VECTORS["v20_sim_only"]
    card = bytes.fromhex(VECTORS["inputs"]["card_secret"])
    box = crypto.derive_box_key(card, 1001, 1)
    header, body = sop.box_open(lambda p: crypto.ecdh(box, p), bytes.fromhex(v["box_pub"]),
                                bytes.fromhex(v["otp_deliver"]["message"]))
    assert sop.OtpBody.decode(body).otp == "004817" and header.version == sop.VERSION2
    other = crypto.new_private_key()
    assert sop.box_open(lambda p: crypto.ecdh(other, p), bytes.fromhex(v["box_pub"]),
                        bytes.fromhex(v["otp_deliver"]["message"]))[1] is None


def test_ecdh_agrees_and_master_depends_on_code():
    a, b = crypto.new_private_key(), crypto.new_private_key()
    z = crypto.ecdh(a, crypto.pub_bytes(b))
    assert z == crypto.ecdh(b, crypto.pub_bytes(a))
    m1 = crypto.derive_master(z, "11111111", crypto.pub_bytes(a), crypto.pub_bytes(b))
    m2 = crypto.derive_master(z, "11111112", crypto.pub_bytes(a), crypto.pub_bytes(b))
    assert m1 != m2


def test_keys_are_separated_per_service_and_version():
    m = bytes(32)
    keys = {crypto.derive_enc_key(m, sid, v) for sid in (1, 2, 3) for v in (1, 2)}
    assert len(keys) == 6


def test_ccm_rejects_any_bit_flip():
    k = bytes(16)
    msg = sop.seal(k, sop.SopHeader(sop.MsgType.OTP_DELIVER, 0, 1, 0), sop.OtpBody("123456", 60, 0, "x", 1).encode())
    for i in range(len(msg)):
        bad = bytearray(msg)
        bad[i] ^= 0x01
        if i < sop.HEADER_LEN:
            # header is AAD; a flip either breaks parsing or the tag
            try:
                assert sop.open_(k, bytes(bad))[1] is None
            except (ValueError, KeyError):
                pass
        else:
            assert sop.open_(k, bytes(bad))[1] is None


@pytest.mark.parametrize("otp", ["1234", "012345", "98765432"])
def test_bcd_round_trip(otp):
    n, raw = sop.otp_to_bcd(otp)
    assert sop.bcd_to_otp(n, raw) == otp


@pytest.mark.parametrize("bad", ["123", "123456789", "12a4"])
def test_bcd_rejects_bad_otp(bad):
    with pytest.raises(ValueError):
        sop.otp_to_bcd(bad)


def test_bangla_text_round_trip():
    body = sop.OtpBody("9021", 120, 0, "ঢাকা", 1)
    assert sop.OtpBody.decode(body.encode()).payee == "ঢাকা"


def test_ota_packet_round_trip_and_lab_only():
    cp = ota.CommandPacket(ota.SECUREOTP_TAR, 99, b"payload")
    back = ota.CommandPacket.decode(cp.encode())
    assert (back.tar, back.counter, back.secured_data) == (b"SOT", 99, b"payload")
    secured = ota.CommandPacket(ota.SECUREOTP_TAR, 1, b"x", spi=b"\x16\x39").encode()
    with pytest.raises(NotImplementedError):
        ota.CommandPacket.decode(secured)


def test_sms_pp_download_markers():
    packet = ota.CommandPacket(ota.SECUREOTP_TAR, 1, bytes(200)).encode()
    tpdus = tpdu.secured_packet_to_tpdus("16999", packet)
    assert len(tpdus) == 2
    first = tpdu.DeliverTpdu.decode(tpdus[0])
    assert first.pid == 0x7F and first.dcs == 0xF6
    assert tpdu.IEI_CPI in first.elements() and tpdu.IEI_CPI not in tpdu.DeliverTpdu.decode(tpdus[1]).elements()
    env = tpdu.envelope_sms_pp_download(tpdus[0])
    assert env[:2] == b"\x80\xC2" and b"\x82\x02\x83\x81" in env
    assert tpdu.parse_envelope(env) == tpdus[0]
    assert all(len(t) <= 176 for t in tpdus)


def test_service_record_is_28_bytes_and_256_fit():
    assert len(applet_sim.Record(1001, 1, 1, 5, 2, bytes(16)).pack()) == 28
    assert applet_sim.MAX_SLOTS * applet_sim.RECORD_LEN == 7168
