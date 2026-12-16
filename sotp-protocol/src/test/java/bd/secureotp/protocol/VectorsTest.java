package bd.secureotp.protocol;

import static bd.secureotp.protocol.Vectors.hex;
import static org.junit.jupiter.api.Assertions.*;

import java.math.BigInteger;

import org.junit.jupiter.api.Test;

/** The host-side Java port reproduces every protocol 2.0 and 2.1 vector of the Python reference. */
class VectorsTest {
    static final byte[] CARD_SECRET = hex("inputs.card_secret");
    static final byte[] SIM_ID = hex("inputs.sim_id");
    static final long SID = Long.parseLong(Vectors.text("inputs.service_id"));
    static final int VER = Integer.parseInt(Vectors.text("inputs.key_version"));
    static final int SLOT = Integer.parseInt(Vectors.text("inputs.slot"));

    @Test
    void storageKey() {
        assertArrayEquals(hex("keys.storage_key"), SotpCrypto.storageKey(CARD_SECRET));
    }

    @Test
    void slotKeysFromCardSecret() {
        BigInteger sign = SotpCrypto.slotScalar(CARD_SECRET, SotpCrypto.LBL_SIGN, SID, VER);
        BigInteger box = SotpCrypto.slotScalar(CARD_SECRET, SotpCrypto.LBL_BOX, SID, VER);
        assertEquals(new BigInteger(1, hex("keys.sign_scalar_from_card_secret")), sign);
        assertEquals(new BigInteger(1, hex("v20_sim_only.box_scalar_from_card_secret")), box);
        assertArrayEquals(hex("v20_sim_only.sign_pub"), SotpCrypto.pubFromScalar(sign));
        assertArrayEquals(hex("v20_sim_only.box_pub"), SotpCrypto.pubFromScalar(box));
    }

    @Test
    void activationSigningMessage() {
        assertArrayEquals(hex("v20_sim_only.activation_signing_message"),
                Sop.activationSigningMessage(SIM_ID, SID, VER, 0, SLOT, "4821", Sop.DEFAULT_POLICY));
    }

    @Test
    void slotProof() {
        BigInteger box = SotpCrypto.slotScalar(CARD_SECRET, SotpCrypto.LBL_BOX, SID, VER);
        byte[] inst = hex("v20_sim_only.slot_proof.institution_pub");
        byte[] key = SotpCrypto.slotProofKey(SotpCrypto.ecdh(box, inst), Vectors.text("v20_sim_only.slot_proof.setup_code"));
        assertArrayEquals(hex("v20_sim_only.slot_proof.key"), key);
        // The bank computes the same key from its side of the ECDH.
        BigInteger instD = new BigInteger(1, hex("v20_sim_only.slot_proof.institution_priv"));
        assertArrayEquals(key, SotpCrypto.slotProofKey(SotpCrypto.ecdh(instD, hex("v20_sim_only.box_pub")), "48213977"));
        byte[] msg = Sop.slotProofMessage(SIM_ID, SID, VER, hex("v20_sim_only.sign_pub"), hex("v20_sim_only.box_pub"));
        assertArrayEquals(hex("v20_sim_only.slot_proof.message"), msg);
        assertArrayEquals(hex("v20_sim_only.slot_proof.tag"), SotpCrypto.proof(key, msg));
    }

    @Test
    void otpDeliverSealAndOpen() {
        Sop.OtpBody body = new Sop.OtpBody("004817", 180, 500000, "ABC Store", 7001);
        assertArrayEquals(hex("otp_deliver.body"), body.encode());
        Sop.Header h = new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L);
        assertArrayEquals(hex("v20_sim_only.otp_deliver.header"), h.encode());
        byte[] sealed = Sop.boxSeal(hex("v20_sim_only.box_pub"), h, body.encode(),
                SotpCrypto.KeyPair.of(hex("v20_sim_only.otp_deliver.mt_eph_priv")));
        assertArrayEquals(hex("v20_sim_only.otp_deliver.message"), sealed);
        assertEquals(111, sealed.length);
        BigInteger box = new BigInteger(1, hex("v20_sim_only.box_scalar_from_card_secret"));
        assertEquals(body, Sop.OtpBody.decode(Sop.boxOpen(box, hex("v20_sim_only.box_pub"), sealed)));
        sealed[sealed.length - 1] ^= 1;
        assertNull(Sop.boxOpen(box, hex("v20_sim_only.box_pub"), sealed));
    }

    @Test
    void bangladeshPayeeInUcs2() {
        assertArrayEquals(hex("otp_body_utf16.body"), rebuiltUtf16());
    }

    private static byte[] rebuiltUtf16() {
        // vector: digits 4, otp 9021, ttl 120, amount 0, payee Dhaka in Bangla, ref 1
        return new Sop.OtpBody("9021", 120, 0, Vectors.text("otp_body_utf16.payee"), 1).encode();
    }

    @Test
    void unlockAndFraudSigningMessages() {
        assertArrayEquals(hex("v20_sim_only.unlock_signing_message"), Sop.unlockSigningMessage(SIM_ID, SLOT, 47));
        byte[] hdr = new Sop.Header(Sop.FRAUD_REPORT, SLOT, 42, 0).encode();
        byte[] body = Hex.concat(new byte[] {1}, Hex.u32(7001));
        assertArrayEquals(hex("v20_sim_only.fraud_report_signing_message"), Sop.moSigningMessage(SIM_ID, SID, VER, hdr, body));
    }

    @Test
    void handoverSigningMessage() {
        byte[] body = hex("handover.request_body");      // frozen 1.x vector; the 2.0 layout is unchanged
        assertArrayEquals(hex("handover.signing_message"), Sop.handoverSigningMessage(SIM_ID, SID, VER, 44, body, 1));
        byte[] newSign = SotpCrypto.KeyPair.generate().pub();
        byte[] b = Sop.handoverRequestBody(Hex.decode("0102030405060708"), newSign, "a new SIM");
        assertEquals(1, b[0]);
        assertArrayEquals(SotpCrypto.h16(newSign), Hex.slice(b, 9, 25));
    }

    @Test
    void signAndVerifyRaw() {
        SotpCrypto.KeyPair k = SotpCrypto.KeyPair.generate();
        byte[] sig = SotpCrypto.sign(k.d(), "hello".getBytes());
        assertEquals(64, sig.length);
        assertTrue(SotpCrypto.verify(k.pub(), "hello".getBytes(), sig));
        assertFalse(SotpCrypto.verify(k.pub(), "hellO".getBytes(), sig));
    }

    @Test
    void envelopeRoundTrip() {
        byte[] sop = hex("v20_sim_only.otp_deliver.message");
        byte[] cp = Ota.commandPacket(Ota.SECUREOTP_TAR, 7, sop);
        var segs = Tpdu.commandPacketSegments(cp);
        assertEquals(1, segs.size(), "a 111-byte sealed OTP fits one SMS");
        byte[] tpdu = Tpdu.deliver("16999", segs.get(0), Tpdu.PID_USIM_DATA_DOWNLOAD, Tpdu.DCS_8BIT_CLASS2);
        Tpdu.Deliver d = Tpdu.parseDeliver(tpdu);
        assertEquals(0x7F, d.pid());
        assertEquals(0xF6, d.dcs());
        assertArrayEquals(sop, Ota.parse(d.payload())[1]);
        byte[] env = Tpdu.envelopeSmsPp(tpdu, "+8801700000000");
        assertEquals((byte) 0xD1, env[5]);
    }

    // ------------------------------------------------------------------ protocol 2.1 (hybrid), from the Python reference
    static final byte[] SLOT_PSK = hex("v21_hybrid.slot_psk");

    @Test
    void v21SimAndSlotKeys() {
        byte[] sim = SotpCrypto.simPsk(hex("v21_hybrid.psk_master"), SIM_ID);
        assertArrayEquals(hex("v21_hybrid.sim_psk"), sim);
        assertArrayEquals(SLOT_PSK, SotpCrypto.slotPsk(sim, SID, VER));
    }

    @Test
    void v21HybridSealAndOpen() {
        Sop.OtpBody body = new Sop.OtpBody("004817", 180, 500000, "ABC Store", 7001);
        Sop.Header h = new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L);
        SotpCrypto.KeyPair eph = SotpCrypto.KeyPair.of(hex("v20_sim_only.otp_deliver.mt_eph_priv"));
        byte[] boxPub = hex("v20_sim_only.box_pub");
        assertArrayEquals(hex("v21_hybrid.otp_deliver.box_key"),
                SotpCrypto.boxKey3(SotpCrypto.ecdh(eph.d(), boxPub), SLOT_PSK, eph.pub(), boxPub));
        byte[] sealed = Sop.boxSeal(boxPub, SLOT_PSK, h, body.encode(), eph);
        assertArrayEquals(hex("v21_hybrid.otp_deliver.message"), sealed);
        assertEquals(Integer.parseInt(Vectors.text("v21_hybrid.otp_deliver.length")), sealed.length);
        BigInteger box = new BigInteger(1, hex("v20_sim_only.box_scalar_from_card_secret"));
        assertEquals(body, Sop.OtpBody.decode(Sop.boxOpen(box, boxPub, SLOT_PSK, sealed)));
        assertNull(Sop.boxOpen(box, boxPub, sealed), "the 2.0 open (no SIM key) must fail");
    }

    @Test
    void v21SlotProof() {
        BigInteger box = SotpCrypto.slotScalar(CARD_SECRET, SotpCrypto.LBL_BOX, SID, VER);
        byte[] key = SotpCrypto.slotProofKey3(SotpCrypto.ecdh(box, hex("v20_sim_only.slot_proof.institution_pub")),
                SLOT_PSK, "48213977");
        assertArrayEquals(hex("v21_hybrid.slot_proof.key"), key);
        assertArrayEquals(hex("v21_hybrid.slot_proof.tag"), SotpCrypto.proof3(key, hex("v20_sim_only.slot_proof.message")));
    }

    @Test
    void v21Macs() {
        for (String m : new String[] {"activate", "fraud_report"}) {
            byte[] plain = hex("v21_hybrid." + m + ".plain");
            byte[] withMac = Sop.withMac(SLOT_PSK, SIM_ID, plain);
            assertArrayEquals(hex("v21_hybrid." + m + ".with_mac"), withMac);
            assertEquals(Integer.parseInt(Vectors.text("v21_hybrid." + m + ".length")), withMac.length);
            assertArrayEquals(plain, Sop.checkMac(SLOT_PSK, SIM_ID, withMac));
            withMac[3] ^= 1;
            assertNull(Sop.checkMac(SLOT_PSK, SIM_ID, withMac));
        }
    }

    @Test
    void v21BankWording() {
        String t = Vectors.text("v21_hybrid.wording.template");
        byte[] w = Sop.encodeWording(t);
        assertArrayEquals(hex("v21_hybrid.wording.encoded"), w);
        byte[] body = Hex.concat(new Sop.OtpBody("004817", 180, 500000, "ABC Store", 7001).encode(), w);
        assertArrayEquals(hex("v21_hybrid.wording.signing_message"),
                Sop.wordingSigningMessage(SIM_ID, SID, VER, hex("v20_sim_only.otp_deliver.header"), body));
        assertEquals(Vectors.text("v21_hybrid.wording.rendered"),
                Sop.renderWording("Demo Bank", t, "004817", "Tk 5,000.00", "ABC Store"));
        assertEquals(Integer.parseInt(Vectors.text("v21_hybrid.limits.otp_max_built_in")), Sop.OTP_MAX_BUILT_IN);
        assertEquals(Integer.parseInt(Vectors.text("v21_hybrid.limits.otp_max_bank_wording")), Sop.OTP_MAX_BANK_WORDING);
    }
}
