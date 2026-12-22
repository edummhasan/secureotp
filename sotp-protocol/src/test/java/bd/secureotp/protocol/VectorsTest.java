package bd.secureotp.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import org.junit.jupiter.api.Test;

/**
 * SecureOTP Classic-384 against testvectors/classic384.json (TEST KEYS ONLY): every key, tag, signature and message from
 * fixed inputs, so that a change on the wire cannot slip in unnoticed. After a deliberate change, write the file again with
 * {@code mvn -pl sotp-protocol test -Dtest=VectorsTest -Dsotp.vectors.write=true} and review the difference.
 *
 * <p>testvectors/vectors.json holds the vectors of protocols 1.x to 2.1 (P-256). They belong to the frozen Python
 * reference and are kept as history; this edition shares only the text and payment encodings with them.
 */
class VectorsTest {
    static final byte[] SIM_ID = Sop.simIdFromIccid("8988011234567890123");
    static final SotpCrypto.KeyPair BANK = SotpCrypto.KeyPair.of(fill(48, 0x40)), SIGN = SotpCrypto.KeyPair.of(fill(48, 0x10)),
            BOX = SotpCrypto.KeyPair.of(fill(48, 0x70)), EPH = SotpCrypto.KeyPair.of(fill(48, 0xA0));
    static final byte[] SIM_KEYS = Hex.concat(SIGN.pub(), BOX.pub());
    static final long SID = 1001;
    static final int VER = 1, SLOT = 0;
    static final String CODE = "48213977";
    static final Sop.OtpBody OTP = new Sop.OtpBody("004817", 180, 500000, "ABC Store", 7001);
    static final String WORDING = "{code} is your code to pay {amount} to {payee}.";

    private static byte[] fill(int n, int from) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) (from + i);
        return b;
    }

    private static Path file() {
        Path dir = Path.of("").toAbsolutePath();
        while (!Files.exists(dir.resolve("testvectors/vectors.json"))) dir = dir.getParent();
        return dir.resolve("testvectors/classic384.json");
    }

    static Map<String, String> compute() {
        Map<String, String> v = new LinkedHashMap<>();
        put(v, "sim_id", SIM_ID);
        put(v, "institution_pub", BANK.pub());
        put(v, "institution_key_hash", SotpCrypto.bankKeyHash(BANK.pub()));
        byte[] activation = Sop.activationSigningMessage(SIM_ID, SID, VER, 0, SLOT, "4821", Sop.DEFAULT_POLICY);
        put(v, "activation_signing_message", activation);
        put(v, "activate_slot", Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, SLOT, 1, 1796540400L, SID, VER),
                Sop.activateBody(0, BANK.pub(), BANK.sign(activation), "4821", Sop.DEFAULT_POLICY)));
        put(v, "sign_pub", SIGN.pub());
        put(v, "box_pub", BOX.pub());
        put(v, "slot_key_hash", SotpCrypto.slotKeyHash(SIM_KEYS));
        put(v, "ecdh_bank_box", BANK.ecdh(BOX.pub()));
        byte[] bankKey = SotpCrypto.bankKey(BANK.ecdh(BOX.pub()), SIM_ID, SID, VER, BANK.pub(), SIM_KEYS);
        put(v, "bank_key", bankKey);
        put(v, "slot_proof", SotpCrypto.slotProof(bankKey, CODE, SIM_ID, SID, VER, SIM_KEYS, "4821", Sop.DEFAULT_POLICY));
        put(v, "confirm_tag", SotpCrypto.confirmTag(bankKey, SIM_ID, SID, VER));
        for (int status : new int[] {Sop.ST_BLOCKED, Sop.ST_FAILED, Sop.ST_MOVED, Sop.REVOKE_SLOT}) {
            put(v, "notice_tag_" + status, SotpCrypto.noticeTag(bankKey, SIM_ID, SID, VER, status));
        }
        Sop.Address to = new Sop.Address(SIM_ID, SID, VER);
        Sop.Header h = new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L);
        put(v, "otp_built_in", Sop.seal(bankKey, BOX.pub(), to, h, Sop.otpPlaintext(OTP, null), EPH));
        put(v, "otp_bank_wording", Sop.seal(bankKey, BOX.pub(), to, h, Sop.otpPlaintext(OTP, WORDING), EPH));
        byte[] request = Sop.handoverRequestBody(Sop.simIdFromIccid("8988011234567890999"), SotpCrypto.slotKeyHash(SIM_KEYS), "a new SIM");
        put(v, "handover_request", request);
        put(v, "handover_request_sealed", Sop.seal(bankKey, BOX.pub(), to, new Sop.Header(Sop.HANDOVER_REQUEST, SLOT, 44, 1796540400L), request, EPH));
        put(v, "handover_signature", SIGN.sign(SotpCrypto.handoverSigningMessage(SIM_ID, SID, VER, 44, request, Sop.DECISION_APPROVE)));
        byte[] report = Hex.concat(new Sop.Header(Sop.FRAUD_REPORT, SLOT, 42, 0).encode(), new byte[] {1}, Hex.u32(7001));
        put(v, "fraud_report_signature", SIGN.sign(SotpCrypto.moSigningMessage(SIM_ID, SID, VER, report)));
        byte[] catalog = Sop.encodeCatalog(java.util.List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.bankKeyHash(BANK.pub()))));
        put(v, "catalog", catalog);
        put(v, "catalog_signature", BANK.sign(Sop.catalogSigningMessage(catalog)));
        put(v, "entry_signing_message", Sop.entrySigningMessage("Demo Bank", BANK.pub()));
        return v;
    }

    private static void put(Map<String, String> v, String name, byte[] value) {
        v.put(name, Hex.encode(value).toLowerCase(java.util.Locale.ROOT));
    }

    @Test
    void everyValueIsUnchanged() throws Exception {
        Map<String, String> now = compute();
        ObjectMapper json = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        if (Boolean.getBoolean("sotp.vectors.write")) Files.writeString(file(), json.writeValueAsString(now) + "\n");
        JsonNode frozen = json.readTree(file().toFile());
        for (Map.Entry<String, String> e : now.entrySet()) assertEquals(frozen.path(e.getKey()).asText(), e.getValue(), e.getKey());
        assertEquals(now.size(), frozen.size());
    }

    /** RFC 6979 appendix A.2.6 (ECDSA P-384, SHA-384, "sample") and RFC 5903 section 8.2 (ECDH P-384): not our own numbers. */
    @Test
    void agreesWithPublishedVectors() {
        SotpCrypto.KeyPair rfc6979 = SotpCrypto.KeyPair.of(Hex.decode(
                "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"));
        byte[] sig = Hex.decode("94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"
                + "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8");
        assertArrayEquals(sig, rfc6979.sign("sample".getBytes()));
        assertTrue(SotpCrypto.verify(rfc6979.pub(), "sample".getBytes(), sig));

        SotpCrypto.KeyPair i = SotpCrypto.KeyPair.of(Hex.decode(
                "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194"));
        SotpCrypto.KeyPair r = SotpCrypto.KeyPair.of(Hex.decode(
                "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942E0308312916B8ED2960E4BD55A7448FC"));
        byte[] shared = Hex.decode("11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746");
        assertArrayEquals(shared, i.ecdh(r.pub()));
        assertArrayEquals(shared, r.ecdh(i.pub()));
    }

    @Test
    void bothSidesReachTheSameKeyAndNobodyElseDoes() {
        SotpCrypto.KeyPair box = SotpCrypto.KeyPair.generate(), stranger = SotpCrypto.KeyPair.generate();
        assertArrayEquals(BANK.ecdh(box.pub()), box.ecdh(BANK.pub()));
        assertFalse(java.util.Arrays.equals(BANK.ecdh(box.pub()), stranger.ecdh(box.pub())));
        byte[] swapped = Hex.concat(stranger.pub(), BOX.pub());
        assertFalse(java.util.Arrays.equals(SotpCrypto.bankKey(BANK.ecdh(BOX.pub()), SIM_ID, SID, VER, BANK.pub(), SIM_KEYS),
                SotpCrypto.bankKey(BANK.ecdh(BOX.pub()), SIM_ID, SID, VER, BANK.pub(), swapped)), "both of the SIM's keys count");
    }

    @Test
    void aPointThatIsNotOnTheCurveIsRefused() {
        byte[] bad = BOX.pub().clone();
        bad[96] ^= 1;
        byte[] zero = new byte[97];
        zero[0] = 4;
        for (byte[] p : new byte[][] {bad, zero, new byte[97], new byte[1], new byte[0], null}) {
            assertFalse(SotpCrypto.isPublicKey(p));
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> BANK.ecdh(p));
            assertFalse(SotpCrypto.verify(p, "x".getBytes(), new byte[96]));
        }
    }

    @Test
    void sealedMessagesOpenOnlyWhereTheyBelong() {
        byte[] key = SotpCrypto.random(32);
        Sop.Address to = new Sop.Address(SIM_ID, SID, VER);
        Sop.Header h = new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L);
        byte[] m = Sop.seal(key, BOX.pub(), to, h, Sop.otpPlaintext(OTP, null));
        assertEquals(Sop.OTP_LEN_BUILT_IN, m.length);
        assertEquals(m.length, Sop.seal(key, BOX.pub(), to, h, Sop.otpPlaintext(new Sop.OtpBody("123456", 180, 1, "A", 1), null)).length,
                "the length says nothing about payee or amount");
        assertEquals(OTP, Sop.OtpBody.decode(Sop.open(key, BOX, to, m)));
        assertNull(Sop.open(SotpCrypto.random(32), BOX, to, m), "box_pub alone is not enough to seal: the bank's part is needed");
        assertNull(Sop.open(key, SIGN, to, m), "the bank's key alone does not open a message: the SIM's key is needed");
        assertNull(Sop.open(key, BOX, new Sop.Address(SIM_ID, SID, 2), m), "another key version");
        assertNull(Sop.open(key, BOX, new Sop.Address(SIM_ID, SID + 1, VER), m), "another service");
        for (int i = 0; i < m.length; i++) {
            m[i] ^= 1;
            byte[] opened = null;
            try {
                opened = Sop.open(key, BOX, to, m);
            } catch (IllegalArgumentException malformed) {
                // a header that does not parse is refused too
            }
            assertNull(opened, "byte " + i);
            m[i] ^= 1;
        }
    }

    @Test
    void messagesOfOtherEditionsAreRefused() {
        for (int v : new int[] {1, 2, 3}) {
            byte[] m = new byte[Sop.OTP_LEN_BUILT_IN];
            m[0] = (byte) v;
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> Sop.Header.decode(m));
        }
    }

    @Test
    void bankSignature() {
        byte[] msg = "activation".getBytes();
        byte[] sig = BANK.sign(msg);
        assertEquals(SotpCrypto.SIG_LEN, sig.length);
        assertTrue(SotpCrypto.verify(BANK.pub(), msg, sig));
        assertFalse(SotpCrypto.verify(BANK.pub(), "other".getBytes(), sig));
        assertFalse(SotpCrypto.verify(SIGN.pub(), msg, sig));
        assertFalse(SotpCrypto.verify(BANK.pub(), msg, new byte[96]));
    }

    @Test
    void paymentTextIsTheSameAsInTheOldProtocols() {
        assertArrayEquals(Vectors.hex("otp_deliver.body"), OTP.encode());
        assertArrayEquals(Vectors.hex("otp_body_utf16.body"), new Sop.OtpBody("9021", 120, 0, Vectors.text("otp_body_utf16.payee"), 1).encode());
        assertArrayEquals(Vectors.hex("v21_hybrid.wording.encoded"), Sop.encodeWording(Vectors.text("v21_hybrid.wording.template")));
        assertEquals(Vectors.text("v21_hybrid.wording.rendered"),
                Sop.renderWording("Demo Bank", Vectors.text("v21_hybrid.wording.template"), "004817", "Tk 5,000.00", "ABC Store"));
    }

    /** What the longer keys cost in SMS. docs/PROTOCOL.md section 1 has the same table. */
    @Test
    void smsPerMessage() {
        assertEquals(2, sms(Sop.ACTIVATE_LEN));
        assertEquals(2, sms(Sop.OTP_LEN_BUILT_IN));
        assertEquals(3, sms(Sop.OTP_LEN_BANK_WORDING));
        assertEquals(2, sms(Sop.UNLOCK_LEN));
        assertEquals(2, sms(Sop.HANDOVER_REQUEST_MAX));
        assertEquals(1, sms(Sop.HEADER_LEN + 1 + Sop.TAG_LEN));
        assertEquals(2, (Sop.SLOT_PROOF_LEN + 133) / 134);
        assertTrue(Sop.FRAUD_REPORT_LEN <= 140 && Sop.HANDOVER_RESPONSE_LEN <= 140, "one SMS each");
    }

    private static int sms(int length) {
        return Tpdu.commandPacketSegments(Ota.commandPacket(Ota.SECUREOTP_TAR, 7, new byte[length])).size();
    }

    @Test
    void envelopeRoundTrip() {
        byte[] sop = Sop.seal(SotpCrypto.random(32), BOX.pub(), new Sop.Address(SIM_ID, SID, VER),
                new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L), Sop.otpPlaintext(OTP, null));
        byte[] all = {};
        for (Tpdu.Segment seg : Tpdu.commandPacketSegments(Ota.commandPacket(Ota.SECUREOTP_TAR, 7, sop))) {
            byte[] tpdu = Tpdu.deliver("16999", seg, Tpdu.PID_USIM_DATA_DOWNLOAD, Tpdu.DCS_8BIT_CLASS2);
            Tpdu.Deliver d = Tpdu.parseDeliver(tpdu);
            assertEquals(0x7F, d.pid());
            assertEquals(0xF6, d.dcs());
            all = Hex.concat(all, d.payload());
        }
        assertArrayEquals(sop, Ota.parse(all)[1]);
    }
}
