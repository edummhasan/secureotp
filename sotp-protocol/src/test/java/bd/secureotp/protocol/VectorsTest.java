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
 * Protocol 3.1 against testvectors/v31.json (TEST KEYS ONLY): every key, tag and message from fixed inputs, so that a
 * change on the wire cannot slip in unnoticed. After a deliberate change, write the file again with
 * {@code mvn -pl sotp-protocol test -Dtest=VectorsTest -Dsotp.vectors.write=true} and review the difference.
 *
 * <p>testvectors/vectors.json holds the vectors of protocols 1.x to 2.1 (P-256). They belong to the frozen Python
 * reference and are kept as history; 3.1 shares only the text and payment encodings with them.
 */
class VectorsTest {
    static final byte[] ONE_TIME = fill(32, 0x10), SIM_ID = Sop.simIdFromIccid("8988011234567890123");
    static final SotpCrypto.BankKeys BANK = new SotpCrypto.BankKeys(SotpCrypto.KemKeyPair.of(fill(96, 0x40)), SotpCrypto.DsaKeyPair.of(fill(32, 0x80)));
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
        return dir.resolve("testvectors/v31.json");
    }

    static Map<String, String> compute() {
        Map<String, String> v = new LinkedHashMap<>();
        byte[] kemPub = BANK.kem().pub();
        put(v, "sim_id", SIM_ID);
        put(v, "bank_kem_pub_sha384", SotpCrypto.sha384(kemPub));
        put(v, "bank_dsa_pub_sha384", SotpCrypto.sha384(BANK.dsa().pub()));
        put(v, "kem_key_hash", SotpCrypto.kemKeyHash(kemPub));
        byte[] activation = Sop.activationSigningMessage(SIM_ID, SID, VER, 0, SLOT, "4821", Sop.DEFAULT_POLICY, kemPub);
        put(v, "activation_signing_message_sha384", SotpCrypto.sha384(activation));
        byte[][] kem = SotpCrypto.encapsulate(kemPub, fill(32, 0xC0), ONE_TIME);
        put(v, "kem_shared_secret", kem[0]);
        put(v, "kem_ct_sha384", SotpCrypto.sha384(kem[1]));
        put(v, "slot_key_hash", SotpCrypto.slotKeyHash(kem[1]));
        byte[] bankKey = SotpCrypto.bankKey(kem[0], SIM_ID, SID, VER, kemPub, kem[1]);
        put(v, "bank_key", bankKey);
        put(v, "slot_proof", SotpCrypto.slotProof(bankKey, CODE, SIM_ID, SID, VER, kem[1], "4821", Sop.DEFAULT_POLICY));
        put(v, "confirm_tag", SotpCrypto.confirmTag(bankKey, SIM_ID, SID, VER));
        for (int status : new int[] {Sop.ST_BLOCKED, Sop.ST_FAILED, Sop.ST_MOVED, Sop.REVOKE_SLOT}) {
            put(v, "notice_tag_" + status, SotpCrypto.noticeTag(bankKey, SIM_ID, SID, VER, status));
        }
        Sop.Address to = new Sop.Address(SIM_ID, SID, VER);
        Sop.Header h = new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L);
        put(v, "otp_built_in", Sop.seal(bankKey, to, h, Sop.otpPlaintext(OTP, null), fill(16, 0xE0)));
        put(v, "otp_bank_wording", Sop.seal(bankKey, to, h, Sop.otpPlaintext(OTP, WORDING), fill(16, 0xE0)));
        byte[] request = Sop.handoverRequestBody(Sop.simIdFromIccid("8988011234567890999"), SotpCrypto.slotKeyHash(kem[1]), "a new SIM");
        put(v, "handover_request", request);
        put(v, "handover_request_sealed", Sop.seal(bankKey, to, new Sop.Header(Sop.HANDOVER_REQUEST, SLOT, 44, 1796540400L), request, fill(16, 0xE0)));
        put(v, "handover_tag", SotpCrypto.handoverTag(bankKey, SIM_ID, SID, VER, 44, request, Sop.DECISION_APPROVE));
        byte[] report = Hex.concat(new Sop.Header(Sop.FRAUD_REPORT, SLOT, 42, 0).encode(), new byte[] {1}, Hex.u32(7001));
        put(v, "fraud_report_tag", SotpCrypto.moTag(bankKey, SIM_ID, SID, VER, report));
        byte[] catalog = Sop.encodeCatalog(java.util.List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(kemPub))));
        put(v, "catalog", catalog);
        byte[] issuerKey = SotpCrypto.issuerKey(fill(48, 0x50), SIM_ID);
        put(v, "issuer_key", issuerKey);
        put(v, "catalog_entry_message", Sop.catalogEntryMessage(issuerKey, SIM_ID, 7, 1796540400L, 0, new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(kemPub))));
        put(v, "entry_signing_message", Sop.entrySigningMessage("Demo Bank", kemPub));
        return v;
    }

    private static void put(Map<String, String> v, String name, byte[] value) {
        v.put(name, Hex.encode(value).toLowerCase(java.util.Locale.ROOT));
    }

    @Test
    void everyValueOfProtocol31IsUnchanged() throws Exception {
        Map<String, String> now = compute();
        ObjectMapper json = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        if (Boolean.getBoolean("sotp.vectors.write")) Files.writeString(file(), json.writeValueAsString(now) + "\n");
        JsonNode frozen = json.readTree(file().toFile());
        for (Map.Entry<String, String> e : now.entrySet()) assertEquals(frozen.path(e.getKey()).asText(), e.getValue(), e.getKey());
        assertEquals(now.size(), frozen.size());
    }

    @Test
    void bothSidesReachTheSameKeyAndNobodyElseDoes() {
        byte[] kemPub = BANK.kem().pub();
        byte[][] kem = SotpCrypto.encapsulate(kemPub, SotpCrypto.random(32), SotpCrypto.randomScalar());
        assertArrayEquals(kem[0], BANK.kem().decapsulate(kem[1]));
        byte[] sim = SotpCrypto.bankKey(kem[0], SIM_ID, SID, VER, kemPub, kem[1]);
        assertArrayEquals(sim, SotpCrypto.bankKey(BANK.kem().decapsulate(kem[1]), SIM_ID, SID, VER, kemPub, kem[1]));
        byte[] onlyLattice = kem[0].clone(), onlyCurve = kem[0].clone();
        java.util.Arrays.fill(onlyLattice, 32, 64, (byte) 0);
        java.util.Arrays.fill(onlyCurve, 0, 32, (byte) 0);
        assertFalse(java.util.Arrays.equals(sim, SotpCrypto.bankKey(onlyLattice, SIM_ID, SID, VER, kemPub, kem[1])), "breaking ML-KEM alone is not enough");
        assertFalse(java.util.Arrays.equals(sim, SotpCrypto.bankKey(onlyCurve, SIM_ID, SID, VER, kemPub, kem[1])), "breaking P-256 alone is not enough");
    }

    @Test
    void aPointThatIsNotOnTheCurveIsRefused() {
        byte[] ct = SotpCrypto.encapsulate(BANK.kem().pub(), SotpCrypto.random(32), SotpCrypto.randomScalar())[1];
        ct[ct.length - 1] ^= 1;
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> BANK.kem().decapsulate(ct));
        byte[] zero = java.util.Arrays.copyOf(java.util.Arrays.copyOf(ct, ct.length - 64), ct.length);
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> BANK.kem().decapsulate(zero));
    }

    @Test
    void sealedMessagesOpenOnlyWhereTheyBelong() {
        byte[] key = SotpCrypto.random(32);
        Sop.Address to = new Sop.Address(SIM_ID, SID, VER);
        Sop.Header h = new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L);
        byte[] m = Sop.seal(key, to, h, Sop.otpPlaintext(OTP, null));
        assertEquals(Sop.OTP_LEN_BUILT_IN, m.length);
        assertEquals(m.length, Sop.seal(key, to, h, Sop.otpPlaintext(new Sop.OtpBody("123456", 180, 1, "A", 1), null)).length,
                "the length says nothing about payee or amount");
        assertEquals(OTP, Sop.OtpBody.decode(Sop.open(key, to, m)));
        assertNull(Sop.open(SotpCrypto.random(32), to, m));
        assertNull(Sop.open(key, new Sop.Address(SIM_ID, SID, 2), m), "another key version");
        assertNull(Sop.open(key, new Sop.Address(SIM_ID, SID + 1, VER), m), "another service");
        for (int i = 0; i < m.length; i++) {
            m[i] ^= 1;
            byte[] opened = null;
            try {
                opened = Sop.open(key, to, m);
            } catch (IllegalArgumentException malformed) {
                // a header that does not parse is refused too
            }
            assertNull(opened, "byte " + i);
            m[i] ^= 1;
        }
    }

    @Test
    void bankSignature() {
        byte[] msg = "activation".getBytes();
        byte[] sig = BANK.dsa().sign(msg);
        assertEquals(SotpCrypto.DSA_SIG_LEN, sig.length);
        assertTrue(SotpCrypto.verify(SotpCrypto.dsaPubOf(BANK.pub()), msg, sig));
        assertFalse(SotpCrypto.verify(SotpCrypto.dsaPubOf(BANK.pub()), "other".getBytes(), sig));
        assertFalse(SotpCrypto.verify(SotpCrypto.DsaKeyPair.generate().pub(), msg, sig));
    }

    @Test
    void paymentTextIsTheSameAsInTheOldProtocols() {
        assertArrayEquals(Vectors.hex("otp_deliver.body"), OTP.encode());
        assertArrayEquals(Vectors.hex("otp_body_utf16.body"), new Sop.OtpBody("9021", 120, 0, Vectors.text("otp_body_utf16.payee"), 1).encode());
        assertArrayEquals(Vectors.hex("v21_hybrid.wording.encoded"), Sop.encodeWording(Vectors.text("v21_hybrid.wording.template")));
        assertEquals(Vectors.text("v21_hybrid.wording.rendered"),
                Sop.renderWording("Demo Bank", Vectors.text("v21_hybrid.wording.template"), "004817", "Tk 5,000.00", "ABC Store"));
    }

    @Test
    void envelopeRoundTrip() {
        byte[] sop = Sop.seal(SotpCrypto.random(32), new Sop.Address(SIM_ID, SID, VER), new Sop.Header(Sop.OTP_DELIVER, SLOT, 42, 1796540400L), Sop.otpPlaintext(OTP, null));
        var segs = Tpdu.commandPacketSegments(Ota.commandPacket(Ota.SECUREOTP_TAR, 7, sop));
        assertEquals(1, segs.size(), "a sealed code fits one SMS");
        byte[] tpdu = Tpdu.deliver("16999", segs.get(0), Tpdu.PID_USIM_DATA_DOWNLOAD, Tpdu.DCS_8BIT_CLASS2);
        Tpdu.Deliver d = Tpdu.parseDeliver(tpdu);
        assertEquals(0x7F, d.pid());
        assertEquals(0xF6, d.dcs());
        assertArrayEquals(sop, Ota.parse(d.payload())[1]);
        assertEquals((byte) 0xD1, Tpdu.envelopeSmsPp(tpdu, "+8801700000000")[5]);
    }
}
