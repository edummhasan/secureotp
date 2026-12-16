package bd.secureotp.protocol;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

/**
 * SecureOTP Protocol (SOP) 2.0 message formats (docs/PROTOCOL.md sections 4 and 5).
 * Mirrors reference-python/secureotp/sop.py for the 2.0 runtime; 1.x framing is not carried over.
 */
public final class Sop {
    private Sop() {}

    public static final int VERSION2 = 0x02;
    public static final int DIR_MT = 0x00;
    public static final int HEADER_LEN = 11;
    public static final int ACTIVATE_EXT_LEN = 5;
    public static final int EPH_LEN = 65;

    // Message types (2.0). 04, 05, 0C, 0D, 11 withdrawn; 07, 0A reserved.
    public static final int ACTIVATE_SLOT = 0x01, SLOT_PROOF = 0x02, OTP_DELIVER = 0x03, FRAUD_REPORT = 0x06,
            REVOKE_SLOT = 0x08, UNLOCK = 0x09, REGISTER_REQUEST = 0x0B, HANDOVER_REQUEST = 0x0E,
            HANDOVER_RESPONSE = 0x0F, SLOT_STATUS = 0x10;

    // SLOT_STATUS bodies
    public static final int ST_READY = 1, ST_COOLING = 2, ST_WAITING_OLD = 3, ST_BLOCKED = 4, ST_FAILED = 5, ST_MOVED = 6;

    /** Bank display policy byte. Bit 1 (biometric) is reserved since the app was dropped (v0.5.1). */
    public static final int POL_DETAILS_ON_ALERT = 0x04;
    public static final int DEFAULT_POLICY = POL_DETAILS_ON_ALERT;

    public static final int CURRENCY_BDT = 0x01;
    public static final int ENC_ASCII = 0x00, ENC_UCS2 = 0x01;

    // ------------------------------------------------------------------ header
    public record Header(int type, int slot, long counter, long timestamp, long serviceId, int keyVersion) {
        public Header(int type, int slot, long counter, long timestamp) {
            this(type, slot, counter, timestamp, 0, 0);
        }

        public byte[] encode() {
            byte[] base = Hex.concat(new byte[] {VERSION2, (byte) type, (byte) slot}, Hex.u32(counter), Hex.u32(timestamp));
            if (type == ACTIVATE_SLOT) return Hex.concat(base, Hex.u32(serviceId), new byte[] {(byte) keyVersion});
            return base;
        }

        public int length() {
            return type == ACTIVATE_SLOT ? HEADER_LEN + ACTIVATE_EXT_LEN : HEADER_LEN;
        }

        public static Header decode(byte[] m) {
            if (m.length < HEADER_LEN) throw new IllegalArgumentException("short SOP message");
            if ((m[0] & 0xFF) != VERSION2) throw new IllegalArgumentException("unsupported SOP version " + (m[0] & 0xFF));
            int type = m[1] & 0xFF;
            if (type == ACTIVATE_SLOT) {
                return new Header(type, m[2] & 0xFF, Hex.readU32(m, 3), Hex.readU32(m, 7), Hex.readU32(m, 11), m[15] & 0xFF);
            }
            return new Header(type, m[2] & 0xFF, Hex.readU32(m, 3), Hex.readU32(m, 7));
        }
    }

    public static byte[] nonce(int direction, int slot, long counter, int type) {
        return Hex.concat(new byte[] {(byte) direction, (byte) slot}, Hex.u32(counter), new byte[] {(byte) type, 0, 0, 0, 0, 0, 0});
    }

    // ------------------------------------------------------------------ text, hint, OTP body
    public static byte[] encodeText(String text) {
        boolean ascii = StandardCharsets.US_ASCII.newEncoder().canEncode(text);
        byte[] raw = text.getBytes(ascii ? StandardCharsets.US_ASCII : StandardCharsets.UTF_16BE);
        if (raw.length > 24) throw new IllegalArgumentException("payee text too long (" + raw.length + " bytes, max 24)");
        return Hex.concat(new byte[] {(byte) (ascii ? ENC_ASCII : ENC_UCS2), (byte) raw.length}, raw);
    }

    public static String decodeText(byte[] b, int off) {
        int len = b[off + 1] & 0xFF;
        return new String(b, off + 2, len, b[off] == ENC_ASCII ? StandardCharsets.US_ASCII : StandardCharsets.UTF_16BE);
    }

    /** Last 4 digits of the account, right-aligned, zero-byte padded. */
    public static byte[] encodeHint(String hint) {
        String h = hint == null ? "" : (hint.length() > 4 ? hint.substring(hint.length() - 4) : hint);
        if (!h.chars().allMatch(Character::isDigit)) throw new IllegalArgumentException("account hint must be digits");
        byte[] out = new byte[4];
        byte[] a = h.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(a, 0, out, 4 - a.length, a.length);
        return out;
    }

    /** OTP_DELIVER body: digits(1) otp BCD(4) ttl(2) amount_poisha(4) currency(1) text ref(4). */
    public record OtpBody(String otp, int ttlSeconds, long amountPoisha, String payee, long reference) {
        public byte[] encode() {
            if (!otp.matches("\\d{4,8}")) throw new IllegalArgumentException("OTP must be 4 to 8 digits");
            byte[] bcd = new byte[4];
            for (int i = 0; i < 8; i++) {
                int nib = i < otp.length() ? otp.charAt(i) - '0' : 0xF;
                bcd[i / 2] |= (byte) (i % 2 == 0 ? nib << 4 : nib);
            }
            return Hex.concat(new byte[] {(byte) otp.length()}, bcd, Hex.u16(ttlSeconds), Hex.u32(amountPoisha),
                    new byte[] {CURRENCY_BDT}, encodeText(payee), Hex.u32(reference));
        }

        public static OtpBody decode(byte[] b) {
            int digits = b[0];
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < digits; i++) {
                int v = b[1 + i / 2] & 0xFF;
                sb.append((char) ('0' + (i % 2 == 0 ? v >> 4 : v & 0xF)));
            }
            int ttl = Hex.readU16(b, 5);
            long amount = Hex.readU32(b, 7);
            String payee = decodeText(b, 12);
            int off = 12 + 2 + (b[13] & 0xFF);
            return new OtpBody(sb.toString(), ttl, amount, payee, Hex.readU32(b, off));
        }
    }

    // ------------------------------------------------------------------ sealed MT (section 5)
    /** Seal an MT message to a slot's public receiving key. Needs no secret of the recipient. */
    public static byte[] boxSeal(byte[] boxPub, Header header, byte[] body, SotpCrypto.KeyPair eph) {
        SotpCrypto.KeyPair e = eph != null ? eph : SotpCrypto.KeyPair.generate();
        byte[] hdr = header.encode();
        byte[] key = SotpCrypto.boxKey(SotpCrypto.ecdh(e.d(), boxPub), e.pub(), boxPub);
        byte[] ct = SotpCrypto.ccmEncrypt(key, nonce(DIR_MT, header.slot(), header.counter(), header.type()), body,
                Hex.concat(hdr, e.pub()));
        return Hex.concat(hdr, e.pub(), ct);
    }

    /** Open a sealed MT message with the box scalar (used by tests; the SIM does this itself). Null = bad tag. */
    public static byte[] boxOpen(BigInteger boxScalar, byte[] boxPub, byte[] message) {
        Header h = Header.decode(message);
        int off = h.length();
        byte[] hdr = Hex.slice(message, 0, off);
        byte[] eph = Hex.slice(message, off, off + EPH_LEN);
        byte[] key = SotpCrypto.boxKey(SotpCrypto.ecdh(boxScalar, eph), eph, boxPub);
        return SotpCrypto.ccmDecrypt(key, nonce(DIR_MT, h.slot(), h.counter(), h.type()),
                Hex.slice(message, off + EPH_LEN, message.length), Hex.concat(hdr, eph));
    }

    /** Hybrid seal (2.1): AES-256-CCM under a key that needs ECDH with box_pub AND the slot's pre-shared key. */
    public static byte[] boxSeal(byte[] boxPub, byte[] slotPsk, Header header, byte[] body, SotpCrypto.KeyPair eph) {
        SotpCrypto.KeyPair e = eph != null ? eph : SotpCrypto.KeyPair.generate();
        byte[] hdr = header.encode();
        byte[] key = SotpCrypto.boxKey3(SotpCrypto.ecdh(e.d(), boxPub), slotPsk, e.pub(), boxPub);
        byte[] ct = SotpCrypto.ccmEncrypt(key, nonce(DIR_MT, header.slot(), header.counter(), header.type()), body,
                Hex.concat(hdr, e.pub()));
        return Hex.concat(hdr, e.pub(), ct);
    }

    /** Open a hybrid-sealed message (tests; the SIM does this itself). Null = bad tag. */
    public static byte[] boxOpen(BigInteger boxScalar, byte[] boxPub, byte[] slotPsk, byte[] message) {
        Header h = Header.decode(message);
        int off = h.length();
        byte[] hdr = Hex.slice(message, 0, off);
        byte[] eph = Hex.slice(message, off, off + EPH_LEN);
        byte[] key = SotpCrypto.boxKey3(SotpCrypto.ecdh(boxScalar, eph), slotPsk, eph, boxPub);
        return SotpCrypto.ccmDecrypt(key, nonce(DIR_MT, h.slot(), h.counter(), h.type()),
                Hex.slice(message, off + EPH_LEN, message.length), Hex.concat(hdr, eph));
    }

    /** A plain or MO message with its 16-byte MAC under the slot's pre-shared key appended (2.1). */
    public static byte[] withMac(byte[] slotPsk, byte[] simId, byte[] message) {
        return Hex.concat(message, SotpCrypto.mac(slotPsk, simId, message));
    }

    /** Strips and checks the MAC; null if it does not verify. */
    public static byte[] checkMac(byte[] slotPsk, byte[] simId, byte[] messageWithMac) {
        if (messageWithMac.length < 16) return null;
        byte[] m = Hex.slice(messageWithMac, 0, messageWithMac.length - 16);
        byte[] tag = Hex.slice(messageWithMac, messageWithMac.length - 16, messageWithMac.length);
        return java.security.MessageDigest.isEqual(tag, SotpCrypto.mac(slotPsk, simId, m)) ? m : null;
    }

    public static byte[] plain(Header header, byte[] body) {
        return Hex.concat(header.encode(), body);
    }

    public static byte[] bodyOf(byte[] message) {
        return Hex.slice(message, Header.decode(message).length(), message.length);
    }

    // ------------------------------------------------------------------ signed inputs
    public static byte[] activationSigningMessage(byte[] simId, long sid, int ver, int nameIdx, int slot, String hint, int policy) {
        return Hex.concat(SotpCrypto.CTX_ACTIVATE2, simId, Hex.u32(sid), new byte[] {(byte) ver}, Hex.u16(nameIdx),
                new byte[] {(byte) slot}, encodeHint(hint), new byte[] {(byte) policy});
    }

    public static byte[] activateBody(int nameIdx, byte[] instPub, byte[] instSig, String hint, int policy) {
        return Hex.concat(Hex.u16(nameIdx), instPub, instSig, encodeHint(hint), new byte[] {(byte) policy});
    }

    public static byte[] slotProofMessage(byte[] simId, long sid, int ver, byte[] signPub, byte[] boxPub) {
        return Hex.concat(SotpCrypto.CTX_SLOT_PROOF2, simId, Hex.u32(sid), new byte[] {(byte) ver}, signPub, boxPub);
    }

    public static byte[] unlockSigningMessage(byte[] simId, int slot, long counter) {
        return Hex.concat(SotpCrypto.CTX_UNLOCK2, simId, new byte[] {(byte) slot}, Hex.u32(counter));
    }

    public static byte[] moSigningMessage(byte[] simId, long sid, int ver, byte[] header, byte[] body) {
        return Hex.concat(SotpCrypto.CTX_MO2, simId, Hex.u32(sid), new byte[] {(byte) ver}, header, body);
    }

    // ------------------------------------------------------------------ bank's own wording (chosen per bank)
    /** Placeholders in a bank's wording; the SIM fills them in. Written {code}, {amount}, {payee} by the bank. */
    public static final int PH_CODE = 1, PH_AMOUNT = 2, PH_PAYEE = 3;
    public static final int WORDING_MAX_ASCII = 160, WORDING_MAX_UCS2 = 70;
    /** Largest sealed OTP_DELIVER: built-in wording (one SMS) and with the bank's own signed wording (3 SMS). */
    public static final int OTP_MAX_BUILT_IN = HEADER_LEN + EPH_LEN + 42 + 8,
            OTP_MAX_BANK_WORDING = OTP_MAX_BUILT_IN + 2 + WORDING_MAX_ASCII + 64;

    /**
     * A bank's wording for the code screen: enc(1) len(1) text. Up to 160 characters (ASCII) or 70 (Bangla, UCS2),
     * each placeholder counting as one. Must contain {code} exactly once; {amount} and {payee} are optional.
     * The SIM always puts the bank's catalog name in front, so wording cannot pretend to come from another bank.
     */
    public static byte[] encodeWording(String template) {
        String t = template.replace("{code}", "\u0001").replace("{amount}", "\u0002").replace("{payee}", "\u0003");
        if (t.chars().filter(c -> c == PH_CODE).count() != 1) throw new IllegalArgumentException("wording must contain {code} exactly once");
        if (t.indexOf('{') >= 0 || t.indexOf('}') >= 0) throw new IllegalArgumentException("unknown placeholder in wording");
        boolean ascii = t.chars().allMatch(c -> c < 0x80);
        int max = ascii ? WORDING_MAX_ASCII : WORDING_MAX_UCS2;
        if (t.length() > max) throw new IllegalArgumentException("wording is " + t.length() + " characters, max " + max);
        byte[] raw = t.getBytes(ascii ? StandardCharsets.US_ASCII : StandardCharsets.UTF_16BE);
        return Hex.concat(new byte[] {(byte) (ascii ? ENC_ASCII : ENC_UCS2), (byte) raw.length}, raw);
    }

    /** What the bank signs: "SOTP-WORDING" || sim_id || sid || ver || header(11) || body (OTP body || wording). */
    public static byte[] wordingSigningMessage(byte[] simId, long sid, int ver, byte[] header, byte[] bodyAndWording) {
        return Hex.concat(SotpCrypto.CTX_WORDING, simId, Hex.u32(sid), new byte[] {(byte) ver}, header, bodyAndWording);
    }

    /** The code screen as the SIM shows it for the bank's wording (tests and the bank's preview). */
    public static String renderWording(String bankName, String template, String code, String amountText, String payee) {
        String c = code.length() == 6 || code.length() == 8 ? code.substring(0, code.length() / 2) + " " + code.substring(code.length() / 2) : code;
        return bankName + ": " + template.replace("{code}", c).replace("{amount}", amountText).replace("{payee}", payee);
    }

    // ------------------------------------------------------------------ HANDOVER (move a bank to a new SIM)
    public static final int EP_SIM = 0x01;
    public static final int DECISION_APPROVE = 1, DECISION_NOT_ME = 3;

    /** HANDOVER_REQUEST body: new_kind(1) || new_endpoint_id(8) || H16(new sign_pub)(16) || text. */
    public static byte[] handoverRequestBody(byte[] newEndpointId, byte[] newSignPub, String label) {
        return Hex.concat(new byte[] {EP_SIM}, newEndpointId, SotpCrypto.h16(newSignPub), encodeText(label));
    }

    /** What the OLD SIM signs: "SOTP-HANDOVER" || old_endpoint_id || sid || ver || counter || body[0..25] || decision. */
    public static byte[] handoverSigningMessage(byte[] oldEndpointId, long sid, int ver, long counter, byte[] requestBody, int decision) {
        return Hex.concat(SotpCrypto.CTX_HANDOVER, oldEndpointId, Hex.u32(sid), new byte[] {(byte) ver}, Hex.u32(counter),
                Hex.slice(requestBody, 0, 25), new byte[] {(byte) decision});
    }

    /** sim_id = first 8 bytes of SHA-256(ICCID) in the reference. */
    public static byte[] simIdFromIccid(String iccid) {
        return Hex.slice(SotpCrypto.sha256(iccid.getBytes(StandardCharsets.US_ASCII)), 0, 8);
    }

    // ------------------------------------------------------------------ catalog (section 3)
    public record CatalogEntry(String name, byte[] instKeyHash) {}

    public static byte[] encodeCatalog(java.util.List<CatalogEntry> entries) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(Hex.u16(entries.size()));
        for (CatalogEntry e : entries) {
            byte[] n = e.name().getBytes(StandardCharsets.UTF_8);
            out.write(n.length);
            out.writeBytes(n);
            out.writeBytes(e.instKeyHash());
        }
        return out.toByteArray();
    }

    public static byte[] catalogSigningMessage(byte[] catalog) {
        return Hex.concat(SotpCrypto.CTX_CATALOG, catalog);
    }
}
