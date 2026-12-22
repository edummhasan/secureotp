package bd.secureotp.protocol;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Message formats of SecureOTP Classic-384, protocol C384 1.0 (docs/PROTOCOL.md sections 4 and 5).
 * The version byte is C3: a SIM of this edition drops every message of the 1.x, 2.x and post-quantum 3.x protocols, and
 * their SIMs drop these.
 */
public final class Sop {
    private Sop() {}

    /** The name of this edition, as people see it. */
    public static final String EDITION = "SecureOTP Classic-384 1.0";

    public static final int VERSION = 0xC3;
    public static final int DIR_MT = 0x00;
    public static final int HEADER_LEN = 11;
    public static final int ACTIVATE_EXT_LEN = 5;
    public static final int TAG_LEN = 16;

    // Message types, as in 2.0. 04, 05, 0C, 0D, 11 withdrawn; 07, 0A reserved; 12, 13 belong to the post-quantum edition.
    public static final int ACTIVATE_SLOT = 0x01, SLOT_PROOF = 0x02, OTP_DELIVER = 0x03, FRAUD_REPORT = 0x06,
            REVOKE_SLOT = 0x08, UNLOCK = 0x09, REGISTER_REQUEST = 0x0B, HANDOVER_REQUEST = 0x0E,
            HANDOVER_RESPONSE = 0x0F, SLOT_STATUS = 0x10;

    // SLOT_STATUS: status(1) || tag(16) of the bank. 1 to 3 with its confirmation, 4 to 6 with a notice tag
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
            byte[] base = Hex.concat(new byte[] {(byte) VERSION, (byte) type, (byte) slot}, Hex.u32(counter), Hex.u32(timestamp));
            if (type == ACTIVATE_SLOT) return Hex.concat(base, Hex.u32(serviceId), new byte[] {(byte) keyVersion});
            return base;
        }

        public int length() {
            return type == ACTIVATE_SLOT ? HEADER_LEN + ACTIVATE_EXT_LEN : HEADER_LEN;
        }

        public static Header decode(byte[] m) {
            if (m.length < HEADER_LEN) throw new IllegalArgumentException("short SOP message");
            if ((m[0] & 0xFF) != VERSION) throw new IllegalArgumentException("unsupported SOP version " + (m[0] & 0xFF));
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
    /** Which slot of which SIM a sealed message is for. Bound into its key. */
    public record Address(byte[] simId, long serviceId, int keyVersion) {}

    /**
     * header(11) || eph_pub(97) || AES-256-CCM(body) || tag(16), with a P-384 key pair made for this one message.
     * Only the bank seals: codes, PIN unlocks and questions about a move.
     *
     * @param bankKey SotpCrypto.bankKey of this slot
     * @param boxPub  the SIM's K_box public key for this slot
     */
    public static byte[] seal(byte[] bankKey, byte[] boxPub, Address to, Header header, byte[] body) {
        return seal(bankKey, boxPub, to, header, body, SotpCrypto.KeyPair.generate());
    }

    /** With a given one-time key: test vectors only. */
    public static byte[] seal(byte[] bankKey, byte[] boxPub, Address to, Header header, byte[] body, SotpCrypto.KeyPair eph) {
        byte[] hdr = header.encode();
        byte[] k = SotpCrypto.messageKey(eph.ecdh(boxPub), bankKey, to.simId(), to.serviceId(), to.keyVersion(), hdr, eph.pub());
        byte[] ct = SotpCrypto.ccmEncrypt(k, nonce(DIR_MT, header.slot(), header.counter(), header.type()), body, Hex.concat(hdr, eph.pub()));
        return Hex.concat(hdr, eph.pub(), ct);
    }

    /** Open a sealed message (tests; the SIM does this itself). Null = wrong key or altered. */
    public static byte[] open(byte[] bankKey, SotpCrypto.KeyPair box, Address to, byte[] message) {
        Header h = Header.decode(message);
        int off = h.length(), at = off + SotpCrypto.PUB_LEN;
        if (message.length < at + TAG_LEN) return null;
        byte[] hdr = Hex.slice(message, 0, off), eph = Hex.slice(message, off, at);
        if (!SotpCrypto.isPublicKey(eph)) return null;
        byte[] k = SotpCrypto.messageKey(box.ecdh(eph), bankKey, to.simId(), to.serviceId(), to.keyVersion(), hdr, eph);
        return SotpCrypto.ccmDecrypt(k, nonce(DIR_MT, h.slot(), h.counter(), h.type()), Hex.slice(message, at, message.length), Hex.concat(hdr, eph));
    }

    /**
     * Plaintext of OTP_DELIVER: the code body padded to 45 bytes, plus the bank's wording padded to 162 when there is
     * one. Two sizes only, so the length of a message says nothing about the amount, the payee or the text.
     */
    public static byte[] otpPlaintext(OtpBody otp, String wording) {
        byte[] out = java.util.Arrays.copyOf(otp.encode(), OTP_BODY_LEN + (wording == null ? 0 : OTP_WORDING_LEN));
        if (wording != null) {
            byte[] w = encodeWording(wording);
            System.arraycopy(w, 0, out, OTP_BODY_LEN, w.length);
        }
        return out;
    }

    public static byte[] plain(Header header, byte[] body) {
        return Hex.concat(header.encode(), body);
    }

    public static byte[] bodyOf(byte[] message) {
        return Hex.slice(message, Header.decode(message).length(), message.length);
    }

    // ------------------------------------------------------------------ setup (section 4)
    /** What the bank signs for the SIM: this service, in this slot, under this name, on this SIM. */
    public static byte[] activationSigningMessage(byte[] simId, long sid, int ver, int nameIdx, int slot, String hint, int policy) {
        return Hex.concat(SotpCrypto.CTX_ACTIVATE, simId, Hex.u32(sid), new byte[] {(byte) ver}, Hex.u16(nameIdx),
                new byte[] {(byte) slot}, encodeHint(hint), new byte[] {(byte) policy});
    }

    /** ACTIVATE_SLOT body: name_idx(2) || institution_pub(97) || institution_sig(96) || hint(4) || policy(1). */
    public static byte[] activateBody(int nameIdx, byte[] institutionPub, byte[] signature, String hint, int policy) {
        return Hex.concat(Hex.u16(nameIdx), institutionPub, signature, encodeHint(hint), new byte[] {(byte) policy});
    }

    /** Lengths of the messages with a fixed length. */
    public static final int ACTIVATE_LEN = HEADER_LEN + ACTIVATE_EXT_LEN + 2 + SotpCrypto.PUB_LEN + SotpCrypto.SIG_LEN + 5,
            SLOT_PROOF_LEN = HEADER_LEN + SotpCrypto.SIM_KEYS_LEN + 32, FRAUD_REPORT_LEN = HEADER_LEN + 5 + SotpCrypto.SIG_LEN,
            HANDOVER_RESPONSE_LEN = HEADER_LEN + 1 + SotpCrypto.SIG_LEN;

    /** Where a REGISTER_REQUEST came from. 2 was the phone app, withdrawn in v0.5.1. */
    public static final int CH_SIM_MENU = 1, CH_SMS_KEYWORD = 3;
    public static final int REGISTER_REQUEST_LEN = 5;

    /** REGISTER_REQUEST: version || 0B || name_idx(2) || channel(1), in the clear. It only asks a bank to contact its customer. */
    public static byte[] registerRequest(int nameIdx, int channel) {
        return Hex.concat(new byte[] {(byte) VERSION, REGISTER_REQUEST}, Hex.u16(nameIdx), new byte[] {(byte) channel});
    }

    /** SLOT_STATUS body, and the REVOKE_SLOT body with status REVOKE_SLOT: the status and the bank's tag for it. */
    public static byte[] statusBody(int status, byte[] tag) {
        return Hex.concat(new byte[] {(byte) status}, tag);
    }

    // ------------------------------------------------------------------ bank's own wording (chosen per bank)
    /** Placeholders in a bank's wording; the SIM fills them in. Written {code}, {amount}, {payee} by the bank. */
    public static final int PH_CODE = 1, PH_AMOUNT = 2, PH_PAYEE = 3;
    public static final int WORDING_MAX_ASCII = 160, WORDING_MAX_UCS2 = 70;
    public static final int OTP_BODY_LEN = 45, OTP_WORDING_LEN = 2 + WORDING_MAX_ASCII;
    /** What sealing adds to a body. */
    public static final int SEAL_LEN = HEADER_LEN + SotpCrypto.PUB_LEN + TAG_LEN;
    /** Sealed OTP_DELIVER: built-in wording (two SMS) and with the bank's own wording (three SMS). */
    public static final int OTP_LEN_BUILT_IN = SEAL_LEN + OTP_BODY_LEN,
            OTP_LEN_BANK_WORDING = OTP_LEN_BUILT_IN + OTP_WORDING_LEN;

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

    /** The code screen as the SIM shows it for the bank's wording (tests and the bank's preview). */
    public static String renderWording(String bankName, String template, String code, String amountText, String payee) {
        String c = code.length() == 6 || code.length() == 8 ? code.substring(0, code.length() / 2) + " " + code.substring(code.length() / 2) : code;
        return bankName + ": " + template.replace("{code}", c).replace("{amount}", amountText).replace("{payee}", payee);
    }

    // ------------------------------------------------------------------ HANDOVER (move a bank to a new SIM)
    public static final int EP_SIM = 0x01;
    public static final int DECISION_APPROVE = 1, DECISION_NOT_ME = 3;

    /** Sealed UNLOCK, and sealed HANDOVER_REQUEST with a label of 0 to 24 bytes. */
    public static final int UNLOCK_LEN = SEAL_LEN + 1, HANDOVER_REQUEST_MIN = SEAL_LEN + 27, HANDOVER_REQUEST_MAX = HANDOVER_REQUEST_MIN + 24;

    /** HANDOVER_REQUEST body, sealed by the bank for the old SIM: new_kind(1) || new_endpoint_id(8) || slot key hash of the new SIM(16) || text. */
    public static byte[] handoverRequestBody(byte[] newEndpointId, byte[] newKeyHash, String label) {
        return Hex.concat(new byte[] {EP_SIM}, newEndpointId, newKeyHash, encodeText(label));
    }

    /** sim_id = first 8 bytes of SHA-256(ICCID) in the reference. */
    public static byte[] simIdFromIccid(String iccid) {
        return Hex.slice(SotpCrypto.sha256(iccid.getBytes(StandardCharsets.US_ASCII)), 0, 8);
    }

    // ------------------------------------------------------------------ catalog (section 3)
    public record CatalogEntry(String name, byte[] keyHash) {
        /** name_len(1) || name || SHA-384(institution_pub)[0..32], as in the catalog. */
        public byte[] encode() {
            byte[] n = name.getBytes(StandardCharsets.UTF_8);
            if (n.length == 0 || n.length > MAX_NAME) throw new IllegalArgumentException("a bank's name has 1 to " + MAX_NAME + " bytes");
            return Hex.concat(new byte[] {(byte) n.length}, n, keyHash);
        }
    }

    /** Longest bank name in bytes. */
    public static final int MAX_NAME = 40;

    /** What a bank signs to vouch for its own entry: name and key. */
    public static byte[] entrySigningMessage(String name, byte[] institutionPub) {
        return entrySigningMessage(new CatalogEntry(name, SotpCrypto.bankKeyHash(institutionPub)));
    }

    public static byte[] entrySigningMessage(CatalogEntry entry) {
        return Hex.concat(SotpCrypto.CTX_ENTRY, entry.encode());
    }

    public static java.util.List<CatalogEntry> decodeCatalog(byte[] catalog) {
        java.util.List<CatalogEntry> out = new java.util.ArrayList<>();
        int p = 2;
        for (int n = Hex.readU16(catalog, 0); n > 0; n--) {
            int len = catalog[p] & 0xFF;
            out.add(new CatalogEntry(new String(catalog, p + 1, len, StandardCharsets.UTF_8), Hex.slice(catalog, p + 1 + len, p + 33 + len)));
            p += 33 + len;
        }
        if (p != catalog.length) throw new IllegalArgumentException("not a catalog");
        return out;
    }

    public static byte[] encodeCatalog(java.util.List<CatalogEntry> entries) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(Hex.u16(entries.size()));
        for (CatalogEntry e : entries) out.writeBytes(e.encode());
        return out.toByteArray();
    }

    public static byte[] catalogSigningMessage(byte[] catalog) {
        return Hex.concat(SotpCrypto.CTX_CATALOG, catalog);
    }
}
