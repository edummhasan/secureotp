package bd.secureotp.protocol;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * SecureOTP Protocol (SOP) 3.1 message formats (docs/PROTOCOL.md sections 4 and 5).
 * The version byte is 03: SIMs drop every 1.x and 2.x message.
 */
public final class Sop {
    private Sop() {}

    public static final int VERSION = 0x03;
    public static final int DIR_MT = 0x00;
    public static final int HEADER_LEN = 11;
    public static final int ACTIVATE_EXT_LEN = 5;
    public static final int SALT_LEN = 16, TAG_LEN = 16;

    // Message types. 04, 05, 0C, 0D, 11 withdrawn; 07, 0A reserved.
    public static final int ACTIVATE_SLOT = 0x01, SLOT_PROOF = 0x02, OTP_DELIVER = 0x03, FRAUD_REPORT = 0x06,
            REVOKE_SLOT = 0x08, UNLOCK = 0x09, REGISTER_REQUEST = 0x0B, HANDOVER_REQUEST = 0x0E,
            HANDOVER_RESPONSE = 0x0F, SLOT_STATUS = 0x10, BANK_KEY = 0x12, CATALOG_ENTRY = 0x13;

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
            byte[] base = Hex.concat(new byte[] {VERSION, (byte) type, (byte) slot}, Hex.u32(counter), Hex.u32(timestamp));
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
     * header(11) || salt(16) || AES-256-CCM(body) || tag(16), under a key used for this one message.
     * key: the slot's bank key. Only the bank seals: codes, PIN unlocks and questions about a move.
     */
    public static byte[] seal(byte[] key, Address to, Header header, byte[] body) {
        return seal(key, to, header, body, SotpCrypto.random(SALT_LEN));
    }

    /** With a given salt: test vectors only. */
    public static byte[] seal(byte[] key, Address to, Header header, byte[] body, byte[] salt) {
        byte[] hdr = header.encode();
        byte[] k = SotpCrypto.messageKey(key, to.simId(), to.serviceId(), to.keyVersion(), hdr, salt);
        byte[] ct = SotpCrypto.ccmEncrypt(k, nonce(DIR_MT, header.slot(), header.counter(), header.type()), body, Hex.concat(hdr, salt));
        return Hex.concat(hdr, salt, ct);
    }

    /** Open a sealed message (tests; the SIM does this itself). Null = wrong key or altered. */
    public static byte[] open(byte[] key, Address to, byte[] message) {
        Header h = Header.decode(message);
        int off = h.length();
        if (message.length < off + SALT_LEN + TAG_LEN) return null;
        byte[] hdr = Hex.slice(message, 0, off), salt = Hex.slice(message, off, off + SALT_LEN);
        byte[] k = SotpCrypto.messageKey(key, to.simId(), to.serviceId(), to.keyVersion(), hdr, salt);
        return SotpCrypto.ccmDecrypt(k, nonce(DIR_MT, h.slot(), h.counter(), h.type()),
                Hex.slice(message, off + SALT_LEN, message.length), Hex.concat(hdr, salt));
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
    /** What the bank signs (ML-DSA-65) for the platform. The bank's own setup key is part of it. */
    public static byte[] activationSigningMessage(byte[] simId, long sid, int ver, int nameIdx, int slot, String hint, int policy, byte[] kemPub) {
        return Hex.concat(SotpCrypto.CTX_ACTIVATE, simId, Hex.u32(sid), new byte[] {(byte) ver}, Hex.u16(nameIdx),
                new byte[] {(byte) slot}, encodeHint(hint), new byte[] {(byte) policy}, SotpCrypto.kemKeyHash(kemPub));
    }

    /** ACTIVATE_SLOT body: name_idx(2) || hint(4) || policy(1). The bank's key travels in BANK_KEY messages. */
    public static byte[] activateBody(int nameIdx, String hint, int policy) {
        return Hex.concat(Hex.u16(nameIdx), encodeHint(hint), new byte[] {(byte) policy});
    }

    /** The bank's setup key goes to the SIM in 4 parts of 312 bytes, each 3 SMS long. */
    public static final int BANK_KEY_PARTS = 4, BANK_KEY_PART_LEN = SotpCrypto.KEM_PUB_LEN / BANK_KEY_PARTS;

    /** BANK_KEY part body: sid(4) || ver(1) || name_idx(2) || part(1) || 312 bytes. The SIM checks the whole against its catalog. */
    public static byte[] bankKeyBody(long sid, int ver, int nameIdx, int part, byte[] kemPub) {
        return Hex.concat(Hex.u32(sid), new byte[] {(byte) ver}, Hex.u16(nameIdx), new byte[] {(byte) part},
                Hex.slice(kemPub, part * BANK_KEY_PART_LEN, (part + 1) * BANK_KEY_PART_LEN));
    }

    /** Lengths of MO messages. */
    public static final int SLOT_PROOF_LEN = HEADER_LEN + SotpCrypto.KEM_CT_LEN + 32, FRAUD_REPORT_LEN = HEADER_LEN + 5 + 32,
            HANDOVER_RESPONSE_LEN = HEADER_LEN + 1 + 32;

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
    /** Sealed OTP_DELIVER: built-in wording (one SMS) and with the bank's own wording (two SMS). */
    public static final int OTP_LEN_BUILT_IN = HEADER_LEN + SALT_LEN + OTP_BODY_LEN + TAG_LEN,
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

    /** Sealed HANDOVER_REQUEST: with a label of 0 to 24 bytes. */
    public static final int HANDOVER_REQUEST_MIN = HEADER_LEN + SALT_LEN + 27 + TAG_LEN, HANDOVER_REQUEST_MAX = HANDOVER_REQUEST_MIN + 24;

    /** HANDOVER_REQUEST body, sealed by the bank for the old SIM: new_kind(1) || new_endpoint_id(8) || slot key hash of the new SIM(16) || text. */
    public static byte[] handoverRequestBody(byte[] newEndpointId, byte[] newKeyHash, String label) {
        return Hex.concat(new byte[] {EP_SIM}, newEndpointId, newKeyHash, encodeText(label));
    }

    /** sim_id = first 8 bytes of SHA-256(ICCID) in the reference. */
    public static byte[] simIdFromIccid(String iccid) {
        return Hex.slice(SotpCrypto.sha256(iccid.getBytes(StandardCharsets.US_ASCII)), 0, 8);
    }

    // ------------------------------------------------------------------ catalog (section 3)
    public record CatalogEntry(String name, byte[] kemKeyHash) {
        /** name_len(1) || name || H(ek)[0..32], as in the catalog. */
        public byte[] encode() {
            byte[] n = name.getBytes(StandardCharsets.UTF_8);
            if (n.length == 0 || n.length > MAX_NAME) throw new IllegalArgumentException("a bank's name has 1 to " + MAX_NAME + " bytes");
            return Hex.concat(new byte[] {(byte) n.length}, n, kemKeyHash);
        }
    }

    /** Longest bank name in bytes: a CATALOG_ENTRY then still fits one SMS. */
    public static final int MAX_NAME = 40, MAX_ENTRY_LEN = HEADER_LEN + 2 + 1 + MAX_NAME + 32 + TAG_LEN;

    /** What a bank signs with its ML-DSA-65 key to vouch for its own entry: name and setup key. */
    public static byte[] entrySigningMessage(String name, byte[] kemPub) {
        return entrySigningMessage(new CatalogEntry(name, SotpCrypto.kemKeyHash(kemPub)));
    }

    public static byte[] entrySigningMessage(CatalogEntry entry) {
        return Hex.concat(SotpCrypto.CTX_ENTRY, entry.encode());
    }

    /** CATALOG_ENTRY for one SIM in use (only if the card issuer loaded a key for this at personalisation): header || name_idx(2) || entry || mac(16) under the card issuer's key for that SIM. */
    public static byte[] catalogEntryMessage(byte[] issuerKey, byte[] simId, long counter, long time, int nameIdx, CatalogEntry entry) {
        byte[] m = Hex.concat(new Header(CATALOG_ENTRY, 0, counter, time).encode(), Hex.u16(nameIdx), entry.encode());
        return Hex.concat(m, SotpCrypto.entryMac(issuerKey, simId, m));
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
