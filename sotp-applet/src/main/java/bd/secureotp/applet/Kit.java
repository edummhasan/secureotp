/*
 * SecureOTP SIM applet: crypto kit. Java Card 3.0.5 Classic subset only (byte and short, no int).
 *
 * From the card: AES-ECB, SHA-384, ECDH and ECDSA on P-384. Built here: HMAC-SHA-384, HKDF-SHA-384 (RFC 5869), AES-256-CCM
 * decryption (16-byte tag, 13-byte nonce), the keystream of the record table, and DER <-> raw r || s for ECDSA.
 * Checked against BouncyCastle through AppletTest and testvectors/classic384.json.
 */
package bd.secureotp.applet;

import javacard.framework.CardRuntimeException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

final class Kit {
    static final short HASH384 = 48, TAG = 16;

    private final MessageDigest md384;
    private final Cipher ecb;
    private final AESKey msgKey;            // one key per message, cleared after use
    final AESKey storageKey;                // record table key, derived once at LOCK

    private final ECPrivateKey priv;        // holds a key only while it is used
    private final ECPublicKey pub;
    private final KeyAgreement kaX;         // ECDH, X coordinate only
    private final KeyAgreement kaXY;        // public key from a private one: scalar * G
    private final Signature ecdsa;

    // The rest of the HMAC key block (128 - 48 bytes), where the key is all zeros
    private static final byte[] IPAD = {
            0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
            0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
            0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
            0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
    };
    private static final byte[] OPAD = {
            0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C,
            0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C,
            0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C,
            0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C,
    };

    // RAM work areas
    private static final short T_LEN = 146, MAC = 32, BLK = 48;      // CBC-MAC: state and waiting block, 16 bytes each, in t
    private final byte[] hk;                // HMAC key, padded
    private final byte[] t;                 // HKDF T(i) and PRK, CCM blocks
    private final short[] st;               // [0] bytes waiting at t[BLK]

    Kit() {
        md384 = MessageDigest.getInstance(MessageDigest.ALG_SHA_384, false);
        ecb = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        msgKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_256, false);
        storageKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);
        // Persistent EC key objects, cleared after every use. On a card that offers
        // TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT use that instead to spare EEPROM writes.
        priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_384, false);
        pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_384, false);
        P384.setCurve(priv);
        P384.setCurve(pub);
        kaX = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        // Open issue #19: needs Java Card 3.0.5 ALG_EC_SVDP_DH_PLAIN_XY or a vendor API on the chosen card.
        kaXY = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY, false);
        ecdsa = Signature.getInstance(Signature.ALG_ECDSA_SHA_384, false);
        hk = JCSystem.makeTransientByteArray(HASH384, JCSystem.CLEAR_ON_RESET);
        t = JCSystem.makeTransientByteArray(T_LEN, JCSystem.CLEAR_ON_RESET);
        st = JCSystem.makeTransientShortArray((short) 1, JCSystem.CLEAR_ON_RESET);
    }

    /** SHA-384 of a || b (b may be empty). Writes 48 bytes. */
    void sha384(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] out, short outOff) {
        md384.reset();
        md384.update(a, aOff, aLen);
        md384.doFinal(b, bOff, bLen, out, outOff);
    }

    // ------------------------------------------------------------------ P-384
    /** True for a number from 1 to n - 1. Random or derived bytes fail this about once in 2^194 times. */
    static boolean isPrivateKey(byte[] b, short off) {
        short any = 0;
        for (short i = 0; i < P384.LEN; i++) any |= (short) (b[(short) (off + i)] & 0xFF);
        return any != 0 && ucmp(b, off, P384.N, (short) 0, P384.LEN) < 0;
    }

    /** out[0..97] = scalar * G, uncompressed. */
    void pubFromScalar(byte[] scalar, short sOff, byte[] out, short outOff) {
        priv.setS(scalar, sOff, P384.LEN);
        kaXY.init(priv);
        short n = kaXY.generateSecret(P384.G, (short) 0, P384.POINT, out, outOff);
        clearPriv();
        if (n == (short) (P384.POINT - 1)) {    // some implementations return X || Y without the 04 prefix
            Util.arrayCopyNonAtomic(out, outOff, out, (short) (outOff + 1), n);
            out[outOff] = 0x04;
        }
    }

    /** out[0..48] = X of scalar * peer. False if the card says the peer is not a point of the curve. */
    boolean ecdhX(byte[] scalar, short sOff, byte[] peer, short pOff, byte[] out, short outOff) {
        boolean ok = true;
        priv.setS(scalar, sOff, P384.LEN);
        try {
            kaX.init(priv);
            kaX.generateSecret(peer, pOff, P384.POINT, out, outOff);
        } catch (CardRuntimeException e) {
            ok = false;
        }
        clearPriv();
        return ok;
    }

    private void clearPriv() {
        priv.clearKey();
        P384.setCurve(priv);
    }

    void signInit(byte[] scalar, short sOff) {
        priv.setS(scalar, sOff, P384.LEN);
        ecdsa.init(priv, Signature.MODE_SIGN);
    }

    void signUpdate(byte[] in, short off, short len) {
        if (len > 0) ecdsa.update(in, off, len);
    }

    /** Finishes the signature and writes raw r || s (96 bytes) at out[outOff]. */
    void signFinal(byte[] out, short outOff) {
        ecdsa.sign(t, (short) 0, (short) 0, t, (short) 0);
        clearPriv();
        derToRaw(t, (short) 0, out, outOff);
    }

    void verifyInit(byte[] pubKey, short off) {
        pub.setW(pubKey, off, P384.POINT);
        ecdsa.init(pub, Signature.MODE_VERIFY);
    }

    void verifyUpdate(byte[] in, short off, short len) {
        if (len > 0) ecdsa.update(in, off, len);
    }

    /** True if raw[rawOff..+96] is the signature over what verifyUpdate got. */
    boolean verifyFinal(byte[] raw, short rawOff) {
        short n = rawToDer(raw, rawOff, t, (short) 0);
        boolean ok;
        try {
            ok = ecdsa.verify(t, (short) 0, (short) 0, t, (short) 0, n);
        } catch (CardRuntimeException e) {
            ok = false;
        }
        return ok;
    }

    /** DER SEQUENCE{INTEGER r, INTEGER s} -> 96-byte r || s. The DER of a P-384 signature is at most 104 bytes, so lengths have one byte. */
    private static void derToRaw(byte[] der, short off, byte[] out, short outOff) {
        short p = (short) (off + 2);
        for (short part = 0; part < 2; part++) {
            short l = (short) (der[(short) (p + 1)] & 0xFF);
            short v = (short) (p + 2);
            p = (short) (v + l);
            while (l > P384.LEN) { v++; l--; }              // strip 00 sign bytes
            short dst = (short) (outOff + (short) (part * P384.LEN));
            Util.arrayFillNonAtomic(out, dst, (short) (P384.LEN - l), (byte) 0);
            Util.arrayCopyNonAtomic(der, v, out, (short) ((short) (dst + P384.LEN) - l), l);
        }
    }

    /** 96-byte r || s -> DER. Returns the DER length. out must not overlap raw. */
    private static short rawToDer(byte[] raw, short rawOff, byte[] out, short outOff) {
        short p = (short) (outOff + 2);
        for (short part = 0; part < 2; part++) {
            short src = (short) (rawOff + (short) (part * P384.LEN));
            short skip = 0;
            while (skip < (short) (P384.LEN - 1) && raw[(short) (src + skip)] == 0) skip++;
            short l = (short) (P384.LEN - skip);
            boolean pad = (raw[(short) (src + skip)] & 0x80) != 0;
            out[p++] = 0x02;
            out[p++] = (byte) (pad ? (short) (l + 1) : l);
            if (pad) out[p++] = 0;
            Util.arrayCopyNonAtomic(raw, (short) (src + skip), out, p, l);
            p += l;
        }
        out[outOff] = 0x30;
        out[(short) (outOff + 1)] = (byte) ((short) (p - outOff) - 2);
        return (short) (p - outOff);
    }

    // ------------------------------------------------------------------ HMAC-SHA-384 (keys up to 48 bytes: only those take RAM)
    void hmac384Init(byte[] key, short off, short len) {
        Util.arrayFillNonAtomic(hk, (short) 0, HASH384, (byte) 0);
        Util.arrayCopyNonAtomic(key, off, hk, (short) 0, len);
        md384.reset();
        for (short i = 0; i < HASH384; i++) hk[i] ^= (byte) 0x36;
        md384.update(hk, (short) 0, HASH384);
        md384.update(IPAD, (short) 0, (short) IPAD.length);
        for (short i = 0; i < HASH384; i++) hk[i] ^= (byte) (0x36 ^ 0x5C);
    }

    void hmac384Update(byte[] in, short off, short len) {
        if (len > 0) md384.update(in, off, len);
    }

    /** Writes the 48-byte MAC to out[outOff]. Uses t[96..144]. */
    void hmac384Final(byte[] out, short outOff) {
        md384.doFinal(t, (short) 0, (short) 0, t, (short) 96);
        md384.reset();
        md384.update(hk, (short) 0, HASH384);
        md384.update(OPAD, (short) 0, (short) OPAD.length);
        md384.doFinal(t, (short) 96, HASH384, out, outOff);
    }

    /**
     * out = HKDF-SHA-384(salt, ikm, info, len). salt null means 48 zero bytes. len up to 96.
     * T(i) in t[0..48], PRK in t[48..96]. info must not overlap out.
     */
    void hkdf384(byte[] salt, short saltOff, short saltLen, byte[] ikm, short ikmOff, short ikmLen,
                 byte[] info, short infoOff, short infoLen, byte[] out, short outOff, short len) {
        if (salt == null) {
            Util.arrayFillNonAtomic(t, HASH384, HASH384, (byte) 0);
            hmac384Init(t, HASH384, HASH384);
        } else {
            hmac384Init(salt, saltOff, saltLen);
        }
        hmac384Update(ikm, ikmOff, ikmLen);
        hmac384Final(t, HASH384);
        short done = 0;
        byte i = 1;
        while (done < len) {
            hmac384Init(t, HASH384, HASH384);
            if (i > 1) hmac384Update(t, (short) 0, HASH384);
            hmac384Update(info, infoOff, infoLen);
            t[144] = i;
            hmac384Update(t, (short) 144, (short) 1);
            hmac384Final(t, (short) 0);
            short n = (short) (len - done);
            if (n > HASH384) n = HASH384;
            Util.arrayCopyNonAtomic(t, (short) 0, out, (short) (outOff + done), n);
            done += n;
            i++;
        }
        Util.arrayFillNonAtomic(t, (short) 0, T_LEN, (byte) 0);
        Util.arrayFillNonAtomic(hk, (short) 0, HASH384, (byte) 0);
    }

    // ------------------------------------------------------------------ comparisons
    /** Unsigned big-endian compare. */
    static short ucmp(byte[] a, short aOff, byte[] b, short bOff, short len) {
        for (short i = 0; i < len; i++) {
            short x = (short) (a[(short) (aOff + i)] & 0xFF), y = (short) (b[(short) (bOff + i)] & 0xFF);
            if (x != y) return (short) (x < y ? -1 : 1);
        }
        return 0;
    }

    /** True if equal. Always looks at every byte. */
    static boolean same(byte[] a, short aOff, byte[] b, short bOff, short len) {
        short diff = 0;
        for (short i = 0; i < len; i++) diff |= (short) ((byte) (a[(short) (aOff + i)] ^ b[(short) (bOff + i)]) & 0xFF);
        return diff == 0;
    }

    // ------------------------------------------------------------------ record table
    /**
     * Keystream for one write of one record: AES-256(storage key, index(2) || write count(4) || block(1) || zeros).
     * The write count (at wc[wcOff]) grows with every write, so no two writes share a keystream.
     */
    void tableKeystream(short index, byte[] wc, short wcOff, byte[] out, short outOff, short blocks) {
        ecb.init(storageKey, Cipher.MODE_ENCRYPT);
        for (short b = 0; b < blocks; b++) {
            Util.arrayFillNonAtomic(t, (short) 0, (short) 16, (byte) 0);
            Util.setShort(t, (short) 0, index);
            Util.arrayCopyNonAtomic(wc, wcOff, t, (short) 2, (short) 4);
            t[6] = (byte) b;
            ecb.doFinal(t, (short) 0, (short) 16, out, (short) (outOff + (short) (b << 4)));
        }
        Util.arrayFillNonAtomic(t, (short) 0, (short) 16, (byte) 0);
    }

    // ------------------------------------------------------------------ AES-256-CCM decrypt (M = 16, L = 2)
    /**
     * Decrypts and verifies ct[ctOff..ctOff+ctLen] (ciphertext followed by the 16-byte tag) with key (32 bytes),
     * nonce (13 bytes) and aad. Plaintext (ctLen - 16 bytes) goes to out[outOff]. Returns the plaintext length,
     * or -1 if the tag is wrong (out is then zeroed).
     */
    short ccmOpen(byte[] key, short kOff, byte[] nonce, short nOff, byte[] aad, short aadOff, short aadLen,
                  byte[] ct, short ctOff, short ctLen, byte[] out, short outOff) {
        short pLen = (short) (ctLen - TAG);
        if (pLen < 0) return -1;
        msgKey.setKey(key, kOff);
        ecb.init(msgKey, Cipher.MODE_ENCRYPT);
        // CTR: A_i = 01 || nonce || i(2); S_0 masks the tag, S_1.. the payload.
        for (short i = 0; i < pLen; i += 16) {
            ctrBlock(nonce, nOff, (short) ((short) (i / 16) + 1));
            short n = (short) (pLen - i);
            if (n > 16) n = 16;
            for (short j = 0; j < n; j++) {
                out[(short) ((short) (outOff + i) + j)] = (byte) (ct[(short) ((short) (ctOff + i) + j)] ^ t[(short) (16 + j)]);
            }
        }
        // CBC-MAC over B_0, encoded AAD, plaintext.
        Util.arrayFillNonAtomic(t, MAC, (short) 16, (byte) 0);
        st[0] = 0;
        t[0] = 0x79;                                                // Adata, M' = 7, L' = 1
        Util.arrayCopyNonAtomic(nonce, nOff, t, (short) 1, (short) 13);
        Util.setShort(t, (short) 14, pLen);
        macAbsorb(t, (short) 0, (short) 16);
        Util.setShort(t, (short) 0, aadLen);
        macAbsorb(t, (short) 0, (short) 2);
        macAbsorb(aad, aadOff, aadLen);
        macPad();
        macAbsorb(out, outOff, pLen);
        macPad();
        ctrBlock(nonce, nOff, (short) 0);                           // S_0 at t[16..32]
        for (short j = 0; j < TAG; j++) t[(short) (MAC + j)] ^= t[(short) (16 + j)];
        boolean ok = same(t, MAC, ct, (short) (ctOff + pLen), TAG);
        msgKey.clearKey();
        Util.arrayFillNonAtomic(t, (short) 0, (short) 64, (byte) 0);
        if (!ok) {
            Util.arrayFillNonAtomic(out, outOff, pLen, (byte) 0);
            return -1;
        }
        return pLen;
    }

    private void ctrBlock(byte[] nonce, short nOff, short i) {
        t[0] = 0x01;
        Util.arrayCopyNonAtomic(nonce, nOff, t, (short) 1, (short) 13);
        Util.setShort(t, (short) 14, i);
        ecb.doFinal(t, (short) 0, (short) 16, t, (short) 16);
    }

    private void macAbsorb(byte[] in, short off, short len) {
        for (short i = 0; i < len; i++) {
            t[(short) (BLK + st[0])] = in[(short) (off + i)];
            st[0]++;
            if (st[0] == 16) macBlock();
        }
    }

    private void macPad() {
        if (st[0] == 0) return;
        Util.arrayFillNonAtomic(t, (short) (BLK + st[0]), (short) (16 - st[0]), (byte) 0);
        macBlock();
    }

    private void macBlock() {
        for (short j = 0; j < 16; j++) t[(short) (MAC + j)] ^= t[(short) (BLK + j)];
        ecb.doFinal(t, MAC, (short) 16, t, MAC);
        st[0] = 0;
    }
}
