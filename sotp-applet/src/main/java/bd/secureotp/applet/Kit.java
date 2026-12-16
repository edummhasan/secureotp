/*
 * SecureOTP SIM applet: crypto kit. Java Card 3.0.5 Classic subset only (byte and short, no int).
 *
 * Everything a card does not offer natively is built here from AES-ECB, SHA-256, ECDH and ECDSA:
 * HMAC-SHA-256, HKDF (RFC 5869), HMAC/HKDF-SHA-384 for the hybrid keys (2.1), AES-128/256-CCM decrypt (8-byte tag,
 * 13-byte nonce), AES-CTR for the record table,
 * reduction of a 40-byte HKDF output mod (n-1), and DER <-> raw r||s for ECDSA.
 * Every value it produces is checked against testvectors/vectors.json by KitTest and AppletTest.
 */
package bd.secureotp.applet;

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
    static final short HASH = 32;
    static final short BLOCK = 64;          // SHA-256 block size, for HMAC

    static final short HASH384 = 48;
    static final short BLOCK384 = 128;      // SHA-384 block size

    private final MessageDigest md;
    private final MessageDigest md384;
    private final AESKey tmpKey256;         // hybrid (2.1) message keys
    private final Cipher ecb;
    private final AESKey tmpKey;            // CCM message keys
    final AESKey storageKey;                // record table key, derived once at LOCK
    private final ECPrivateKey priv;
    private final ECPublicKey pub;
    private final KeyAgreement kaX;         // ECDH, X coordinate only
    private final KeyAgreement kaXY;        // public key from scalar: scalar * G
    private final Signature ecdsa;

    // RAM work areas
    private final byte[] hk;                // 64: HMAC padded key; 32..: PRK during HKDF
    private final byte[] t;                 // 96: HKDF T(i), CCM blocks, DER scratch
    private final byte[] mac;               // 16: CBC-MAC state
    private final byte[] blk;               // 16: CBC-MAC pending block
    private final short[] st;               // [0] blk fill

    Kit() {
        md = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        md384 = MessageDigest.getInstance(MessageDigest.ALG_SHA_384, false);
        tmpKey256 = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_256, false);
        ecb = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        tmpKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_128, false);
        storageKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        // Persistent EC key objects, cleared after every use. On a card that offers
        // TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT use that instead to spare EEPROM writes.
        priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_256, false);
        pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
        P256.setCurve(priv);
        P256.setCurve(pub);
        kaX = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        // Open issue #19: needs Java Card 3.0.5 ALG_EC_SVDP_DH_PLAIN_XY or a vendor API on the chosen card.
        kaXY = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY, false);
        ecdsa = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        hk = JCSystem.makeTransientByteArray(BLOCK384, JCSystem.CLEAR_ON_RESET);
        t = JCSystem.makeTransientByteArray((short) 160, JCSystem.CLEAR_ON_RESET);
        mac = JCSystem.makeTransientByteArray((short) 16, JCSystem.CLEAR_ON_RESET);
        blk = JCSystem.makeTransientByteArray((short) 16, JCSystem.CLEAR_ON_RESET);
        st = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_RESET);
    }

    // ------------------------------------------------------------------ SHA-256
    short sha256(byte[] in, short off, short len, byte[] out, short outOff) {
        md.reset();
        return md.doFinal(in, off, len, out, outOff);
    }

    // ------------------------------------------------------------------ HMAC-SHA-256 (keys up to 64 bytes)
    void hmacInit(byte[] key, short off, short len) {
        Util.arrayFillNonAtomic(hk, (short) 0, BLOCK, (byte) 0);
        Util.arrayCopyNonAtomic(key, off, hk, (short) 0, len);
        md.reset();
        for (short i = 0; i < BLOCK; i++) hk[i] ^= (byte) 0x36;
        md.update(hk, (short) 0, BLOCK);
        for (short i = 0; i < BLOCK; i++) hk[i] ^= (byte) (0x36 ^ 0x5C);    // now K0 ^ opad
    }

    void hmacUpdate(byte[] in, short off, short len) {
        if (len > 0) md.update(in, off, len);
    }

    /** Writes the 32-byte MAC to out[outOff]. out may be the same buffer as earlier input. */
    void hmacFinal(byte[] out, short outOff) {
        md.doFinal(t, (short) 0, (short) 0, t, (short) 64);                // inner hash -> t[64..96]
        md.reset();
        md.update(hk, (short) 0, BLOCK);
        md.doFinal(t, (short) 64, HASH, out, outOff);
    }

    // ------------------------------------------------------------------ HKDF-SHA-256
    /**
     * out = HKDF(salt, ikm, info, len). salt null means 32 zero bytes. len up to 64.
     * info must not overlap out.
     */
    void hkdf(byte[] salt, short saltOff, short saltLen, byte[] ikm, short ikmOff, short ikmLen,
              byte[] info, short infoOff, short infoLen, byte[] out, short outOff, short len) {
        // Extract: PRK = HMAC(salt, ikm), kept in t[32..64]
        if (salt == null) {
            Util.arrayFillNonAtomic(t, (short) 32, HASH, (byte) 0);
            hmacInit(t, (short) 32, HASH);
        } else {
            hmacInit(salt, saltOff, saltLen);
        }
        hmacUpdate(ikm, ikmOff, ikmLen);
        hmacFinal(t, (short) 32);
        // Expand: T(i) = HMAC(PRK, T(i-1) || info || i), T(i) kept in t[0..32]
        short done = 0;
        byte i = 1;
        while (done < len) {
            hmacInit(t, (short) 32, HASH);
            if (i > 1) hmacUpdate(t, (short) 0, HASH);
            hmacUpdate(info, infoOff, infoLen);
            t[80] = i;
            hmacUpdate(t, (short) 80, (short) 1);
            hmacFinal(t, (short) 0);
            short n = (short) (len - done);
            if (n > HASH) n = HASH;
            Util.arrayCopyNonAtomic(t, (short) 0, out, (short) (outOff + done), n);
            done += n;
            i++;
        }
        Util.arrayFillNonAtomic(t, (short) 0, (short) 64, (byte) 0);
        Util.arrayFillNonAtomic(hk, (short) 0, BLOCK, (byte) 0);
    }

    // ------------------------------------------------------------------ HMAC-SHA-384 (keys up to 128 bytes)
    void hmac384Init(byte[] key, short off, short len) {
        Util.arrayFillNonAtomic(hk, (short) 0, BLOCK384, (byte) 0);
        Util.arrayCopyNonAtomic(key, off, hk, (short) 0, len);
        md384.reset();
        for (short i = 0; i < BLOCK384; i++) hk[i] ^= (byte) 0x36;
        md384.update(hk, (short) 0, BLOCK384);
        for (short i = 0; i < BLOCK384; i++) hk[i] ^= (byte) (0x36 ^ 0x5C);
    }

    void hmac384Update(byte[] in, short off, short len) {
        if (len > 0) md384.update(in, off, len);
    }

    /** Writes the 48-byte MAC to out[outOff]. Uses t[96..144]. */
    void hmac384Final(byte[] out, short outOff) {
        md384.doFinal(t, (short) 0, (short) 0, t, (short) 96);
        md384.reset();
        md384.update(hk, (short) 0, BLOCK384);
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
            t[150] = i;
            hmac384Update(t, (short) 150, (short) 1);
            hmac384Final(t, (short) 0);
            short n = (short) (len - done);
            if (n > HASH384) n = HASH384;
            Util.arrayCopyNonAtomic(t, (short) 0, out, (short) (outOff + done), n);
            done += n;
            i++;
        }
        Util.arrayFillNonAtomic(t, (short) 0, (short) 160, (byte) 0);
        Util.arrayFillNonAtomic(hk, (short) 0, BLOCK384, (byte) 0);
    }

    // ------------------------------------------------------------------ scalar from 40 bytes
    /**
     * out[0..32] = (x mod (n-1)) + 1, x = 40 big-endian bytes at in[inOff]. Bit-serial reduction:
     * 320 rounds of shift, compare and subtract on 33-byte numbers. Slow but simple; see open issue #18.
     * Uses t[0..66] as work space; in and out must not be t.
     */
    void scalarFrom40(byte[] in, short inOff, byte[] out, short outOff) {
        final short R = 0, M = 33;              // r at t[0..33], m = n-1 at t[33..66]
        Util.arrayFillNonAtomic(t, R, (short) 33, (byte) 0);
        t[M] = 0;
        Util.arrayCopyNonAtomic(P256.N, (short) 0, t, (short) (M + 1), (short) 32);
        t[(short) (M + 32)] -= 1;               // n ends in 0x51: no borrow
        for (short byteI = 0; byteI < 40; byteI++) {
            byte b = in[(short) (inOff + byteI)];
            for (short bit = 7; bit >= 0; bit--) {
                // r = (r << 1) | bit
                short carry = (short) ((short) (b >> bit) & 1);
                for (short k = 32; k >= 0; k--) {
                    short v = (short) ((short) ((short) (t[(short) (R + k)] & 0xFF) << 1) | carry);
                    t[(short) (R + k)] = (byte) v;
                    carry = (short) ((short) (v >> 8) & 1);
                }
                if (ucmp(t, R, t, M, (short) 33) >= 0) usub(t, R, t, M, (short) 33);
            }
        }
        // + 1
        short c = 1;
        for (short k = 32; k >= 0 && c != 0; k--) {
            short v = (short) ((short) (t[(short) (R + k)] & 0xFF) + c);
            t[(short) (R + k)] = (byte) v;
            c = (short) ((short) (v >> 8) & 1);
        }
        Util.arrayCopyNonAtomic(t, (short) (R + 1), out, outOff, (short) 32);
        Util.arrayFillNonAtomic(t, (short) 0, (short) 66, (byte) 0);
    }

    /** Unsigned big-endian compare. */
    static short ucmp(byte[] a, short aOff, byte[] b, short bOff, short len) {
        for (short i = 0; i < len; i++) {
            short x = (short) (a[(short) (aOff + i)] & 0xFF), y = (short) (b[(short) (bOff + i)] & 0xFF);
            if (x != y) return (short) (x < y ? -1 : 1);
        }
        return 0;
    }

    /** a -= b, unsigned big-endian, same length. */
    static void usub(byte[] a, short aOff, byte[] b, short bOff, short len) {
        short borrow = 0;
        for (short i = (short) (len - 1); i >= 0; i--) {
            short v = (short) ((short) ((short) (a[(short) (aOff + i)] & 0xFF) - (short) (b[(short) (bOff + i)] & 0xFF)) - borrow);
            borrow = (short) (v < 0 ? 1 : 0);
            a[(short) (aOff + i)] = (byte) v;
        }
    }

    // ------------------------------------------------------------------ EC
    /** out[0..65] = scalar * G, uncompressed. Returns 65. */
    short pubFromScalar(byte[] scalar, short sOff, byte[] out, short outOff) {
        priv.setS(scalar, sOff, (short) 32);
        kaXY.init(priv);
        short n = kaXY.generateSecret(P256.G, (short) 0, (short) 65, out, outOff);
        priv.clearKey();
        P256.setCurve(priv);
        if (n == 64) {                       // some implementations return X||Y without the 04 prefix
            Util.arrayCopyNonAtomic(out, outOff, out, (short) (outOff + 1), (short) 64);
            out[outOff] = 0x04;
            n = 65;
        }
        return n;
    }

    /** out[0..32] = X of scalar * peer. Returns 32. */
    short ecdhX(byte[] scalar, short sOff, byte[] peer, short pOff, byte[] out, short outOff) {
        priv.setS(scalar, sOff, (short) 32);
        kaX.init(priv);
        short n = kaX.generateSecret(peer, pOff, (short) 65, out, outOff);
        priv.clearKey();
        P256.setCurve(priv);
        return n;
    }

    void signInit(byte[] scalar, short sOff) {
        priv.setS(scalar, sOff, (short) 32);
        ecdsa.init(priv, Signature.MODE_SIGN);
    }

    void signUpdate(byte[] in, short off, short len) {
        if (len > 0) ecdsa.update(in, off, len);
    }

    /** Finishes the signature and writes raw r||s (64 bytes) at out[outOff]. */
    void signFinal(byte[] out, short outOff) {
        short n = ecdsa.sign(t, (short) 0, (short) 0, t, (short) 0);
        priv.clearKey();
        P256.setCurve(priv);
        derToRaw(t, (short) 0, n, out, outOff);
    }

    void verifyInit(byte[] pubKey, short off) {
        pub.setW(pubKey, off, (short) 65);
        ecdsa.init(pub, Signature.MODE_VERIFY);
    }

    void verifyUpdate(byte[] in, short off, short len) {
        if (len > 0) ecdsa.update(in, off, len);
    }

    boolean verifyFinal(byte[] raw, short rawOff) {
        short n = rawToDer(raw, rawOff, t, (short) 0);
        boolean ok;
        try {
            ok = ecdsa.verify(t, (short) 0, (short) 0, t, (short) 0, n);
        } catch (Exception e) {
            ok = false;
        }
        pub.clearKey();
        P256.setCurve(pub);
        return ok;
    }

    /** DER SEQUENCE{INTEGER r, INTEGER s} -> 64-byte r||s. */
    static void derToRaw(byte[] der, short off, short len, byte[] out, short outOff) {
        short p = (short) (off + 2);
        if ((der[(short) (off + 1)] & 0xFF) == 0x81) p++;
        for (short part = 0; part < 2; part++) {
            short l = (short) (der[(short) (p + 1)] & 0xFF);
            short v = (short) (p + 2);
            while (l > 32) { v++; l--; }                    // strip 00 sign bytes
            short dst = (short) (outOff + part * 32);
            Util.arrayFillNonAtomic(out, dst, (short) (32 - l), (byte) 0);
            Util.arrayCopyNonAtomic(der, v, out, (short) (dst + 32 - l), l);
            p = (short) (p + 2 + (der[(short) (p + 1)] & 0xFF));
        }
    }

    /** 64-byte r||s -> DER. Returns the DER length. out must not overlap raw. */
    static short rawToDer(byte[] raw, short rawOff, byte[] out, short outOff) {
        short p = (short) (outOff + 2);
        for (short part = 0; part < 2; part++) {
            short src = (short) (rawOff + part * 32);
            short skip = 0;
            while (skip < 31 && raw[(short) (src + skip)] == 0) skip++;
            short l = (short) (32 - skip);
            boolean pad = (raw[(short) (src + skip)] & 0x80) != 0;
            out[p++] = 0x02;
            out[p++] = (byte) (pad ? l + 1 : l);
            if (pad) out[p++] = 0;
            Util.arrayCopyNonAtomic(raw, (short) (src + skip), out, p, l);
            p += l;
        }
        out[outOff] = 0x30;
        out[(short) (outOff + 1)] = (byte) (p - outOff - 2);
        return (short) (p - outOff);
    }

    // ------------------------------------------------------------------ AES-CTR keystream for the record table
    /** 32 bytes of keystream for record index (counter blocks index and index+1) into out. */
    void tableKeystream(short index, byte[] out, short outOff) {
        ecb.init(storageKey, Cipher.MODE_ENCRYPT);
        for (short b = 0; b < 2; b++) {
            Util.arrayFillNonAtomic(t, (short) 0, (short) 16, (byte) 0);
            Util.setShort(t, (short) 14, (short) (index + b));
            ecb.doFinal(t, (short) 0, (short) 16, out, (short) (outOff + b * 16));
        }
    }

    // ------------------------------------------------------------------ AES-128-CCM decrypt (M = 8, L = 2)
    /**
     * Decrypts and verifies ct[ctOff..ctOff+ctLen] (ciphertext followed by the 8-byte tag) with key (16 bytes),
     * nonce (13 bytes) and aad. Plaintext (ctLen - 8 bytes) goes to out[outOff]. Returns the plaintext length,
     * or -1 if the tag is wrong (out is then zeroed).
     */
    /** kLen 16 (AES-128) or 32 (AES-256, hybrid 2.1). */
    short ccmOpen(byte[] key, short kOff, short kLen, byte[] nonce, short nOff, byte[] aad, short aadOff, short aadLen,
                  byte[] ct, short ctOff, short ctLen, byte[] out, short outOff) {
        short pLen = (short) (ctLen - 8);
        if (pLen < 0) return -1;
        AESKey k = kLen == 32 ? tmpKey256 : tmpKey;
        k.setKey(key, kOff);
        ecb.init(k, Cipher.MODE_ENCRYPT);
        // CTR: A_i = 01 || nonce || i(2); S_0 masks the tag, S_1.. the payload.
        for (short i = 0; i < pLen; i += 16) {
            ctrBlock(nonce, nOff, (short) ((short) (i / 16) + 1));
            short n = (short) (pLen - i);
            if (n > 16) n = 16;
            for (short j = 0; j < n; j++) {
                out[(short) (outOff + i + j)] = (byte) (ct[(short) (ctOff + i + j)] ^ t[(short) (16 + j)]);
            }
        }
        // CBC-MAC over B_0, encoded AAD, plaintext.
        Util.arrayFillNonAtomic(mac, (short) 0, (short) 16, (byte) 0);
        st[0] = 0;
        t[0] = 0x59;                                                // Adata, M' = 3, L' = 1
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
        short diff = 0;
        for (short j = 0; j < 8; j++) {
            diff |= (short) ((byte) ((byte) (mac[j] ^ t[(short) (16 + j)]) ^ ct[(short) (ctOff + pLen + j)]) & 0xFF);
        }
        k.clearKey();
        if (diff != 0) {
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
            blk[st[0]] = in[(short) (off + i)];
            st[0]++;
            if (st[0] == 16) macBlock();
        }
    }

    private void macPad() {
        if (st[0] == 0) return;
        Util.arrayFillNonAtomic(blk, st[0], (short) (16 - st[0]), (byte) 0);
        macBlock();
    }

    private void macBlock() {
        for (short j = 0; j < 16; j++) mac[j] ^= blk[j];
        ecb.doFinal(mac, (short) 0, (short) 16, mac, (short) 0);
        st[0] = 0;
    }
}
