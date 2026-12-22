/*
 * SecureOTP SIM applet: ML-KEM-768 encapsulation (FIPS 203), the only public-key operation on the card. It runs once
 * per bank setup. Java Card 3.0.5 Classic subset only (byte and short, no int).
 *
 * No secret value ever chooses a branch or an array index, so the time taken and the addresses touched are the same for every
 * secret (MlKemLeakTest checks this on the compiled code). The card has no 32-bit numbers, so a product mod
 * 3329 is built from byte products and reduced with 3329 = 13 * 256 + 1. What this does not cover is what the
 * chip's power use says about the numbers themselves: a laboratory must measure that on the chosen SIM.
 *
 * Memory: the Keccak state (260 bytes) is its only RAM of its own. One polynomial (512 bytes) and 224 bytes of work are lent by the
 * applet, which does not need them during a setup; a polynomial is kept as bytes for that. The three NTT-domain polynomials of the
 * one-time secret r (1.5 KB) are in persistent memory, erased before encapsulate() returns.
 *
 * Checked byte for byte against BouncyCastle (MlKemTest). A SIM with the native javacardx.crypto.kem API should use that.
 */
package bd.secureotp.applet;

import javacard.framework.Util;

final class MlKem {
    static final short EK_LEN = 1184, CT_LEN = 1088, SS_LEN = 32;
    private static final short Q = 3329, N = 256, K = 3;
    /** mul() multiplies by 13^3 as well. These constants carry the inverse, so that it cancels. */
    private static final short NORM = 304;      // 13^-3; 13^-6 / 128 for the end of the inverse transform
    /** 17^bitrev7(i) * 13^-3 mod q. */
    private static final short[] ZETA = {
            944, 966, -1308, -1141, 627, -1171, -234, 1552, 499, 560, -903, 14, 74, 1444, 1167, 369,
            -212, -358, -1004, -1507, -832, -400, 645, -10, 1228, -690, -968, 815, -1399, 1312, -784, -633,
            -162, -462, 1494, -178, 1437, 1139, -1046, -887, 1064, -1281, -1305, 717, 1412, 1191, 1034, 113,
            -1346, -263, -533, 576, -760, 915, -19, 439, -1311, 330, -116, -824, -1502, -338, -204, 158,
            -597, -223, 1067, 577, 672, 67, -649, -248, -1504, -467, 1294, 238, 1258, 1245, -135, -385,
            -275, 572, -423, 1013, -828, -142, 978, -170, 902, 1586, 189, 539, -480, -999, -12, -774,
            575, -1196, -1234, 303, 1126, -611, -1137, 1566, 1443, 1526, 1118, -1127, 701, 273, 933, -1408,
            421, -1142, 926, -195, 396, -1090, -323, 805, 1016, -1048, 1357, -692, 1098, 912, -139, -643};

    private final short[] rHat = new short[(short) (K * N)];   // one-time secret, erased after use

    /** RAM lent by the caller: the polynomial at acc[0..512], two bytes a coefficient, and the work area at sc[so..+224]. */
    static final short POLY_LEN = 512, WORK_LEN = 224;
    private final byte[] acc, sc;
    private final short so;                              // K(32) || seed r(32) || H(ek)(32) || packing(128)
    private static final short S_R = 32, S_K = 0, S_H = 64, S_PACK = 96, PACK = 80;
    private final Keccak kc;

    MlKem(byte[] poly, byte[] work, short workOff) {
        kc = new Keccak();
        acc = poly;
        sc = work;
        so = workOff;
    }

    private short get(short i) {
        short p = (short) (i << 1);
        return (short) ((short) (acc[p] << 8) | (short) (acc[(short) (p + 1)] & 0xFF));
    }

    private void set(short i, short x) {
        short p = (short) (i << 1);
        acc[p] = (byte) (x >> 8);
        acc[(short) (p + 1)] = (byte) x;
    }

    // ------------------------------------------------------------------ arithmetic mod q, without branches
    /**
     * a * b * 13^3 mod q, between -1756 and 1756, for |a| up to 21,248 and |b| up to 3,328. 256 * 13 = -1 mod q, so multiplying
     * by 13 folds a high byte into the low one; three folds bring 28 bits down to 12.
     */
    static short mul(short a, short b) {
        short al = (short) (a & 0xFF), ah = (short) (a >> 8), bl = (short) (b & 0xFF), bh = (short) (b >> 8);
        short p = (short) (al * bl);                                  // unsigned 16 bits
        short c0 = (byte) p;                                          // product = c0 + 256 m + 65536 h
        short m = (short) ((short) ((short) ((short) (p - c0) >> 8) & 0xFF) + (short) ((short) (ah * bl) + (short) (al * bh)));
        short m0 = (byte) m;
        short r = (short) ((short) ((short) (169 * c0) - (short) (13 * m0))
                + (short) ((short) ((short) (m - m0) >> 8) + (short) (ah * bh)));     // * 13^2
        short r0 = (byte) r;
        return (short) ((short) (13 * r0) - (short) ((short) (r - r0) >> 8));          // * 13^3
    }

    /** The same value mod q, closer to 0: |x| up to 32,000 comes back below 2048 + 767 * (|x| / 4096 + 1). */
    private static short tame(short x) {
        return (short) (x - (short) ((short) ((short) (x + 2048) >> 12) * Q));
    }

    /** x in -q..q-1 to 0..q-1. */
    private static short positive(short x) {
        return (short) (x + (short) ((short) (x >> 15) & Q));
    }

    /** |x| up to 3 q to 0..q-1. */
    private static short canonical(short x) {
        x = positive(x);
        x = positive(x);
        x = positive(x);
        x = positive((short) (x - Q));
        x = positive((short) (x - Q));
        return positive((short) (x - Q));
    }

    // ------------------------------------------------------------------ NTT
    /** Input up to 2 in size, output up to 2 + 7 * 1756: no sum overflows, so nothing is reduced on the way. */
    private void ntt() {
        short i = 1;
        for (short len = 128; len >= 2; len >>= 1) {
            for (short start = 0; start < N; start += (short) (len << 1)) {
                short z = ZETA[i++];
                short end = (short) (start + len);
                for (short j = start; j < end; j++) {
                    short k = (short) (j + len);
                    short t = mul(get(k), z), u = get(j);
                    set(k, (short) (u - t));
                    set(j, (short) (u + t));
                }
            }
        }
    }

    /** Input up to 10,536 in size (three mulAdd), output between -1756 and 1756. Also divides out the 13^3 of mulAdd. */
    private void invNtt() {
        short i = 127;
        for (short len = 2; len <= 128; len <<= 1) {
            for (short start = 0; start < N; start += (short) (len << 1)) {
                short z = ZETA[i--];
                short end = (short) (start + len);
                for (short j = start; j < end; j++) {
                    short k = (short) (j + len);
                    short t = get(j), u = get(k);
                    set(j, tame((short) (t + u)));
                    set(k, mul((short) (u - t), z));
                }
            }
        }
        for (short j = 0; j < N; j++) set(j, mul(get(j), NORM));
    }

    /** acc[2i, 2i+1] += (a0 + a1 X)(r0 + r1 X) * 13^3 mod (X^2 - gamma_i), r = rHat at base. */
    private void mulAdd(short i, short a0, short a1, short base) {
        short p = (short) (i << 1);
        short r0 = rHat[(short) (base + p)], r1 = rHat[(short) ((short) (base + p) + 1)];
        short g = ZETA[(short) (64 + (short) (i >> 1))];
        if ((short) (i & 1) != 0) g = (short) (-g);                   // i is a public position
        set(p, (short) (get(p) + (short) (mul(r0, a0) + mul(mul(r1, a1), g))));
        p++;
        set(p, (short) (get(p) + (short) (mul(r1, a0) + mul(r0, a1))));
    }

    // ------------------------------------------------------------------ sampling
    /** acc += CBD(eta = 2) of SHAKE256(r || nonce). */
    private void addNoise(byte nonce) {
        kc.init(Keccak.RATE_256);
        kc.absorb(sc, (short) (so + S_R), (short) 32);
        kc.absorb(nonce);
        kc.pad(Keccak.PAD_SHAKE);
        for (short i = 0; i < N; i += 2) {
            byte b = kc.squeeze();
            set(i, (short) (get(i) + cbd(b)));
            short k = (short) (i + 1);
            set(k, (short) (get(k) + cbd((byte) (b >> 4))));
        }
    }

    private static short cbd(byte b) {
        short plus = (short) ((short) (b & 1) + (short) ((short) (b >> 1) & 1));
        short minus = (short) ((short) ((short) (b >> 2) & 1) + (short) ((short) (b >> 3) & 1));
        return (short) (plus - minus);
    }

    /** acc += A^T[i][j] * rHat[j], sampling the matrix entry from SHAKE128(rho || i || j) as it goes. */
    private void matrixMulAdd(byte[] ek, short ekOff, short i, short j) {
        kc.init(Keccak.RATE_SHAKE128);
        kc.absorb(ek, (short) (ekOff + 1152), (short) 32);
        kc.absorb((byte) i);
        kc.absorb((byte) j);
        kc.pad(Keccak.PAD_SHAKE);
        short base = (short) (j * N), got = 0, first = 0;
        while (got < N) {
            short b0 = (short) (kc.squeeze() & 0xFF), b1 = (short) (kc.squeeze() & 0xFF), b2 = (short) (kc.squeeze() & 0xFF);
            short d = (short) (b0 | (short) ((short) (b1 & 0x0F) << 8));
            for (short half = 0; half < 2 && got < N; half++) {
                if (d < Q) {
                    if ((short) (got & 1) == 0) first = d;
                    else mulAdd((short) (got >> 1), first, d, base);
                    got++;
                }
                d = (short) ((short) (b1 >> 4) | (short) (b2 << 4));
            }
        }
    }

    // ------------------------------------------------------------------ compression
    /** round(x * 2^d / q) mod 2^d for x in 0..q-1, by long division without branches. */
    private static short compress(short x, short d) {
        short r = x, c = 0;
        for (short i = 0; i < d; i++) {
            r = (short) ((short) (r << 1) - Q);
            short below = (short) (r >> 15);                          // -1 if q did not fit, else 0
            r = (short) (r + (short) (below & Q));
            c = (short) ((short) ((short) (c << 1) + 1) + below);
        }
        c = (short) ((short) (c + 1) + (short) ((short) (r - 1665) >> 15));
        return (short) (c & (short) ((short) (1 << d) - 1));
    }

    // ------------------------------------------------------------------ encapsulation
    /**
     * Encapsulates to ek[ekOff..+1184] with the 32 random bytes m: ct (1,088 bytes) and ss (32 bytes).
     * Returns false if ek is not a valid key. Takes seconds on a SIM.
     */
    boolean encapsulate(byte[] ek, short ekOff, byte[] m, short mOff, byte[] ct, short ctOff, byte[] ss, short ssOff) {
        // every coefficient of t must be below q
        for (short i = 0; i < 1152; i += 3) {
            if (coef0(ek, (short) (ekOff + i)) >= Q || coef1(ek, (short) (ekOff + i)) >= Q) return false;
        }
        kc.init(Keccak.RATE_256);
        kc.absorb(ek, ekOff, EK_LEN);
        kc.pad(Keccak.PAD_SHA3);
        kc.squeeze(sc, (short) (so + S_H), (short) 32);
        // (K, r) = SHA3-512(m || H(ek))
        kc.init(Keccak.RATE_SHA3_512);
        kc.absorb(m, mOff, (short) 32);
        kc.absorb(sc, (short) (so + S_H), (short) 32);
        kc.pad(Keccak.PAD_SHA3);
        kc.squeeze(sc, (short) (so + S_K), (short) 64);
        for (short j = 0; j < K; j++) {
            clear();
            addNoise((byte) j);
            ntt();
            short base = (short) (j * N);
            for (short i = 0; i < N; i++) rHat[(short) (base + i)] = get(i);
        }
        // u = invNTT(A^T r) + e1, 10 bits per coefficient
        for (short i = 0; i < K; i++) {
            clear();
            for (short j = 0; j < K; j++) matrixMulAdd(ek, ekOff, i, j);
            invNtt();
            addNoise((byte) (K + i));
            for (short k = 0; k < N; k++) set(k, canonical(get(k)));
            pack10(ct, (short) (ctOff + (short) (i * 320)));
        }
        // v = invNTT(t r) + e2 + message, 4 bits per coefficient
        clear();
        for (short j = 0; j < K; j++) {
            short row = (short) (ekOff + (short) (j * 384)), base = (short) (j * N);
            for (short i = 0; i < 128; i++) {
                short at = (short) (row + (short) (i * 3));
                mulAdd(i, coef0(ek, at), coef1(ek, at), base);
            }
        }
        invNtt();
        addNoise((byte) 6);
        for (short k = 0; k < N; k++) {
            short bit = (short) ((short) (m[(short) (mOff + (short) (k >> 3))] >> (short) (k & 7)) & 1);
            set(k, canonical((short) (get(k) + (short) ((short) (-bit) & 1665))));
        }
        for (short k = 0; k < 128; k++) {
            sc[(short) ((short) (so + S_PACK) + k)] = (byte) (compress(get((short) (k << 1)), (short) 4)
                    | (short) (compress(get((short) ((short) (k << 1) + 1)), (short) 4) << 4));
        }
        Util.arrayCopyNonAtomic(sc, (short) (so + S_PACK), ct, (short) (ctOff + 960), (short) 128);
        Util.arrayCopyNonAtomic(sc, (short) (so + S_K), ss, ssOff, SS_LEN);
        clear();
        for (short i = 0; i < (short) (K * N); i++) rHat[i] = 0;
        Util.arrayFillNonAtomic(sc, so, WORK_LEN, (byte) 0);
        kc.wipe();
        return true;
    }

    private static short coef0(byte[] b, short o) {
        return (short) ((short) (b[o] & 0xFF) | (short) ((short) (b[(short) (o + 1)] & 0x0F) << 8));
    }

    private static short coef1(byte[] b, short o) {
        return (short) ((short) ((short) (b[(short) (o + 1)] & 0xFF) >> 4) | (short) ((short) (b[(short) (o + 2)] & 0xFF) << 4));
    }

    /** acc, 10 bits per coefficient (320 bytes), written to ct in four blocks to spare the flash. */
    private void pack10(byte[] ct, short off) {
        short p = (short) (so + S_PACK), end = (short) (p + PACK);
        for (short k = 0; k < N; k += 4) {
            short c0 = compress(get(k), (short) 10), c1 = compress(get((short) (k + 1)), (short) 10),
                    c2 = compress(get((short) (k + 2)), (short) 10), c3 = compress(get((short) (k + 3)), (short) 10);
            sc[p++] = (byte) c0;
            sc[p++] = (byte) ((short) (c0 >> 8) | (short) (c1 << 2));
            sc[p++] = (byte) ((short) (c1 >> 6) | (short) (c2 << 4));
            sc[p++] = (byte) ((short) (c2 >> 4) | (short) (c3 << 6));
            sc[p++] = (byte) (c3 >> 2);
            if (p == end) {
                p = (short) (so + S_PACK);
                off = Util.arrayCopyNonAtomic(sc, p, ct, off, PACK);
            }
        }
    }

    private void clear() {
        Util.arrayFillNonAtomic(acc, (short) 0, POLY_LEN, (byte) 0);
    }
}
