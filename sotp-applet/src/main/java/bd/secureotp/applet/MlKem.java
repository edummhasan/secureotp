/*
 * SecureOTP SIM applet: ML-KEM-768 encapsulation (FIPS 203), the only public-key operation on the card. It runs once
 * per bank setup. Java Card 3.0.5 Classic subset only (byte and short, no int).
 *
 * Multiplication mod 3329 uses logarithm tables (about 13 KB, built once at install), because the card has no 32-bit
 * numbers. Memory: two polynomials (1 KB) and the Keccak state in RAM; the three NTT-domain polynomials of the
 * one-time secret r (1.5 KB) in persistent memory, erased before encapsulate() returns.
 *
 * Checked byte for byte against BouncyCastle (MlKemTest). Before production: measure it on the chosen SIM, and have
 * the table look-ups reviewed for side channels. A SIM with the native javacardx.crypto.kem API should use that.
 */
package bd.secureotp.applet;

import javacard.framework.JCSystem;
import javacard.framework.Util;

final class MlKem {
    static final short EK_LEN = 1184, CT_LEN = 1088, SS_LEN = 32;
    private static final short Q = 3329, ORDER = 3328, N = 256, K = 3;
    private static final short G = 3;                    // generates the multiplicative group mod 3329
    private static final short INV128 = 3303;

    private final short[] exp = new short[ORDER];        // exp[i] = 3^i mod q
    private final short[] log = new short[Q];            // log[exp[i]] = i
    private final short[] zeta = new short[128];         // log of 17^bitrev7(i)
    private short log17;
    private final short[] rHat = new short[(short) (K * N)];   // one-time secret, erased after use

    private final short[] acc, tmp;                      // polynomials in RAM
    private final byte[] sc;                             // 0..32 K, 32..64 seed r, 64..96 H(ek), 96..256 packing
    private static final short S_R = 32, S_K = 0, S_H = 64, S_PACK = 96, PACK = 160;
    private final Keccak kc;

    MlKem() {
        kc = new Keccak();
        acc = JCSystem.makeTransientShortArray(N, JCSystem.CLEAR_ON_RESET);
        tmp = JCSystem.makeTransientShortArray(N, JCSystem.CLEAR_ON_RESET);
        sc = JCSystem.makeTransientByteArray((short) (S_PACK + PACK), JCSystem.CLEAR_ON_RESET);
        short x = 1;
        for (short i = 0; i < ORDER; i++) {
            exp[i] = x;
            log[x] = i;
            short twice = add(x, x);
            x = add(twice, x);                           // x * 3
        }
        log17 = log[17];
        for (short i = 0; i < 128; i++) {
            short e = 0;
            for (short b = 0; b < 7; b++) if ((short) ((short) (i >> b) & 1) != 0) e |= (short) (1 << (short) (6 - b));
            short l = 0;
            for (short j = 0; j < e; j++) l = addLog(l, log17);
            zeta[i] = l;
        }
    }

    // ------------------------------------------------------------------ arithmetic mod q (values 0..q-1)
    private static short add(short a, short b) {
        short s = (short) (a + b);
        return s >= Q ? (short) (s - Q) : s;
    }

    private static short sub(short a, short b) {
        short s = (short) (a - b);
        return s < 0 ? (short) (s + Q) : s;
    }

    private static short addLog(short a, short b) {
        short s = (short) (a + b);
        return s >= ORDER ? (short) (s - ORDER) : s;
    }

    /** 3^l * b. */
    private short mulLog(short l, short b) {
        return b == 0 ? 0 : exp[addLog(l, log[b])];
    }

    private short mul(short a, short b) {
        return a == 0 ? 0 : mulLog(log[a], b);
    }

    // ------------------------------------------------------------------ NTT
    private void ntt(short[] f) {
        short i = 1;
        for (short len = 128; len >= 2; len >>= 1) {
            for (short start = 0; start < N; start += (short) (len << 1)) {
                short z = zeta[i++];
                short end = (short) (start + len);
                for (short j = start; j < end; j++) {
                    short k = (short) (j + len);
                    short t = mulLog(z, f[k]);
                    f[k] = sub(f[j], t);
                    f[j] = add(f[j], t);
                }
            }
        }
    }

    private void invNtt(short[] f) {
        short i = 127;
        for (short len = 2; len <= 128; len <<= 1) {
            for (short start = 0; start < N; start += (short) (len << 1)) {
                short z = zeta[i--];
                short end = (short) (start + len);
                for (short j = start; j < end; j++) {
                    short k = (short) (j + len);
                    short t = f[j];
                    f[j] = add(t, f[k]);
                    f[k] = mulLog(z, sub(f[k], t));
                }
            }
        }
        short n = log[INV128];
        for (short j = 0; j < N; j++) f[j] = mulLog(n, f[j]);
    }

    /** acc[2i, 2i+1] += (a0 + a1 X)(r0 + r1 X) mod (X^2 - gamma_i), r = rHat at base. */
    private void mulAdd(short i, short a0, short a1, short base) {
        short p = (short) (i << 1);
        short r0 = rHat[(short) (base + p)], r1 = rHat[(short) ((short) (base + p) + 1)];
        short g = addLog(addLog(zeta[i], zeta[i]), log17);
        short c0 = add(mul(a0, r0), mulLog(g, mul(a1, r1)));
        short c1 = add(mul(a0, r1), mul(a1, r0));
        acc[p] = add(acc[p], c0);
        acc[(short) (p + 1)] = add(acc[(short) (p + 1)], c1);
    }

    // ------------------------------------------------------------------ sampling
    /** f = CBD(eta = 2) of SHAKE256(r || nonce). */
    private void noise(byte nonce, short[] f) {
        kc.init(Keccak.RATE_256);
        kc.absorb(sc, S_R, (short) 32);
        kc.absorb(nonce);
        kc.pad(Keccak.PAD_SHAKE);
        for (short i = 0; i < N; i += 2) {
            byte b = kc.squeeze();
            f[i] = cbd(b);
            f[(short) (i + 1)] = cbd((byte) (b >> 4));
        }
    }

    private static short cbd(byte b) {
        short plus = (short) ((short) (b & 1) + (short) ((short) (b >> 1) & 1));
        short minus = (short) ((short) ((short) (b >> 2) & 1) + (short) ((short) (b >> 3) & 1));
        return sub(plus, minus);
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
    /** round(x * 2^d / q) mod 2^d, by long division: no number exceeds 13 bits. */
    private static short compress(short x, short d) {
        short r = x, c = 0;
        for (short i = 0; i < d; i++) {
            r <<= 1;
            c <<= 1;
            if (r >= Q) {
                r -= Q;
                c |= 1;
            }
        }
        if (r >= 1665) c++;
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
        kc.squeeze(sc, S_H, (short) 32);
        // (K, r) = SHA3-512(m || H(ek))
        kc.init(Keccak.RATE_SHA3_512);
        kc.absorb(m, mOff, (short) 32);
        kc.absorb(sc, S_H, (short) 32);
        kc.pad(Keccak.PAD_SHA3);
        kc.squeeze(sc, S_K, (short) 64);
        for (short j = 0; j < K; j++) {
            noise((byte) j, tmp);
            ntt(tmp);
            short base = (short) (j * N);
            for (short i = 0; i < N; i++) rHat[(short) (base + i)] = tmp[i];
        }
        // u = invNTT(A^T r) + e1, 10 bits per coefficient
        for (short i = 0; i < K; i++) {
            clear(acc);
            for (short j = 0; j < K; j++) matrixMulAdd(ek, ekOff, i, j);
            invNtt(acc);
            noise((byte) (K + i), tmp);
            for (short k = 0; k < N; k++) acc[k] = add(acc[k], tmp[k]);
            pack10(ct, (short) (ctOff + (short) (i * 320)));
        }
        // v = invNTT(t r) + e2 + message, 4 bits per coefficient
        clear(acc);
        for (short j = 0; j < K; j++) {
            short row = (short) (ekOff + (short) (j * 384)), base = (short) (j * N);
            for (short i = 0; i < 128; i++) {
                short at = (short) (row + (short) (i * 3));
                mulAdd(i, coef0(ek, at), coef1(ek, at), base);
            }
        }
        invNtt(acc);
        noise((byte) 6, tmp);
        for (short k = 0; k < N; k++) {
            short bit = (short) ((short) (m[(short) (mOff + (short) (k >> 3))] >> (short) (k & 7)) & 1);
            acc[k] = add(add(acc[k], tmp[k]), bit == 0 ? (short) 0 : (short) 1665);
        }
        for (short k = 0; k < 128; k++) {
            sc[(short) (S_PACK + k)] = (byte) (compress(acc[(short) (k << 1)], (short) 4)
                    | (short) (compress(acc[(short) ((short) (k << 1) + 1)], (short) 4) << 4));
        }
        Util.arrayCopyNonAtomic(sc, S_PACK, ct, (short) (ctOff + 960), (short) 128);
        Util.arrayCopyNonAtomic(sc, S_K, ss, ssOff, SS_LEN);
        clear(acc);
        clear(tmp);
        for (short i = 0; i < (short) (K * N); i++) rHat[i] = 0;
        Util.arrayFillNonAtomic(sc, (short) 0, (short) sc.length, (byte) 0);
        kc.wipe();
        return true;
    }

    private static short coef0(byte[] b, short o) {
        return (short) ((short) (b[o] & 0xFF) | (short) ((short) (b[(short) (o + 1)] & 0x0F) << 8));
    }

    private static short coef1(byte[] b, short o) {
        return (short) ((short) ((short) (b[(short) (o + 1)] & 0xFF) >> 4) | (short) ((short) (b[(short) (o + 2)] & 0xFF) << 4));
    }

    /** acc, 10 bits per coefficient (320 bytes), written to ct in two blocks to spare the flash. */
    private void pack10(byte[] ct, short off) {
        short p = S_PACK;
        for (short k = 0; k < N; k += 4) {
            short c0 = compress(acc[k], (short) 10), c1 = compress(acc[(short) (k + 1)], (short) 10),
                    c2 = compress(acc[(short) (k + 2)], (short) 10), c3 = compress(acc[(short) (k + 3)], (short) 10);
            sc[p++] = (byte) c0;
            sc[p++] = (byte) ((short) (c0 >> 8) | (short) (c1 << 2));
            sc[p++] = (byte) ((short) (c1 >> 6) | (short) (c2 << 4));
            sc[p++] = (byte) ((short) (c2 >> 4) | (short) (c3 << 6));
            sc[p++] = (byte) (c3 >> 2);
            if (p == (short) (S_PACK + PACK)) {
                off = Util.arrayCopyNonAtomic(sc, S_PACK, ct, off, PACK);
                p = S_PACK;
            }
        }
    }

    private static void clear(short[] f) {
        for (short i = 0; i < f.length; i++) f[i] = 0;
    }
}
