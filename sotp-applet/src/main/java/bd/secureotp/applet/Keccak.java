/*
 * SecureOTP SIM applet: Keccak-f[1600] with the SHA3-256, SHA3-512, SHAKE128 and SHAKE256 modes ML-KEM needs.
 * Java Card 3.0.5 Classic subset only (byte and short, no int). A 64-bit lane is four shorts, least significant first.
 * A card with native SHA-3 (MessageDigest.ALG_SHA3_256, Java Card 3.0.5) can replace the two hashes; no 3.0.5 card
 * offers SHAKE, so the sponge stays.
 */
package bd.secureotp.applet;

import javacard.framework.JCSystem;

final class Keccak {
    static final short RATE_SHAKE128 = 168, RATE_256 = 136, RATE_SHA3_512 = 72;
    static final byte PAD_SHA3 = 0x06, PAD_SHAKE = 0x1F;

    private static final short LANES = 100;          // 25 lanes of 4 shorts
    private static final byte[] ROT = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    private static final byte[] PI = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
    /** Round constants: words 0, 1 and 3 of each lane (word 2 is always 0). */
    private static final short[] RC = {
            (short) 0x0001, 0, 0, (short) 0x8082, 0, 0, (short) 0x808A, 0, (short) 0x8000, (short) 0x8000, (short) 0x8000, (short) 0x8000,
            (short) 0x808B, 0, 0, (short) 0x0001, (short) 0x8000, 0, (short) 0x8081, (short) 0x8000, (short) 0x8000, (short) 0x8009, 0, (short) 0x8000,
            (short) 0x008A, 0, 0, (short) 0x0088, 0, 0, (short) 0x8009, (short) 0x8000, 0, (short) 0x000A, (short) 0x8000, 0,
            (short) 0x808B, (short) 0x8000, 0, (short) 0x008B, 0, (short) 0x8000, (short) 0x8089, 0, (short) 0x8000, (short) 0x8003, 0, (short) 0x8000,
            (short) 0x8002, 0, (short) 0x8000, (short) 0x0080, 0, (short) 0x8000, (short) 0x800A, 0, 0, (short) 0x000A, (short) 0x8000, (short) 0x8000,
            (short) 0x8081, (short) 0x8000, (short) 0x8000, (short) 0x8080, 0, (short) 0x8000, (short) 0x0001, (short) 0x8000, 0, (short) 0x8008, (short) 0x8000, (short) 0x8000};

    private final short[] a;          // state
    private final short[] c;          // 0..20 column parity, 20..24 and 24..28 lanes in flight
    private final short[] p;                // [0] rate, [1] position in the block

    Keccak() {
        a = JCSystem.makeTransientShortArray(LANES, JCSystem.CLEAR_ON_RESET);
        c = JCSystem.makeTransientShortArray((short) 28, JCSystem.CLEAR_ON_RESET);
        p = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_RESET);
    }

    void init(short rate) {
        for (short i = 0; i < LANES; i++) a[i] = 0;
        p[0] = rate;
        p[1] = 0;
    }

    private void xorByte(short pos, byte b) {
        short i = (short) (pos >> 1);
        if ((short) (pos & 1) == 0) a[i] ^= (short) (b & 0xFF);
        else a[i] ^= (short) ((short) (b & 0xFF) << 8);
    }

    void absorb(byte[] in, short off, short len) {
        for (short i = 0; i < len; i++) absorb(in[(short) (off + i)]);
    }

    void absorb(byte b) {
        xorByte(p[1], b);
        p[1]++;
        if (p[1] == p[0]) {
            permute();
            p[1] = 0;
        }
    }

    /** Ends the input; squeeze() may follow. */
    void pad(byte suffix) {
        xorByte(p[1], suffix);
        xorByte((short) (p[0] - 1), (byte) 0x80);
        permute();
        p[1] = 0;
    }

    /** The next output byte. */
    byte squeeze() {
        if (p[1] == p[0]) {
            permute();
            p[1] = 0;
        }
        short w = a[(short) (p[1] >> 1)];
        byte b = (byte) ((short) (p[1] & 1) == 0 ? w : (short) (w >> 8));
        p[1]++;
        return b;
    }

    void squeeze(byte[] out, short off, short len) {
        for (short i = 0; i < len; i++) out[(short) (off + i)] = squeeze();
    }

    /** Clears the state: it holds secrets after hashing them. */
    void wipe() {
        init((short) 0);
        for (short i = 0; i < 28; i++) c[i] = 0;
    }

    /** dst[d..d+4] = src[s..s+4] rotated left by n (0..63) bits. dst and src areas must differ. */
    private static void rotl(short[] src, short s, short[] dst, short d, short n) {
        short words = (short) (n >> 4), bits = (short) (n & 15), back = (short) (16 - bits);
        short mask = (short) ((short) (1 << bits) - 1);
        for (short k = 0; k < 4; k++) {
            short hi = src[(short) (s + (short) ((short) (k - words) & 3))];
            if (bits != 0) {
                short lo = src[(short) (s + (short) ((short) ((short) (k - words) - 1) & 3))];
                hi = (short) ((short) (hi << bits) | (short) ((short) (lo >> back) & mask));
            }
            dst[(short) (d + k)] = hi;
        }
    }

    private void permute() {
        for (short round = 0; round < 24; round++) {
            // theta
            for (short x = 0; x < 20; x++) {
                c[x] = (short) ((short) ((short) ((short) (a[x] ^ a[(short) (x + 20)]) ^ a[(short) (x + 40)]) ^ a[(short) (x + 60)]) ^ a[(short) (x + 80)]);
            }
            for (short x = 0; x < 5; x++) {
                rotl(c, (short) ((short) ((short) (x + 1) % 5) << 2), c, (short) 20, (short) 1);
                short left = (short) ((short) ((short) (x + 4) % 5) << 2);
                for (short k = 0; k < 4; k++) {
                    short d = (short) (c[(short) (20 + k)] ^ c[(short) (left + k)]);
                    for (short y = (short) ((short) (x << 2) + k); y < LANES; y += 20) a[y] ^= d;
                }
            }
            // rho and pi
            for (short k = 0; k < 4; k++) c[(short) (20 + k)] = a[(short) (4 + k)];
            for (short i = 0; i < 24; i++) {
                short j = (short) (PI[i] << 2);
                for (short k = 0; k < 4; k++) c[(short) (24 + k)] = a[(short) (j + k)];
                rotl(c, (short) 20, a, j, ROT[i]);
                for (short k = 0; k < 4; k++) c[(short) (20 + k)] = c[(short) (24 + k)];
            }
            // chi
            for (short y = 0; y < LANES; y += 20) {
                for (short k = 0; k < 4; k++) {
                    short a0 = a[(short) (y + k)], a1 = a[(short) ((short) (y + 4) + k)], a2 = a[(short) ((short) (y + 8) + k)],
                            a3 = a[(short) ((short) (y + 12) + k)], a4 = a[(short) ((short) (y + 16) + k)];
                    a[(short) (y + k)] = (short) (a0 ^ (short) ((short) (~a1) & a2));
                    a[(short) ((short) (y + 4) + k)] = (short) (a1 ^ (short) ((short) (~a2) & a3));
                    a[(short) ((short) (y + 8) + k)] = (short) (a2 ^ (short) ((short) (~a3) & a4));
                    a[(short) ((short) (y + 12) + k)] = (short) (a3 ^ (short) ((short) (~a4) & a0));
                    a[(short) ((short) (y + 16) + k)] = (short) (a4 ^ (short) ((short) (~a0) & a1));
                }
            }
            // iota
            short r = (short) (round * 3);
            a[0] ^= RC[r];
            a[1] ^= RC[(short) (r + 1)];
            a[3] ^= RC[(short) (r + 2)];
        }
    }
}
