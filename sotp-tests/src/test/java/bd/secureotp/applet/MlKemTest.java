package bd.secureotp.applet;

import static org.junit.jupiter.api.Assertions.*;

import java.security.MessageDigest;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.licel.jcardsim.base.Simulator;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;

/** The applet's own ML-KEM-768 and Keccak, written in 16-bit arithmetic, against BouncyCastle and the JDK. */
class MlKemTest {
    static MlKem kem;

    @BeforeAll
    static void build() {
        new Simulator();                   // JCSystem needs a card runtime
        kem = new MlKem(new byte[MlKem.POLY_LEN], new byte[MlKem.WORK_LEN + 9], (short) 9);
    }

    @Test
    void sameCiphertextAndSecretAsBouncyCastle() {
        byte[] ec = SotpCrypto.randomScalar();
        for (int i = 0; i < 20; i++) {
            SotpCrypto.KemKeyPair k = SotpCrypto.KemKeyPair.of(Hex.concat(SotpCrypto.sha384(new byte[] {(byte) i}), new byte[16], ec));
            byte[] ec2 = SotpCrypto.randomScalar(), m = SotpCrypto.sha256(new byte[] {1, (byte) i});
            byte[][] want = SotpCrypto.encapsulate(k.pub(), m, ec2);                   // ML-KEM first, P-256 after it
            byte[] ct = new byte[1088], ss = new byte[32];
            assertTrue(kem.encapsulate(k.pub(), (short) 0, m, (short) 0, ct, (short) 0, ss, (short) 0));
            assertArrayEquals(Hex.slice(want[1], 0, 1088), ct, "ciphertext " + i);
            assertArrayEquals(Hex.slice(want[0], 0, 32), ss, "secret " + i);
            assertArrayEquals(want[0], k.decapsulate(want[1]));
        }
    }

    @Test
    void aKeyWithACoefficientOutOfRangeIsRefused() {
        byte[] ek = SotpCrypto.KemKeyPair.generate().pub();
        ek[3] = (byte) 0xFF;
        ek[4] |= 0x0F;                     // coefficient 4095
        assertFalse(kem.encapsulate(ek, (short) 0, new byte[32], (short) 0, new byte[1088], (short) 0, new byte[32], (short) 0));
    }

    @Test
    void sha3MatchesTheJdk() throws Exception {
        Keccak k = new Keccak();
        for (int len : new int[] {0, 1, 71, 72, 135, 136, 137, 500}) {
            byte[] in = SotpCrypto.hkdf384(new byte[] {1}, new byte[0], 500, null);
            byte[] out = new byte[32];
            k.init(Keccak.RATE_256);
            k.absorb(in, (short) 0, (short) len);
            k.pad(Keccak.PAD_SHA3);
            k.squeeze(out, (short) 0, (short) 32);
            assertArrayEquals(MessageDigest.getInstance("SHA3-256").digest(Hex.slice(in, 0, len)), out, "length " + len);
        }
    }
}
