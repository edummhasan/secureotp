package bd.secureotp.platform;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.Security;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform's master key in a real PKCS#11 token (SoftHSM2). Runs when SOFTHSM2_LIB points at libsofthsm2 and a
 * token labelled "sotp" with user PIN 1234 exists (the CI workflow sets this up); skipped otherwise.
 */
class Pkcs11HsmTest {
    static final char[] PIN = "1234".toCharArray();

    @Test
    void masterKeyStaysInSoftHsm2() throws Exception {
        String lib = System.getenv("SOFTHSM2_LIB");
        assumeTrue(lib != null && Files.exists(Path.of(lib)), "SOFTHSM2_LIB not set: SoftHSM2 test skipped");
        int slot = Integer.parseInt(System.getenv().getOrDefault("SOFTHSM2_SLOT_INDEX", "0"));
        String alias = "master-" + System.nanoTime();

        assertThrows(IllegalStateException.class, () -> new Pkcs11Hsm(lib, slot, PIN, alias), "a missing key is an error, never replaced in silence");
        Pkcs11Hsm.createMaster(lib, slot, PIN, alias);
        try {
            assertThrows(IllegalStateException.class, () -> Pkcs11Hsm.createMaster(lib, slot, PIN, alias), "never overwritten");
            Pkcs11Hsm hsm = new Pkcs11Hsm(lib, slot, PIN, alias), again = new Pkcs11Hsm(lib, slot, PIN, alias);

            byte[] simA = Hex.decode("0102030405060708"), simB = Hex.decode("0102030405060709");
            assertEquals(32, hsm.simPsk(simA).length);
            assertArrayEquals(hsm.simPsk(simA), again.simPsk(simA), "same key after a restart");
            assertFalse(Arrays.equals(hsm.simPsk(simA), hsm.simPsk(simB)));
            assertFalse(Arrays.equals(hsm.deriveKey("raft log"), hsm.deriveKey("other")));

            byte[] msg = "SOTP-CATALOG test".getBytes();
            byte[] sig = hsm.signWithRoot(msg);
            assertTrue(SotpCrypto.verify(again.rootPublicKey(), msg, sig));
            assertFalse(SotpCrypto.verify(again.rootPublicKey(), "other".getBytes(), sig));
        } finally {
            KeyStore ks = KeyStore.getInstance("PKCS11", Security.getProvider("SunPKCS11")
                    .configure("--name = SotpCleanup\nlibrary = " + lib + "\nslotListIndex = " + slot + "\n"));
            ks.load(null, PIN);
            ks.deleteEntry(alias);
        }
    }
}
