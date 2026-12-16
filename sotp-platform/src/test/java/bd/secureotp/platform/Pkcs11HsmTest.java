package bd.secureotp.platform;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform root key in a real PKCS#11 token (SoftHSM2). Runs when SOFTHSM2_LIB points at libsofthsm2 and a
 * token labelled "sotp" with user PIN 1234 exists (the CI workflow sets this up); skipped otherwise.
 * Creates the root key inside the token, then checks Pkcs11Hsm signs catalogs the applet's check accepts.
 */
class Pkcs11HsmTest {
    static final String PIN = "1234";

    @Test
    void rootKeyInSoftHsm2SignsVerifiableCatalogs() throws Exception {
        String lib = System.getenv("SOFTHSM2_LIB");
        assumeTrue(lib != null && Files.exists(Path.of(lib)), "SOFTHSM2_LIB not set: SoftHSM2 test skipped");
        int slot = Integer.parseInt(System.getenv().getOrDefault("SOFTHSM2_SLOT_INDEX", "0"));

        Path cfg = Files.createTempFile("sotp-test", ".cfg");
        Files.writeString(cfg, "name = SotpTest\nlibrary = " + lib + "\nslotListIndex = " + slot + "\n");
        Provider p = Security.getProvider("SunPKCS11").configure(cfg.toString());
        KeyStore ks = KeyStore.getInstance("PKCS11", p);
        ks.load(null, PIN.toCharArray());
        String alias = "root-" + System.nanoTime();
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", p);
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
                new X500Name("CN=SecureOTP lab root"), BigInteger.ONE, new Date(), new Date(System.currentTimeMillis() + 86_400_000L),
                new X500Name("CN=SecureOTP lab root"), kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(p).build(kp.getPrivate())));
        ks.setKeyEntry(alias, kp.getPrivate(), null, new Certificate[] {cert});   // stored as token objects

        Pkcs11Hsm hsm = new Pkcs11Hsm(lib, slot, PIN, alias);
        byte[] pub = hsm.rootPublicKey();
        assertEquals(65, pub.length);
        byte[] msg = "SOTP-CATALOG test".getBytes();
        for (int i = 0; i < 20; i++) {                       // DER lengths vary; raw r||s must always verify
            assertTrue(SotpCrypto.verify(pub, msg, hsm.signWithRoot(msg)));
        }
        assertFalse(SotpCrypto.verify(pub, "other".getBytes(), hsm.signWithRoot(msg)));

        // Hybrid 2.1: the PSK master lives in the token; per-SIM keys are stable, distinct and 32 bytes.
        byte[] simA = bd.secureotp.protocol.Hex.decode("0102030405060708"), simB = bd.secureotp.protocol.Hex.decode("0102030405060709");
        byte[] pskA = hsm.simPsk(simA);
        assertEquals(32, pskA.length);
        assertArrayEquals(pskA, hsm.simPsk(simA));
        assertArrayEquals(pskA, new Pkcs11Hsm(lib, slot, PIN, alias).simPsk(simA), "same key after a restart");
        assertFalse(java.util.Arrays.equals(pskA, hsm.simPsk(simB)));
        ks.load(null, PIN.toCharArray());
        ks.deleteEntry(alias + "-psk");
        ks.deleteEntry(alias);
    }
}
