package bd.secureotp.cluster;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Self-signed ML-DSA certificates for tests (keytool makes them only from JDK 24). */
final class PqCertificates {
    static final char[] PASS = "labpass".toCharArray();

    private PqCertificates() {}

    static KeyStore selfSigned(String host, KeyPair pair) throws Exception {
        BouncyCastleProvider bc = new BouncyCastleProvider();
        X500Name name = new X500Name("CN=" + host);
        long now = System.currentTimeMillis();
        var cert = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now), new Date(now - 60_000), new Date(now + 86_400_000L), name, pair.getPublic())
                .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, host)))
                .build(new JcaContentSignerBuilder("ML-DSA-65").setProvider(bc).build(pair.getPrivate()));
        KeyStore ks = KeyStore.getInstance("PKCS12", bc);
        ks.load(null, null);
        ks.setKeyEntry("server", pair.getPrivate(), PASS, new Certificate[] {new JcaX509CertificateConverter().setProvider(bc).getCertificate(cert)});
        return ks;
    }
}
