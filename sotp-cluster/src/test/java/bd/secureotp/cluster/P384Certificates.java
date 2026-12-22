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

/** P-384 certificates for tests. */
public final class P384Certificates {
    public static final char[] PASS = "labpass".toCharArray();

    private P384Certificates() {}

    /** A cluster's certificate authority with P-384 keys. */
    public static final class Authority {
        private final BouncyCastleProvider bc = new BouncyCastleProvider();
        private final KeyPair pair;
        private final java.security.cert.X509Certificate cert;
        private int serial = 1;

        public Authority() throws Exception {
            pair = keys();
            cert = make("CN=Lab CA", pair, true);
        }

        private KeyPair keys() throws Exception {
            return pair();
        }

        private java.security.cert.X509Certificate make(String subject, KeyPair of, boolean ca, GeneralName... names) throws Exception {
            long now = System.currentTimeMillis();
            var b = new JcaX509v3CertificateBuilder(new X500Name("CN=Lab CA"), BigInteger.valueOf(serial++), new Date(now - 60_000),
                    new Date(now + 86_400_000L), new X500Name(subject), of.getPublic());
            b.addExtension(Extension.basicConstraints, true, new org.bouncycastle.asn1.x509.BasicConstraints(ca));
            if (names.length > 0) b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
            return new JcaX509CertificateConverter().setProvider(bc)
                    .getCertificate(b.build(new JcaContentSignerBuilder("SHA384withECDSA").setProvider(bc).build(pair.getPrivate())));
        }

        /** TLS for someone with a certificate of this authority for these URIs, who trusts this authority. */
        public javax.net.ssl.SSLContext tls(String... uris) throws Exception {
            GeneralName[] names = new GeneralName[uris.length + 1];
            names[0] = new GeneralName(GeneralName.dNSName, "localhost");
            for (int i = 0; i < uris.length; i++) names[i + 1] = new GeneralName(GeneralName.uniformResourceIdentifier, uris[i]);
            KeyPair p = keys();
            KeyStore ks = KeyStore.getInstance("PKCS12", bc);
            ks.load(null, null);
            ks.setKeyEntry("me", p.getPrivate(), PASS, new Certificate[] {make("CN=peer", p, false, names), cert});
            return Tls384.context(ks, PASS, trust());
        }

        public KeyStore trust() throws Exception {
            KeyStore t = KeyStore.getInstance("PKCS12", bc);
            t.load(null, null);
            t.setCertificateEntry("ca", cert);
            return t;
        }
    }

    static KeyPair pair() throws Exception {
        var g = java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp384r1"));
        return g.generateKeyPair();
    }

    static KeyStore selfSigned(String host, KeyPair pair) throws Exception {
        BouncyCastleProvider bc = new BouncyCastleProvider();
        X500Name name = new X500Name("CN=" + host);
        long now = System.currentTimeMillis();
        var cert = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now), new Date(now - 60_000), new Date(now + 86_400_000L), name, pair.getPublic())
                .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, host)))
                .build(new JcaContentSignerBuilder("SHA384withECDSA").setProvider(bc).build(pair.getPrivate()));
        KeyStore ks = KeyStore.getInstance("PKCS12", bc);
        ks.load(null, null);
        ks.setKeyEntry("server", pair.getPrivate(), PASS, new Certificate[] {new JcaX509CertificateConverter().setProvider(bc).getCertificate(cert)});
        return ks;
    }
}
