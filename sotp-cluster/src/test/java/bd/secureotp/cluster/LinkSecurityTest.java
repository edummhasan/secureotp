package bd.secureotp.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsServer;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.SoftHsm;
import bd.secureotp.protocol.SotpCrypto;

/** The links between servers: post-quantum TLS or nothing, and signed events. */
class LinkSecurityTest {
    private static final char[] PASS = "labpass".toCharArray();
    @TempDir
    static Path dir;
    static KeyStore store;
    static KeyStore cas;

    @BeforeAll
    static void certificate() throws Exception {
        Path ks = dir.resolve("api.p12");
        Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "api", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=localhost",
                "-ext", "san=dns:localhost,ip:127.0.0.1", "-validity", "2", "-storetype", "PKCS12", "-keystore", ks.toString(),
                "-storepass", new String(PASS)).redirectErrorStream(true).start();
        p.getInputStream().readAllBytes();
        assertEquals(0, p.waitFor());
        store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(ks)) {
            store.load(in, PASS);
        }
        cas = KeyStore.getInstance("PKCS12");
        cas.load(null, null);
        cas.setCertificateEntry("api", store.getCertificate("api"));
    }

    private static HttpsServer server(AtomicReference<String[]> got) throws Exception {
        HttpsServer s = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        s.setHttpsConfigurator(PqTls.server(PqTls.context(store, PASS, null)));
        s.createContext("/", ex -> {
            var h = ex.getRequestHeaders();
            got.set(new String[] {h.getFirst("Idempotency-Key"), h.getFirst(WebhookSignature.HEADER), new String(ex.getRequestBody().readAllBytes(), "UTF-8")});
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        s.start();
        return s;
    }

    @Test
    void onlyPostQuantumTlsIsAccepted() throws Exception {
        AtomicReference<String[]> got = new AtomicReference<>();
        HttpsServer s = server(got);
        try {
            URI uri = URI.create("https://localhost:" + s.getAddress().getPort() + "/");
            HttpRequest rq = HttpRequest.newBuilder(uri).build();
            assertEquals(200, PqTls.httpClient(cas).send(rq, HttpResponse.BodyHandlers.discarding()).statusCode());

            // The same client with the JDK's own TLS, limited to a key exchange a quantum computer breaks: refused.
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(cas);
            SSLContext classical = SSLContext.getInstance("TLSv1.3");
            classical.init(null, tmf.getTrustManagers(), null);
            HttpClient old = HttpClient.newBuilder().sslContext(classical).build();
            if (Runtime.version().feature() < 27) {              // from 27 the JDK offers ML-KEM itself
                assertThrows(java.io.IOException.class, () -> old.send(rq, HttpResponse.BodyHandlers.discarding()));
            }
            // The other way round: our client does not fall back for a server that has only the classical exchange.
            javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory.getInstance("SunX509");
            kmf.init(store, PASS);
            SSLContext classicalServer = SSLContext.getInstance("TLSv1.3");
            classicalServer.init(kmf.getKeyManagers(), null, null);
            HttpsServer c = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            c.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(classicalServer));
            c.start();
            try {
                if (Runtime.version().feature() < 27) {
                    HttpRequest toClassical = HttpRequest.newBuilder(URI.create("https://localhost:" + c.getAddress().getPort() + "/")).build();
                    assertThrows(java.io.IOException.class, () -> PqTls.httpClient(cas).send(toClassical, HttpResponse.BodyHandlers.discarding()));
                }
            } finally {
                c.stop(0);
            }
            // And a server nobody vouches for is refused.
            assertThrows(java.io.IOException.class, () -> PqTls.httpClient(null).send(rq, HttpResponse.BodyHandlers.discarding()));
        } finally {
            s.stop(0);
        }
    }

    @Test
    void certificatesCanBePostQuantumToo() throws Exception {
        var gen = java.security.KeyPairGenerator.getInstance("ML-DSA-65", new org.bouncycastle.jce.provider.BouncyCastleProvider());
        var pair = gen.generateKeyPair();
        KeyStore ks = PqCertificates.selfSigned("localhost", pair);
        HttpsServer s = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        s.setHttpsConfigurator(PqTls.server(PqTls.context(ks, PqCertificates.PASS, null)));
        s.createContext("/", ex -> {
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        s.start();
        try {
            KeyStore trust = KeyStore.getInstance("PKCS12", new org.bouncycastle.jce.provider.BouncyCastleProvider());
            trust.load(null, null);
            trust.setCertificateEntry("api", ks.getCertificate("server"));
            HttpRequest rq = HttpRequest.newBuilder(URI.create("https://localhost:" + s.getAddress().getPort() + "/")).build();
            assertEquals(200, PqTls.httpClient(trust).send(rq, HttpResponse.BodyHandlers.discarding()).statusCode());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void webhooksAreSigned() throws Exception {
        SotpCrypto.DsaKeyPair key = SoftHsm.fromLabSeed("webhook test seed, 32 bytes or more".getBytes()).signingKey();
        AtomicReference<String[]> got = new AtomicReference<>();
        HttpsServer s = server(got);
        try {
            Platform.Webhook hook = WebhookResolver.urls(Map.of("bank", "https://localhost:" + s.getAddress().getPort() + "/events"),
                    key::sign, PqTls.httpClient(cas)).resolve("bank");
            Platform.Event e = new Platform.Event("slot.revoked", "8801700000001", 7, 1, new byte[16], null, null, null, 0, "acct", null, 0, null, null);
            ((HttpWebhook) hook).send("12.0", e);
        } finally {
            s.stop(0);
        }
        String id = got.get()[0], sig = got.get()[1], body = got.get()[2];
        long now = System.currentTimeMillis() / 1000;
        WebhookSignature check = new WebhookSignature(key.pub());
        assertTrue(check.valid(id, sig, body, now));
        assertFalse(check.valid(id, sig, body.replace("acct", "acc2"), now), "changed event");
        assertFalse(check.valid("12.1", sig, body, now), "event id swapped");
        assertFalse(check.valid(id, sig, body, now + 3600), "an hour old");
        assertFalse(check.valid(id, null, body, now));
        assertFalse(new WebhookSignature(SotpCrypto.DsaKeyPair.generate().pub()).valid(id, sig, body, now), "another platform");
        assertTrue(check.firstTime(id));
        assertFalse(check.firstTime(id), "a repeat");
    }

    @Test
    void callsThatGaveAwaySimKeysAreGone() {
        for (int retired : new int[] {11, 32, 33, 35, 36}) assertThrows(IllegalArgumentException.class, () -> Op.of(retired));
    }

    @Test
    void refusesToRunUnprotectedOnANetwork() {
        InetSocketAddress open = new InetSocketAddress("0.0.0.0", 0);
        assertThrows(IllegalStateException.class, () -> new BankApiServer(null, Map.of("k", "bank"), open, null, null));
        var t = new bd.secureotp.cluster.raft.TcpTransport("n1", Map.of("n1", open), null);
        assertThrows(IllegalStateException.class, () -> t.serve(m -> null));
        t.close();
        assertThrows(IllegalArgumentException.class, () -> new HttpPlatformClient("http://192.0.2.1:8443", "key", null));
        assertThrows(IllegalArgumentException.class, () -> WebhookResolver.urls(Map.of("bank", "http://192.0.2.1/x"), null, null));
        new HttpPlatformClient("http://127.0.0.1:1", "key", null);
    }
}
