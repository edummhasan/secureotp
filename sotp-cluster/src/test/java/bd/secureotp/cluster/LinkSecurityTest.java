package bd.secureotp.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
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
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsServer;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformKeys;
import bd.secureotp.protocol.SotpCrypto;

/** The links between servers: TLS 1.3 with P-384 and AES-256 or nothing, and signed events. */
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
                "-genkeypair", "-alias", "api", "-keyalg", "EC", "-groupname", "secp384r1", "-dname", "CN=localhost",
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
        s.setHttpsConfigurator(Tls384.server(Tls384.context(store, PASS, null)));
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
    void onlyP384AndAes256AreAccepted() throws Exception {
        AtomicReference<String[]> got = new AtomicReference<>();
        HttpsServer s = server(got);
        try {
            int port = s.getAddress().getPort();
            HttpRequest rq = HttpRequest.newBuilder(URI.create("https://localhost:" + port + "/")).build();
            assertEquals(200, Tls384.httpClient(cas).send(rq, HttpResponse.BodyHandlers.discarding()).statusCode());
            try (Socket c = Tls384.connect(Tls384.context(null, null, cas), "localhost", port)) {
                assertEquals("TLS_AES_256_GCM_SHA384", ((SSLSocket) c).getSession().getCipherSuite());
            }
            // A bank's ordinary Java client gets in too: the JDK offers P-384 among others.
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(cas);
            SSLContext jdk = SSLContext.getInstance("TLSv1.3");
            jdk.init(null, tmf.getTrustManagers(), null);
            assertEquals(200, HttpClient.newBuilder().sslContext(jdk).build().send(rq, HttpResponse.BodyHandlers.discarding()).statusCode());

            handshake(port, "secp384r1", "TLS_AES_256_GCM_SHA384");
            assertThrows(java.io.IOException.class, () -> handshake(port, "x25519", "TLS_AES_256_GCM_SHA384"));
            assertThrows(java.io.IOException.class, () -> handshake(port, "secp256r1", "TLS_AES_256_GCM_SHA384"));
            assertThrows(java.io.IOException.class, () -> handshake(port, "secp384r1", "TLS_AES_128_GCM_SHA256"));
            // And a server nobody vouches for is refused.
            assertThrows(java.io.IOException.class, () -> Tls384.httpClient(null).send(rq, HttpResponse.BodyHandlers.discarding()));
        } finally {
            s.stop(0);
        }
    }

    /** A client that offers one group and one cipher suite. */
    private static void handshake(int port, String group, String suite) throws Exception {
        var jsse = new BouncyCastleJsseProvider(new BouncyCastleProvider());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", jsse);
        tmf.init(cas);
        SSLContext c = SSLContext.getInstance("TLSv1.3", jsse);
        c.init(null, tmf.getTrustManagers(), null);
        try (SSLSocket s = (SSLSocket) c.getSocketFactory().createSocket()) {
            var p = ((BCSSLSocket) s).getParameters();
            p.setProtocols(new String[] {"TLSv1.3"});
            p.setNamedGroups(new String[] {group});
            p.setCipherSuites(new String[] {suite});
            ((BCSSLSocket) s).setParameters(p);
            s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 5_000);
            s.setSoTimeout(5_000);
            s.startHandshake();
        }
    }

    @Test
    void webhooksAreSigned() throws Exception {
        PlatformKeys key = PlatformKeys.random();
        AtomicReference<String[]> got = new AtomicReference<>();
        HttpsServer s = server(got);
        try {
            Platform.Webhook hook = WebhookResolver.urls(Map.of("bank", "https://localhost:" + s.getAddress().getPort() + "/events"),
                    key::signWebhook, Tls384.httpClient(cas)).resolve("bank");
            Platform.Event e = new Platform.Event("slot.revoked", "8801700000001", 7, 1, new byte[16], null, null, null, 0, "acct", null, 0, null);
            ((HttpWebhook) hook).send("12.0", e);
        } finally {
            s.stop(0);
        }
        String id = got.get()[0], sig = got.get()[1], body = got.get()[2];
        long now = System.currentTimeMillis() / 1000;
        WebhookSignature check = new WebhookSignature(key.rootPublicKey());
        assertTrue(check.valid(id, sig, body, now));
        assertFalse(check.valid(id, sig, body.replace("acct", "acc2"), now), "changed event");
        assertFalse(check.valid("12.1", sig, body, now), "event id swapped");
        assertFalse(check.valid(id, sig, body, now + 3600), "an hour old");
        assertFalse(check.valid(id, null, body, now));
        assertFalse(new WebhookSignature(SotpCrypto.KeyPair.generate().pub()).valid(id, sig, body, now), "another platform");
        assertTrue(check.firstTime(id));
        assertFalse(check.firstTime(id), "a repeat");
    }

    @Test
    void callsOfOtherEditionsAreGone() {
        for (int retired : new int[] {6, 11, 14, 32, 33, 35, 36}) assertThrows(IllegalArgumentException.class, () -> Op.of(retired));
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
