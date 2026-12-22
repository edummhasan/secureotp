package bd.secureotp.lab;

import static org.junit.jupiter.api.Assertions.*;

import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import bd.secureotp.cluster.ClusterNodeMain;
import bd.secureotp.cluster.Tls384;
import bd.secureotp.platform.SmppGateway;
import bd.secureotp.smppsim.Smsc;
import bd.secureotp.smppsim.SmppSmscServer;

/** The link to the SMS centre: TLS 1.3 with P-384 and AES-256, a checked name, and no silent plain connection. */
class SmsLinkTest {
    private static final char[] PASS = "labpass".toCharArray();
    @TempDir
    static Path dir;
    static KeyStore identity, trust;

    @BeforeAll
    static void certificate() throws Exception {
        Path ks = dir.resolve("smsc.p12");
        Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "smsc", "-keyalg", "EC", "-groupname", "secp384r1", "-dname", "CN=localhost",
                "-ext", "san=dns:localhost", "-validity", "2", "-storetype", "PKCS12", "-keystore", ks.toString(),
                "-storepass", new String(PASS)).redirectErrorStream(true).start();
        p.getInputStream().readAllBytes();
        assertEquals(0, p.waitFor());
        identity = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(ks)) {
            identity.load(in, PASS);
        }
        trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("smsc", identity.getCertificate("smsc"));
    }

    /**
     * Below the ports Linux gives to outgoing connections: a client that keeps trying a closed port in that range can in the end
     * connect to itself, and the server then finds its port taken.
     */
    private static int freePort() throws Exception {
        for (int i = 0; ; i++) {
            int port = java.util.concurrent.ThreadLocalRandom.current().nextInt(20_000, 32_000);
            try (ServerSocket s = new ServerSocket(port)) {
                return s.getLocalPort();
            } catch (java.net.BindException taken) {
                if (i > 50) throw taken;
            }
        }
    }

    private static SmppGateway.Connector p384(KeyStore trust) throws Exception {
        SSLContext c = Tls384.context(null, null, trust);
        return (h, p) -> Tls384.connect(c, h, p);
    }

    @Test
    void smsGoThroughP384TlsAndTheLinkComesBack() throws Exception {
        int port = freePort();
        Smsc smsc = new Smsc("16999");
        SSLContext tls = Tls384.context(identity, PASS, null);
        SmppSmscServer server = new SmppSmscServer(smsc, port, "sotp", "labpass", tls);
        try (SmppGateway g = new SmppGateway("localhost", port, "sotp", "labpass", p384(trust))) {
            List<String> mo = new CopyOnWriteArrayList<>();
            g.onMo((from, seg) -> mo.add(from));
            g.sendText("DEMOBANK", "8801711000001", "hello");
            assertEquals(1, smsc.trafficSeen().size());
            assertThrows(Exception.class, () -> new SmppGateway("localhost", port, "sotp", "labpass"), "plain TCP");
            assertThrows(Exception.class, () -> new SmppGateway("127.0.0.1", port, "sotp", "labpass", p384(trust)), "a name the certificate does not have");
            assertThrows(Exception.class, () -> new SmppGateway("localhost", port, "sotp", "labpass", p384(null)), "a certificate nobody vouches for");

            server.close();
            assertThrows(IllegalStateException.class, () -> {
                for (int i = 0; i < 50; i++) {
                    g.sendText("DEMOBANK", "8801711000001", "lost");
                    Thread.sleep(20);
                }
            });
            server = new SmppSmscServer(smsc, port, "sotp", "labpass", tls);
            int before = smsc.trafficSeen().size();
            LabNetwork.await("the link is back by itself", () -> {
                try {
                    g.sendText("DEMOBANK", "8801711000001", "again");
                    return true;
                } catch (IllegalStateException notYet) {
                    return false;
                }
            });
            assertTrue(smsc.trafficSeen().size() > before);
        } finally {
            server.close();
            smsc.close();
        }
    }

    @Test
    void anOldServerIsRefusedUnlessTheOperatorSaysSo() throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(identity, PASS);
        SSLContext jdk = SSLContext.getInstance("TLS");
        jdk.init(kmf.getKeyManagers(), null, null);
        var tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext other = SSLContext.getInstance("TLS");
        other.init(null, tmf.getTrustManagers(), null);
        SmppGateway.Connector c = (h, p) -> Tls384.connect(other, h, p);

        // An SMS centre that knows nothing newer than TLS 1.2.
        try (var old = (javax.net.ssl.SSLServerSocket) jdk.getServerSocketFactory().createServerSocket(0)) {
            old.setEnabledProtocols(new String[] {"TLSv1.2"});
            Thread t = new Thread(() -> {
                while (!old.isClosed()) {
                    try (var s = (javax.net.ssl.SSLSocket) old.accept()) {
                        s.startHandshake();
                    } catch (java.io.IOException refused) {
                        // the client hung up, or the test is over
                    }
                }
            });
            t.setDaemon(true);
            t.start();
            assertThrows(java.io.IOException.class, () -> p384(trust).open("localhost", old.getLocalPort()));
            assertDoesNotThrow(() -> c.open("localhost", old.getLocalPort()).close(), "with --smpp-tls other");
        }

        // Even then the name in the certificate is checked.
        int port = freePort();
        Smsc smsc = new Smsc("16999");
        SmppSmscServer server = new SmppSmscServer(smsc, port, "sotp", "labpass", jdk);
        try {
            new SmppGateway("localhost", port, "sotp", "labpass", c).close();
            assertThrows(Exception.class, () -> new SmppGateway("127.0.0.1", port, "sotp", "labpass", c), "the name is checked there too");
        } finally {
            server.close();
            smsc.close();
        }
    }

    @Test
    void aNodeRefusesPlainSmppToAnotherMachine() throws Exception {
        Path seed = Files.writeString(dir.resolve("seed"), "a lab seed for one test, 32 bytes or more");
        String[] args = {"--id", "n1", "--nodes", "n1=127.0.0.1:" + freePort(), "--data", dir.resolve("n1").toString(), "--lab-seed-file", seed.toString(),
                "--smpp", "192.0.2.1:2775:sotp:labpass"};
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> ClusterNodeMain.main(args));
        assertTrue(e.getMessage().contains("SMPP"), e.getMessage());
    }
}
