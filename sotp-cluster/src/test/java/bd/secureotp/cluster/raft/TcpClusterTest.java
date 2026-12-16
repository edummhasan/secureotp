package bd.secureotp.cluster.raft;

import static org.junit.jupiter.api.Assertions.*;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Three nodes over real TCP sockets with logs on disk: fail-over, then a full restart from disk. */
class TcpClusterTest {
    @TempDir
    Path dir;
    final Map<String, InetSocketAddress> addresses = new LinkedHashMap<>();
    final Map<String, RaftNode> nodes = new HashMap<>();
    final Map<String, CounterMachine> machines = new HashMap<>();

    @AfterEach
    void tearDown() {
        nodes.values().forEach(RaftNode::close);
    }

    javax.net.ssl.SSLContext tls;

    void start(String id) {
        CounterMachine m = new CounterMachine();
        RaftNode n = new RaftNode(id, List.copyOf(addresses.keySet()), RaftTest.FAST, new FileStorage(dir.resolve(id)),
                new TcpTransport(id, addresses, tls), m);
        nodes.put(id, n);
        machines.put(id, m);
        n.start();
    }

    RaftNode leader() {
        long end = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < end) {
            for (RaftNode n : nodes.values()) if (n.isLeader()) return n;
            RaftTest.sleep(10);
        }
        throw new AssertionError("no leader");
    }

    void put(int seq) throws Exception {
        long end = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < end) {
            RaftMessage.ClientReply r = leader().submit(CounterMachine.cmd("c", seq, "v" + seq), true).get(3, TimeUnit.SECONDS);
            if (r.status() == RaftMessage.ClientReply.Status.OK) return;
            RaftTest.sleep(20);
        }
        throw new AssertionError("not applied");
    }

    @Test
    void mutualTlsBetweenNodes() throws Exception {
        Path ks = dir.resolve("node.p12");
        Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "node", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=sotp-node",
                "-validity", "2", "-storetype", "PKCS12", "-keystore", ks.toString(), "-storepass", "labpass",
                "-keypass", "labpass").redirectErrorStream(true).start();
        p.getInputStream().readAllBytes();
        assertEquals(0, p.waitFor());
        java.security.KeyStore store = java.security.KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(ks)) {
            store.load(in, "labpass".toCharArray());
        }
        var kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, "labpass".toCharArray());
        var tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(store);
        tls = javax.net.ssl.SSLContext.getInstance("TLSv1.3");
        tls.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        for (String id : List.of("n1", "n2", "n3")) {
            try (ServerSocket s = new ServerSocket(0)) {
                addresses.put(id, new InetSocketAddress("127.0.0.1", s.getLocalPort()));
            }
        }
        for (String id : addresses.keySet()) start(id);
        for (int i = 1; i <= 10; i++) put(i);
        nodes.remove(leader().id()).close();
        for (int i = 11; i <= 15; i++) put(i);

        // A client without the cluster's certificate gets nothing in.
        var plain = new TcpTransport(null, addresses, null);
        var reply = plain.send("n1", new RaftMessage.ClientCommand(CounterMachine.cmd("x", 1, "evil")), java.time.Duration.ofMillis(500));
        assertThrows(Exception.class, () -> reply.get(2, TimeUnit.SECONDS));
        plain.close();
        for (CounterMachine m : machines.values()) assertFalse(m.values.contains("evil"));
    }

    @Test
    void failoverAndRestartOverTcp() throws Exception {
        for (String id : List.of("n1", "n2", "n3")) {
            try (ServerSocket s = new ServerSocket(0)) {
                addresses.put(id, new InetSocketAddress("127.0.0.1", s.getLocalPort()));
            }
        }
        for (String id : addresses.keySet()) start(id);
        for (int i = 1; i <= 20; i++) put(i);
        String old = leader().id();
        nodes.remove(old).close();
        for (int i = 21; i <= 40; i++) put(i);
        RaftTest.await("survivors have 40", () -> nodes.values().stream().allMatch(n -> machines.get(n.id()).values.size() == 40));

        // Whole cluster down, then up again: everything comes back from the logs on disk.
        for (RaftNode n : nodes.values()) n.close();
        nodes.clear();
        for (String id : addresses.keySet()) start(id);
        leader();
        put(41);
        RaftTest.await("all three have 41 after a full restart",
                () -> machines.values().stream().allMatch(m -> m.values.size() == 41));
        assertEquals(machines.get("n1").values, machines.get(old).values);
    }
}
