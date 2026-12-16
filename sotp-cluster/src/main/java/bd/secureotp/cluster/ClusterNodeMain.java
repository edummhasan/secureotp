package bd.secureotp.cluster;

import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import bd.secureotp.cluster.raft.ClusterConfig;
import bd.secureotp.cluster.raft.FileStorage;
import bd.secureotp.cluster.raft.TcpTransport;
import bd.secureotp.platform.Hsm;
import bd.secureotp.platform.Pkcs11Hsm;
import bd.secureotp.platform.SmppGateway;
import bd.secureotp.platform.SmsGateway;
import bd.secureotp.platform.SoftHsm;
import bd.secureotp.protocol.SotpCrypto;

/**
 * Starts one platform node in its own process (one per server).
 *
 * <pre>
 * Founding nodes (same --nodes on each):
 *   --id n1 --nodes n1=10.0.0.1:7101,n2=10.0.0.2:7101,n3=10.0.0.3:7101 --data /var/lib/secureotp/n1
 * A node added later to a running cluster:
 *   --id n4 --join --listen 10.0.0.4:7101 --data /var/lib/secureotp/n4
 *   then: curl -X POST -H "Authorization: Bearer TOKEN" "http://10.0.0.1:8101/admin/add-node?id=n4&address=10.0.0.4:7101"
 *
 * Keys:      --lab-seed-file FILE (lab: same file on every node) | --pkcs11 library:slot:pin:alias (HSM)
 * Status:    --http 8101  (GET /health /leader /status /metrics)   --admin-token TOKEN (enables /admin/...)
 * Bank API:  --api 8443 --bank-key demobank=KEY [--bank-key otherbank=KEY2] [--api-keystore file.p12:password]
 * SMS:       --smpp host:port:systemId:password   (otherwise SMS are only logged)
 * Webhooks:  --webhook demobank=https://bank.example/sotp/events
 * Limits:    --rate 50:100   (per bank: 50 calls/s sustained, bursts of 100)
 * Snapshots: --snapshot-every 10000   (entries between snapshots; 0 = never)
 * Node TLS:  --node-tls node.p12:password   (mutual TLS between nodes: the PKCS#12 file holds this node's key and
 *            certificate and the cluster CA; every node must present a certificate from that CA)
 * </pre>
 *
 * In Eclipse: Run As > Java Application, with the arguments in the run configuration.
 */
public final class ClusterNodeMain {
    private ClusterNodeMain() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> a = parse(args);
        String id = need(a, "id");
        Map<String, InetSocketAddress> addresses = new LinkedHashMap<>();
        ClusterConfig bootstrap;
        if (a.containsKey("join")) {
            addresses.put(id, TcpTransport.parse(need(a, "listen")));
            bootstrap = ClusterConfig.empty();
        } else {
            Map<String, String> voters = new LinkedHashMap<>();
            for (String part : need(a, "nodes").split(",")) {
                String[] kv = part.split("=", 2);
                voters.put(kv[0].trim(), kv[1].trim());
                addresses.put(kv[0].trim(), TcpTransport.parse(kv[1].trim()));
            }
            if (!voters.containsKey(id)) throw new IllegalArgumentException(id + " is not in --nodes");
            bootstrap = ClusterConfig.ofVoters(voters);
        }

        byte[] seed = null;
        Hsm hsm;
        if (a.containsKey("pkcs11")) {
            String[] p = a.get("pkcs11").split(":", 4);
            hsm = new Pkcs11Hsm(p[0], Integer.parseInt(p[1]), p[2], p[3]);
        } else if (a.containsKey("lab-seed-file")) {
            seed = Files.readString(Path.of(a.get("lab-seed-file")), StandardCharsets.UTF_8).trim().getBytes(StandardCharsets.UTF_8);
            hsm = SoftHsm.fromLabSeed(seed);
        } else {
            throw new IllegalArgumentException("give --pkcs11 (HSM) or --lab-seed-file (lab keys, same file on every node)");
        }
        // Log encryption key: derived from the lab seed here; production: unwrap a key held by the HSM.
        byte[] logKey = seed == null ? null : java.util.Arrays.copyOf(
                SotpCrypto.hmacSha384(seed, "SOTP raft log key".getBytes(StandardCharsets.US_ASCII)), 32);

        SmsGateway sms;
        if (a.containsKey("smpp")) {
            String[] s = a.get("smpp").split(":", 4);
            sms = new SmppGateway(s[0], Integer.parseInt(s[1]), s[2], s[3]);
        } else {
            sms = new LoggingSmsGateway(id);
        }
        ClusterNode.Config cfg = ClusterNode.Config.of(id, bootstrap, a.getOrDefault("short-code", "16999"));
        if (a.containsKey("rate")) {
            String[] r = a.get("rate").split(":");
            cfg = cfg.withRateLimit(Double.parseDouble(r[0]), Double.parseDouble(r.length > 1 ? r[1] : r[0]));
        }
        if (a.containsKey("snapshot-every")) {
            cfg = cfg.withRaft(cfg.raft().withSnapshots(Long.parseLong(a.get("snapshot-every")), cfg.raft().snapshotChunk()));
        }
        Path data = Path.of(a.getOrDefault("data", "data/" + id));
        SSLContext nodeTls = a.containsKey("node-tls") ? mutualTls(a.get("node-tls")) : null;
        ClusterNode node = new ClusterNode(cfg, new TcpTransport(id, addresses, nodeTls), new FileStorage(data, logKey), hsm,
                sms, WebhookResolver.urls(pairs(a.get("webhook"))), Clock.systemUTC()).start();
        StatusServer status = a.containsKey("http")
                ? new StatusServer(node, new InetSocketAddress(Integer.parseInt(a.get("http"))), a.get("admin-token")) : null;
        BankApiServer api = null;
        if (a.containsKey("api")) {
            Map<String, String> senderByKey = new LinkedHashMap<>();
            pairs(a.get("bank-key")).forEach((sender, key) -> senderByKey.put(key, sender));
            if (senderByKey.isEmpty()) throw new IllegalArgumentException("--api needs at least one --bank-key sender=key");
            api = new BankApiServer(node.localClient(null), senderByKey, new InetSocketAddress(Integer.parseInt(a.get("api"))),
                    a.containsKey("api-keystore") ? tls(a.get("api-keystore")) : null, node.metrics());
        }
        System.out.println("SecureOTP node " + id + " running; " + (a.containsKey("join") ? "waiting to be added to a cluster"
                : "cluster " + bootstrap) + "; data in " + data.toAbsolutePath()
                + (status != null ? "; status at http://localhost:" + status.port() + "/status" : "")
                + (api != null ? "; bank API on port " + api.port() : ""));
        BankApiServer apiRef = api;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (apiRef != null) apiRef.close();
            if (status != null) status.close();
            node.close();
        }, "shutdown"));
        Thread.currentThread().join();
    }

    private static SSLContext tls(String spec) throws Exception {
        int colon = spec.lastIndexOf(':');
        char[] pass = spec.substring(colon + 1).toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(spec.substring(0, colon)))) {
            ks.load(in, pass);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }

    /** Key and trust from one PKCS#12 file: this node's certificate, and the CA that signed every node's. */
    private static SSLContext mutualTls(String spec) throws Exception {
        int colon = spec.lastIndexOf(':');
        char[] pass = spec.substring(colon + 1).toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(spec.substring(0, colon)))) {
            ks.load(in, pass);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return ctx;
    }

    private static Map<String, String> pairs(String list) {
        Map<String, String> m = new LinkedHashMap<>();
        if (list == null) return m;
        for (String w : list.split(",")) {
            String[] kv = w.split("=", 2);
            m.put(kv[0].trim(), kv[1].trim());
        }
        return m;
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i++) {
            if (!args[i].startsWith("--")) throw new IllegalArgumentException("unexpected " + args[i]);
            String k = args[i].substring(2);
            if (k.equals("join")) {
                m.put(k, "true");
                continue;
            }
            if (i + 1 >= args.length) throw new IllegalArgumentException("--" + k + " needs a value");
            m.merge(k, args[++i], (x, y) -> x + "," + y);
        }
        return m;
    }

    private static String need(Map<String, String> a, String k) {
        String v = a.get(k);
        if (v == null) throw new IllegalArgumentException("missing --" + k);
        return v;
    }
}
