package bd.secureotp.cluster;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.net.ssl.SSLContext;

import bd.secureotp.cluster.raft.ClusterConfig;
import bd.secureotp.cluster.raft.FileStorage;
import bd.secureotp.cluster.raft.TcpTransport;
import bd.secureotp.platform.HsmKeys;
import bd.secureotp.platform.KeyServiceClient;
import bd.secureotp.platform.Pkcs11Hsm;
import bd.secureotp.platform.PlatformKeys;
import bd.secureotp.platform.SmppGateway;
import bd.secureotp.platform.SmsGateway;
import bd.secureotp.platform.SoftHsm;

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
 * Keys:      --key-service /run/secureotp/keys.sock   (production: a KeyServiceMain process with the key file; this one has no keys)
 *            --lab-seed-file FILE (lab: same file on every node) | --pkcs11 library:slot:pin:alias (an HSM, not needed, lab only: keys
 *            then pass through this process)
 *            --create-master with --pkcs11 creates the master key in the HSM, once, and stops
 * Node TLS:  --node-tls node.p12:password   (mutual TLS between nodes: the PKCS#12 file holds this node's key and
 *            certificate and the cluster CA; every node must present a certificate from that CA whose role is
 *            urn:secureotp:node:ID, see NodeAccess)
 * Status:    --http 8101 or --http host:port  (GET /health /leader /status /metrics; this machine only unless a host is
 *            given)   --admin-token TOKEN (enables /admin/...)
 * Bank API:  --api 8443 --api-keystore file.p12:password --bank-key demobank=KEY [--bank-key otherbank=KEY2]
 * SMS:       --smpp host:port:systemId:password   (otherwise SMS are only logged)
 *            --smpp-tls pq (TLS 1.3, hybrid post-quantum) or --smpp-tls classical (for an SMS centre that has no ML-KEM yet)
 *            [--smpp-ca cas.p12:password]   Without --smpp-tls only a server on this machine is allowed.
 * Webhooks:  --webhook demobank=https://bank.example/sotp/events [--webhook-ca cas.p12:password]
 * Limits:    --rate 50:100   (per bank: 50 calls/s sustained, bursts of 100; this is also the default)
 * Snapshots: --snapshot-every 10000   (entries between snapshots; 0 = never)
 * Lab:       --lab   (allows links without TLS; never outside a closed lab)
 *
 * Any password, PIN, key or token may be written as @FILE: it is then read from that file, and does not show in the
 * list of running programs.
 * </pre>
 *
 * In Eclipse: Run As > Java Application, with the arguments in the run configuration.
 */
public final class ClusterNodeMain {
    private ClusterNodeMain() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> a = parse(args);
        if (a.containsKey("lab")) {
            System.setProperty(PlainText.PROPERTY, "true");
            System.err.println("LAB MODE: links without TLS are allowed. Never use --lab with real customers.");
        }
        if (a.containsKey("create-master")) {
            String[] p = need(a, "pkcs11").split(":", 4);
            Pkcs11Hsm.createMaster(p[0], Integer.parseInt(p[1]), secret(p[2]).toCharArray(), p[3]);
            System.out.println("Created the master key '" + p[3] + "' in the HSM. Back it up now, the way the HSM's maker describes.");
            return;
        }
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

        PlatformKeys keys;
        if (a.containsKey("key-service")) {
            // Without its keys this node could only disagree with the others: stop, and let one of them lead.
            keys = new KeyServiceClient(Path.of(a.get("key-service")), Duration.ofSeconds(10), () -> {
                System.err.println("The key service is gone. Stopping this node.");
                Runtime.getRuntime().halt(3);
            });
        } else if (a.containsKey("pkcs11")) {
            String[] p = a.get("pkcs11").split(":", 4);
            if (!PlainText.allowed()) throw new IllegalArgumentException("use --key-service: with --pkcs11 the SIM keys pass through this process (allowed with --lab)");
            keys = new HsmKeys(new Pkcs11Hsm(p[0], Integer.parseInt(p[1]), secret(p[2]).toCharArray(), p[3]));
        } else if (a.containsKey("lab-seed-file")) {
            byte[] seed = Files.readString(Path.of(a.get("lab-seed-file")), StandardCharsets.UTF_8).trim().getBytes(StandardCharsets.UTF_8);
            keys = new HsmKeys(SoftHsm.fromLabSeed(seed));
        } else {
            throw new IllegalArgumentException("give --key-service, or --lab-seed-file (lab keys, same file on every node)");
        }
        // The log and snapshots on disk are always encrypted, with a key derived from the master.
        byte[] logKey = keys.storageKey();

        SmsGateway sms;
        if (a.containsKey("smpp")) {
            String[] s = a.get("smpp").split(":", 4);
            sms = new SmppGateway(s[0], Integer.parseInt(s[1]), s[2], secret(s[3]), smppTls(a, s[0], Integer.parseInt(s[1])));
        } else {
            sms = new LoggingSmsGateway(id);
        }
        ClusterNode.Config cfg = ClusterNode.Config.of(id, bootstrap, a.getOrDefault("short-code", "16999"));
        String[] r = a.getOrDefault("rate", "50:100").split(":");
        cfg = cfg.withRateLimit(Double.parseDouble(r[0]), Double.parseDouble(r.length > 1 ? r[1] : r[0]));
        if (a.containsKey("snapshot-every")) {
            cfg = cfg.withRaft(cfg.raft().withSnapshots(Long.parseLong(a.get("snapshot-every")), cfg.raft().snapshotChunk()));
        }
        Path data = Path.of(a.getOrDefault("data", "data/" + id));
        SSLContext nodeTls = a.containsKey("node-tls") ? tls(a.get("node-tls"), true) : null;
        KeyStore webhookCas = a.containsKey("webhook-ca") ? keyStore(a.get("webhook-ca")) : null;
        ClusterNode node = new ClusterNode(cfg, new TcpTransport(id, addresses, nodeTls), new FileStorage(data, logKey), keys,
                sms, WebhookResolver.urls(pairs(a.get("webhook")), keys::signWebhook, PqTls.httpClient(webhookCas)), Clock.systemUTC()).start();
        StatusServer status = a.containsKey("http")
                ? new StatusServer(node, statusAddress(a.get("http")), secret(a.get("admin-token"))) : null;
        BankApiServer api = null;
        if (a.containsKey("api")) {
            Map<String, String> senderByKey = new LinkedHashMap<>();
            pairs(a.get("bank-key")).forEach((sender, k) -> {
                String key = secret(k);
                if (key.length() < 32 && !PlainText.allowed()) throw new IllegalArgumentException("the API key of " + sender + " is too short: use 32 random characters or more");
                senderByKey.put(key, sender);
            });
            if (senderByKey.isEmpty()) throw new IllegalArgumentException("--api needs at least one --bank-key sender=key");
            api = new BankApiServer(node.localClient(null), senderByKey, new InetSocketAddress(Integer.parseInt(a.get("api"))),
                    a.containsKey("api-keystore") ? tls(a.get("api-keystore"), false) : null, node.metrics());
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

    /** Port alone: only this machine can see the status pages. */
    private static InetSocketAddress statusAddress(String v) {
        return v.contains(":") ? TcpTransport.parse(v) : new InetSocketAddress(InetAddress.getLoopbackAddress(), Integer.parseInt(v));
    }

    /** "@file" stands for the text in that file. */
    private static String secret(String v) {
        if (v == null || !v.startsWith("@")) return v;
        try {
            return Files.readString(Path.of(v.substring(1)), StandardCharsets.UTF_8).trim();
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("cannot read the secret in " + v.substring(1), e);
        }
    }

    private static char[] password(String spec) {
        return secret(spec.substring(spec.lastIndexOf(':') + 1)).toCharArray();
    }

    private static KeyStore keyStore(String spec) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(spec.substring(0, spec.lastIndexOf(':'))))) {
            ks.load(in, password(spec));
        }
        return ks;
    }

    /** @param mutual the file also names the CA whose certificates the other side must present */
    private static SSLContext tls(String spec, boolean mutual) throws Exception {
        KeyStore ks = keyStore(spec);
        return PqTls.context(ks, password(spec), mutual ? ks : null);
    }

    /** How to reach the SMS centre: every SMS to a customer, and the password, go over this link. */
    private static SmppGateway.Connector smppTls(Map<String, String> a, String host, int port) throws Exception {
        String mode = a.get("smpp-tls");
        if (mode == null) {
            PlainText.require(new InetSocketAddress(host, port), "SMPP");
            return null;
        }
        KeyStore cas = a.containsKey("smpp-ca") ? keyStore(a.get("smpp-ca")) : null;
        SSLContext tls = switch (mode) {
            case "pq" -> PqTls.context(null, null, cas);
            case "classical" -> {
                System.err.println("SMPP uses a key exchange a quantum computer could break. The SMS contents stay sealed; move to --smpp-tls pq when the SMS centre can.");
                javax.net.ssl.TrustManagerFactory t = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                t.init(cas);
                SSLContext c = SSLContext.getInstance("TLS");
                c.init(null, t.getTrustManagers(), null);
                yield c;
            }
            default -> throw new IllegalArgumentException("--smpp-tls is pq or classical");
        };
        return (h, p) -> PqTls.connect(tls, h, p);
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
            if (k.equals("join") || k.equals("lab") || k.equals("create-master")) {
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
