package bd.secureotp.cluster;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
 * java -cp ... bd.secureotp.cluster.ClusterNodeMain \
 *   --id n1 --nodes n1=10.0.0.1:7101,n2=10.0.0.2:7101,n3=10.0.0.3:7101 \
 *   --data /var/lib/secureotp/n1 --http 8101 \
 *   --lab-seed-file /etc/secureotp/lab-seed        (lab: same file on every node)
 *   | --pkcs11 /usr/lib/softhsm/libsofthsm2.so:0:PIN:sotp-root   (HSM: library:slot:pin:alias)
 *   [--smpp host:port:systemId:password]  [--webhook demobank=https://bank.example/sotp/events]
 *   [--rate 50:100]   (per bank: 50 calls/s sustained, bursts of 100)
 * </pre>
 *
 * In Eclipse: Run As > Java Application, with the arguments in the run configuration. Start three of them with
 * ids n1, n2, n3 and the same --nodes list; stop any one and the other two carry on.
 */
public final class ClusterNodeMain {
    private ClusterNodeMain() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> a = parse(args);
        String id = need(a, "id");
        Map<String, InetSocketAddress> addresses = new LinkedHashMap<>();
        for (String part : need(a, "nodes").split(",")) {
            String[] kv = part.split("=", 2);
            String[] hp = kv[1].split(":");
            addresses.put(kv[0].trim(), new InetSocketAddress(hp[0], Integer.parseInt(hp[1])));
        }
        List<String> nodes = new ArrayList<>(addresses.keySet());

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
        Map<String, String> hooks = new LinkedHashMap<>();
        if (a.containsKey("webhook")) {
            for (String w : a.get("webhook").split(",")) {
                String[] kv = w.split("=", 2);
                hooks.put(kv[0], kv[1]);
            }
        }
        ClusterNode.Config cfg = ClusterNode.Config.of(id, nodes, a.getOrDefault("short-code", "16999"));
        if (a.containsKey("rate")) {
            String[] r = a.get("rate").split(":");
            cfg = cfg.withRateLimit(Double.parseDouble(r[0]), Double.parseDouble(r.length > 1 ? r[1] : r[0]));
        }
        Path data = Path.of(a.getOrDefault("data", "data/" + id));
        ClusterNode node = new ClusterNode(cfg, new TcpTransport(id, addresses, null), new FileStorage(data, logKey), hsm,
                sms, WebhookResolver.urls(hooks), Clock.systemUTC()).start();
        StatusServer status = a.containsKey("http")
                ? new StatusServer(node, new InetSocketAddress(Integer.parseInt(a.get("http")))) : null;
        System.out.println("SecureOTP node " + id + " running; cluster " + addresses + "; data in " + data.toAbsolutePath()
                + (status != null ? "; status at http://localhost:" + status.port() + "/status" : ""));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (status != null) status.close();
            node.close();
        }, "shutdown"));
        Thread.currentThread().join();
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i++) {
            if (!args[i].startsWith("--")) throw new IllegalArgumentException("unexpected " + args[i]);
            String k = args[i].substring(2);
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
