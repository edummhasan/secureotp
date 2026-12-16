package bd.secureotp.lab;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import bd.secureotp.cluster.ClusterClient;
import bd.secureotp.cluster.ClusterNode;
import bd.secureotp.cluster.WebhookResolver;
import bd.secureotp.cluster.raft.FileStorage;
import bd.secureotp.cluster.raft.RaftConfig;
import bd.secureotp.cluster.raft.TcpTransport;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.Hsm;
import bd.secureotp.platform.SmppGateway;
import bd.secureotp.platform.SoftHsm;
import bd.secureotp.protocol.Sop;
import bd.secureotp.smppsim.Handset;
import bd.secureotp.smppsim.HandsetUser;
import bd.secureotp.smppsim.Smsc;
import bd.secureotp.smppsim.SmppSmscServer;

/**
 * The tier 1 lab with a high-availability platform: three platform nodes (Raft over TCP, logs on disk), each with
 * its own SMPP bind to the lab SMSC, and banks that talk to the cluster through {@link ClusterClient}. Everything
 * else (SMSC, handsets, applet in jCardSim) is the same as in {@link LabNetwork}. Nodes can be killed and restarted.
 */
public final class ClusterLab implements AutoCloseable {
    public static final String SHORT_CODE = LabNetwork.SHORT_CODE;
    public static final RaftConfig RAFT = new RaftConfig(java.time.Duration.ofMillis(200), java.time.Duration.ofMillis(400),
            java.time.Duration.ofMillis(40), java.time.Duration.ofMillis(150), java.time.Duration.ofMillis(5), 256, 20_000,
            java.time.Duration.ofSeconds(3));

    public final MutableClock clock = new MutableClock();
    public final Smsc smsc = new Smsc(SHORT_CODE);
    public final SmppSmscServer smscServer;
    public final ClusterClient platform;
    private final int smppPort;
    private final Path dataDir;
    private final byte[] labSeed = "SecureOTP lab cluster seed, never use in production!".getBytes(StandardCharsets.US_ASCII);
    private final byte[] logKey = new byte[32];
    private final Map<String, InetSocketAddress> addresses = new LinkedHashMap<>();
    private final Map<String, ClusterNode> nodes = new ConcurrentHashMap<>();
    private final Map<String, SmppGateway> gateways = new ConcurrentHashMap<>();
    private final WebhookResolver.Directory webhooks = new WebhookResolver.Directory();
    private final List<Handset> handsets = new ArrayList<>();

    public ClusterLab(int nodeCount) throws Exception {
        smppPort = freePort();
        smscServer = new SmppSmscServer(smsc, smppPort, "sotp", "labpass");
        dataDir = Files.createTempDirectory("sotp-cluster-lab");
        new java.security.SecureRandom().nextBytes(logKey);
        for (int i = 1; i <= nodeCount; i++) addresses.put("n" + i, new InetSocketAddress("127.0.0.1", freePort()));
        for (String id : addresses.keySet()) startNode(id);
        platform = new ClusterClient(new TcpTransport(null, addresses, null), List.copyOf(addresses.keySet()), webhooks);
        awaitLeader();
    }

    private static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    /** Starts (or restarts, from its log on disk) a node. */
    public void startNode(String id) throws Exception {
        Hsm hsm = SoftHsm.fromLabSeed(labSeed);              // same keys on every node, like one HSM cluster
        SmppGateway sms = new SmppGateway("127.0.0.1", smppPort, "sotp", "labpass");
        ClusterNode.Config cfg = ClusterNode.Config.of(id, List.copyOf(addresses.keySet()), SHORT_CODE).withRaft(RAFT);
        ClusterNode n = new ClusterNode(cfg, new TcpTransport(id, addresses, null), new FileStorage(dataDir.resolve(id), logKey),
                hsm, sms, webhooks, clock);
        gateways.put(id, sms);
        nodes.put(id, n.start());
    }

    /** A node dies: its process, its TCP port and its SMPP bind all go away. */
    public void killNode(String id) {
        ClusterNode n = nodes.remove(id);
        if (n != null) n.close();
        SmppGateway g = gateways.remove(id);
        if (g != null) g.close();
    }

    public ClusterNode node(String id) {
        return nodes.get(id);
    }

    public List<ClusterNode> runningNodes() {
        return new ArrayList<>(nodes.values());
    }

    /** Waits for one leader among the running nodes, and returns it. */
    public ClusterNode awaitLeader() {
        long end = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < end) {
            for (ClusterNode n : nodes.values()) if (n.isLeader()) return n;
            sleep(10);
        }
        throw new AssertionError("no leader elected");
    }

    public DemoBank addBank(String senderId, String name, long serviceId) {
        DemoBank b = new DemoBank(senderId, name, serviceId, clock);
        b.join(platform);
        return b;
    }

    public LabNetwork.Subscriber addSubscriber(String msisdn, String iccid, HandsetUser user) {
        byte[] simId = Sop.simIdFromIccid(iccid);
        byte[][] cat = platform.signedCatalog();
        SimCard card = new SimCard(simId, platform.personalisationPsk(simId), platform.rootPublicKey(), cat[0], cat[1], SHORT_CODE);
        Handset h = new Handset(msisdn, card, user);
        smsc.attach(h);
        platform.provisionSim(msisdn, simId);
        synchronized (handsets) {
            handsets.add(h);
        }
        return new LabNetwork.Subscriber(msisdn, card, h);
    }

    static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() throws Exception {
        platform.close();
        for (String id : new ArrayList<>(nodes.keySet())) killNode(id);
        smscServer.close();
        smsc.close();
        try (var paths = Files.walk(dataDir)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }
}
