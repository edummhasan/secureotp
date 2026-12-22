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

import bd.secureotp.cluster.BankApiServer;
import bd.secureotp.cluster.ClusterClient;
import bd.secureotp.cluster.StatusServer;
import bd.secureotp.cluster.raft.ClusterConfig;
import bd.secureotp.cluster.ClusterNode;
import bd.secureotp.cluster.WebhookResolver;
import bd.secureotp.cluster.raft.FileStorage;
import bd.secureotp.cluster.raft.RaftConfig;
import bd.secureotp.cluster.raft.TcpTransport;
import bd.secureotp.issuer.CardIssuer;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.HsmKeys;
import bd.secureotp.platform.KeyService;
import bd.secureotp.platform.KeyServiceClient;
import bd.secureotp.platform.SmppGateway;
import bd.secureotp.platform.SoftHsm;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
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
            java.time.Duration.ofSeconds(3), 10_000, 1 << 20);

    public final MutableClock clock = new MutableClock();
    public final Smsc smsc = new Smsc(SHORT_CODE);
    public final SmppSmscServer smscServer;
    public final ClusterClient platform;
    /** The card vendor's system: not part of the platform. */
    public final CardIssuer issuer;
    private final int smppPort;
    private final Path dataDir;
    private final byte[] labSeed = "SecureOTP lab cluster seed, never use in production!".getBytes(StandardCharsets.US_ASCII);
    private final byte[] logKey = new byte[32];
    private final Map<String, InetSocketAddress> addresses = new LinkedHashMap<>();
    private final Map<String, ClusterNode> nodes = new ConcurrentHashMap<>();
    private final Map<String, KeyService> keyServices = new ConcurrentHashMap<>();
    private final Map<String, KeyServiceClient> keyClients = new ConcurrentHashMap<>();
    private final Map<String, SmppGateway> gateways = new ConcurrentHashMap<>();
    private final WebhookResolver.Directory webhooks = new WebhookResolver.Directory();
    private final List<Handset> handsets = new ArrayList<>();
    private final List<AutoCloseable> extras = new ArrayList<>();
    private final RaftConfig raft;
    private ClusterConfig founders;
    private final Map<String, ClusterConfig> bootstraps = new ConcurrentHashMap<>();

    public ClusterLab(int nodeCount) throws Exception {
        this(nodeCount, 10_000);
    }

    /** @param snapshotEvery log entries between snapshots on each node */
    public ClusterLab(int nodeCount, long snapshotEvery) throws Exception {
        this.raft = RAFT.withSnapshots(snapshotEvery, 4096);
        smppPort = freePort();
        smscServer = new SmppSmscServer(smsc, smppPort, "sotp", "labpass");
        dataDir = Files.createTempDirectory("sotp-cluster-lab");
        new java.security.SecureRandom().nextBytes(logKey);
        for (int i = 1; i <= nodeCount; i++) addresses.put("n" + i, new InetSocketAddress("127.0.0.1", freePort()));
        Map<String, String> voters = new LinkedHashMap<>();
        addresses.forEach((id, a) -> voters.put(id, "127.0.0.1:" + a.getPort()));
        founders = ClusterConfig.ofVoters(voters);
        for (String id : addresses.keySet()) startNode(id);
        platform = new ClusterClient(new TcpTransport(null, addresses, null), List.copyOf(addresses.keySet()), webhooks);
        awaitLeader();
        issuer = new CardIssuer(SotpCrypto.random(48), platform.rootPublicKey());
    }

    private static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    /** Starts (or restarts, from its log and snapshot on disk) a node. */
    public void startNode(String id) throws Exception {
        // Same keys on every node, like one HSM cluster, each behind a key service of its own as in production.
        keyServices.put(id, new KeyService(new HsmKeys(SoftHsm.fromLabSeed(labSeed)), dataDir.resolve(id + ".sock"), null));
        KeyServiceClient keys = new KeyServiceClient(dataDir.resolve(id + ".sock"), java.time.Duration.ofSeconds(5), () -> {});
        keyClients.put(id, keys);
        SmppGateway sms = new SmppGateway("127.0.0.1", smppPort, "sotp", "labpass");
        ClusterConfig bootstrap = bootstraps.getOrDefault(id, founders);
        ClusterNode.Config cfg = ClusterNode.Config.of(id, bootstrap, SHORT_CODE).withRaft(raft);
        Map<String, InetSocketAddress> known = new LinkedHashMap<>(addresses);
        ClusterNode n = new ClusterNode(cfg, new TcpTransport(id, known, null), new FileStorage(dataDir.resolve(id), logKey),
                keys, sms, webhooks, clock);
        gateways.put(id, sms);
        nodes.put(id, n.start());
    }

    /** A node dies: its process, its TCP port and its SMPP bind all go away. */
    public void killNode(String id) {
        ClusterNode n = nodes.remove(id);
        if (n != null) n.close();
        SmppGateway g = gateways.remove(id);
        if (g != null) g.close();
        KeyServiceClient c = keyClients.remove(id);
        if (c != null) c.close();
        KeyService k = keyServices.remove(id);
        try {
            if (k != null) k.close();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /**
     * Starts a brand-new node that knows no cluster yet and asks the cluster to add it (learner, catch up, voter).
     * Returns its address.
     */
    public String addNewNode(String id) throws Exception {
        InetSocketAddress a = new InetSocketAddress("127.0.0.1", freePort());
        addresses.put(id, a);
        bootstraps.put(id, ClusterConfig.empty());
        startNode(id);
        platform.addNode(id, "127.0.0.1:" + a.getPort());
        return "127.0.0.1:" + a.getPort();
    }

    /** Kills a node and deletes its disk: when started again it must rebuild everything from the others. */
    public void wipeNode(String id) throws Exception {
        killNode(id);
        try (var paths = Files.walk(dataDir.resolve(id))) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    /** The HTTPS/JSON bank API (plain HTTP on loopback in the lab), served by one node. */
    public BankApiServer bankApi(String nodeId, Map<String, String> senderByKey) throws Exception {
        ClusterNode n = nodes.get(nodeId);
        BankApiServer s = new BankApiServer(n.localClient(webhooks), senderByKey, new InetSocketAddress("127.0.0.1", 0), null, n.metrics());
        extras.add(s);
        return s;
    }

    /** The health/status/metrics server of one node. */
    public StatusServer statusServer(String nodeId) throws Exception {
        StatusServer s = new StatusServer(nodes.get(nodeId), new InetSocketAddress("127.0.0.1", 0));
        extras.add(s);
        return s;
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
        issuer.trustBank(b.name, b.signingPublicKey());
        b.join(platform);
        return b;
    }

    public LabNetwork.Subscriber addSubscriber(String msisdn, String iccid, HandsetUser user) {
        byte[] simId = Sop.simIdFromIccid(iccid);
        byte[][] cat = platform.signedCatalog();
        byte[] psk = SoftHsm.fromLabSeed(labSeed).simPsk(simId);
        SimCard card = new SimCard(simId, psk, issuer.personalise(simId, psk, cat[0], cat[1], platform.entrySignatures()), SHORT_CODE);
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
        for (AutoCloseable c : extras) c.close();
        platform.close();
        for (String id : new ArrayList<>(nodes.keySet())) killNode(id);
        smscServer.close();
        smsc.close();
        try (var paths = Files.walk(dataDir)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }
}
