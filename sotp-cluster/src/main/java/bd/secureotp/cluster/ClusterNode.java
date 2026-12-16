package bd.secureotp.cluster;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Level;
import java.util.logging.Logger;

import bd.secureotp.cluster.raft.RaftConfig;
import bd.secureotp.cluster.raft.RaftMessage;
import bd.secureotp.cluster.raft.RaftNode;
import bd.secureotp.cluster.raft.RaftStorage;
import bd.secureotp.cluster.raft.Transport;
import bd.secureotp.platform.Hsm;
import bd.secureotp.platform.SmsGateway;
import bd.secureotp.protocol.Tpdu;

/**
 * One node of the high-availability SecureOTP platform: a Raft member running the replicated platform, its own SMS
 * connection (used only while it is the leader), and the bank webhooks.
 *
 * <p>Run 3 nodes (survives 1 failure) or 5 (survives 2), ideally in different racks or data centres. Every node
 * must use the same HSM keys (in production the same HSM cluster through PKCS#11). Banks connect with
 * {@link ClusterClient}, which finds the leader and fails over by itself.
 *
 * <p>MO messages may reach any node (an SMSC spreads them over all binds); a node that is not the leader forwards
 * them to the leader through the log, so each is handled once.
 */
public final class ClusterNode implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(ClusterNode.class.getName());

    /**
     * @param ratePerSecond sustained calls per second per bank for calls that send to SIMs (0 = unlimited)
     * @param smsLanes      parallel SMS sending lanes (order is kept per phone number)
     * @param webhookLanes  parallel webhook lanes (order is kept per bank)
     */
    public record Config(String nodeId, List<String> nodes, String shortCode, RaftConfig raft, double ratePerSecond,
                         double rateBurst, int smsLanes, int webhookLanes) {
        public static Config of(String nodeId, List<String> nodes, String shortCode) {
            return new Config(nodeId, nodes, shortCode, RaftConfig.defaults(), 0, 0, 8, 4);
        }

        public Config withRaft(RaftConfig r) {
            return new Config(nodeId, nodes, shortCode, r, ratePerSecond, rateBurst, smsLanes, webhookLanes);
        }

        public Config withRateLimit(double perSecond, double burst) {
            return new Config(nodeId, nodes, shortCode, raft, perSecond, burst, smsLanes, webhookLanes);
        }
    }

    /** Everything the status page shows. */
    public record Status(RaftNode.Status raft, boolean dispatching, int outboxEntries, long smsSent, long webhooksSent,
                         long sendRetries, long sendDropped, long moReceived) {}

    private final Config config;
    private final RaftNode raft;
    private final PlatformStateMachine sm;
    private final Dispatcher dispatcher;
    private final SmsGateway sms;
    private final ScheduledExecutorService housekeeping;
    private final ExecutorService moWorkers;
    private final String moClient = "mo@" + UUID.randomUUID();
    private final AtomicLong moSeq = new AtomicLong();
    private final LongAdder moReceived = new LongAdder();
    private volatile long lastAckProposed;

    public ClusterNode(Config config, Transport transport, RaftStorage storage, Hsm hsm, SmsGateway sms,
                       WebhookResolver webhooks, Clock wallClock) {
        this.config = config;
        this.sms = sms;
        this.dispatcher = new Dispatcher(config.nodeId(), sms, webhooks, config.smsLanes(), config.webhookLanes());
        this.sm = new PlatformStateMachine(hsm, config.shortCode(), wallClock,
                new RateLimiter(config.ratePerSecond(), config.rateBurst()), dispatcher);
        this.raft = new RaftNode(config.nodeId(), config.nodes(), config.raft(), storage, transport, sm);
        this.housekeeping = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "housekeeping-" + config.nodeId());
            t.setDaemon(true);
            return t;
        });
        // Bounded queue: if MO handling falls far behind, the SMSC gets back-pressure instead of us running out of memory.
        this.moWorkers = new ThreadPoolExecutor(2, 8, 30, TimeUnit.SECONDS, new java.util.concurrent.ArrayBlockingQueue<>(10_000),
                r -> {
                    Thread t = new Thread(r, "mo-" + config.nodeId());
                    t.setDaemon(true);
                    return t;
                }, new ThreadPoolExecutor.CallerRunsPolicy());
    }

    public ClusterNode start() {
        sms.onMo(this::onMo);
        raft.start();
        housekeeping.scheduleWithFixedDelay(this::proposeAck, 200, 200, TimeUnit.MILLISECONDS);
        return this;
    }

    public String id() {
        return config.nodeId();
    }

    public boolean isLeader() {
        return raft.isLeader();
    }

    public RaftNode raft() {
        return raft;
    }

    public Status status() {
        return new Status(raft.status(), dispatcher.active(), sm.outboxSize(), dispatcher.smsSent.sum(),
                dispatcher.webhooksSent.sum(), dispatcher.retries.sum(), dispatcher.dropped.sum(), moReceived.sum());
    }

    /** This node's own copy of the platform audit trail (monitoring, and tests that check every node agrees). */
    public List<String> localAudit() {
        return sm.localAudit();
    }

    // ------------------------------------------------------------------ MO from this node's SMS connection

    private void onMo(String msisdn, Tpdu.Segment seg) {
        moReceived.increment();
        byte[] cmd = new Codec.Out().str(moClient).i64(moSeq.incrementAndGet()).u8(Op.MO.code)
                .str(msisdn).bytes(seg.udh()).bytes(seg.payload()).done();
        moWorkers.execute(() -> submitWithRetry(cmd, Duration.ofSeconds(30)));
    }

    /** Submits a node-originated command, retrying through elections, until it is applied or the deadline passes. */
    private void submitWithRetry(byte[] cmd, Duration within) {
        long end = System.nanoTime() + within.toNanos();
        long backoff = 20;
        while (System.nanoTime() < end) {
            try {
                RaftMessage.ClientReply r = raft.submit(cmd, true).get(5, TimeUnit.SECONDS);
                if (r.status() == RaftMessage.ClientReply.Status.OK || r.status() == RaftMessage.ClientReply.Status.ERROR) return;
            } catch (Exception e) {
                // fall through and retry
            }
            try {
                Thread.sleep(backoff);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
            backoff = Math.min(backoff * 2, 500);
        }
        LOG.warning(() -> config.nodeId() + ": MO not handled within " + within + " (no leader?)");
    }

    // ------------------------------------------------------------------ outbox acknowledgements

    private void proposeAck() {
        try {
            if (!raft.isLeader() || !sm.leaderReady()) return;
            long upTo = dispatcher.ackable();
            long oldest = sm.oldestUnacked();
            if (oldest < 0 || oldest > upTo || upTo <= lastAckProposed) return;
            byte[] cmd = new Codec.Out().str("").i64(0).u8(Op.OUTBOX_ACK.code).i64(upTo).done();
            CompletableFuture<RaftMessage.ClientReply> f = raft.submit(cmd, false);
            RaftMessage.ClientReply r = f.get(5, TimeUnit.SECONDS);
            if (r.status() == RaftMessage.ClientReply.Status.OK) lastAckProposed = upTo;
        } catch (Exception e) {
            LOG.log(Level.FINE, "outbox ack failed", e);
        }
    }

    /** Stops the node. The rest of the cluster carries on (and elects a new leader if this was it). */
    @Override
    public void close() {
        housekeeping.shutdownNow();
        moWorkers.shutdownNow();
        raft.close();
        dispatcher.close();
    }
}
