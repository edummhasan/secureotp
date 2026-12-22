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

import bd.secureotp.cluster.raft.ClusterConfig;
import bd.secureotp.cluster.raft.RaftConfig;
import bd.secureotp.cluster.raft.RaftMessage;
import bd.secureotp.cluster.raft.RaftNode;
import bd.secureotp.cluster.raft.RaftStorage;
import bd.secureotp.cluster.raft.Transport;
import bd.secureotp.platform.PlatformKeys;
import bd.secureotp.platform.SmsGateway;
import bd.secureotp.protocol.Tpdu;

/**
 * One node of the high-availability SecureOTP platform: a Raft member running the replicated platform, its own SMS
 * connection (used only while it is the leader), and the bank webhooks.
 *
 * <p>Run 3 nodes (survives 1 failure) or 5 (survives 2), ideally in different racks or data centres. Every node
 * must use the same master key (in production the same key file, in each node's key service). Banks connect with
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
    public record Config(String nodeId, ClusterConfig bootstrap, String shortCode, RaftConfig raft, double ratePerSecond,
                         double rateBurst, int smsLanes, int webhookLanes) {
        /** A founding member of a cluster of these node ids (addresses come from the transport). */
        public static Config of(String nodeId, List<String> nodes, String shortCode) {
            return of(nodeId, ClusterConfig.ofIds(nodes), shortCode);
        }

        /**
         * @param bootstrap the founding cluster (the same on every founding node), or {@link ClusterConfig#empty()}
         *                  for a node that will be added to a running cluster
         */
        public static Config of(String nodeId, ClusterConfig bootstrap, String shortCode) {
            return new Config(nodeId, bootstrap, shortCode, RaftConfig.defaults(), 0, 0, 8, 4);
        }

        public Config withRaft(RaftConfig r) {
            return new Config(nodeId, bootstrap, shortCode, r, ratePerSecond, rateBurst, smsLanes, webhookLanes);
        }

        public Config withRateLimit(double perSecond, double burst) {
            return new Config(nodeId, bootstrap, shortCode, raft, perSecond, burst, smsLanes, webhookLanes);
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
    private final Metrics metrics;

    public ClusterNode(Config config, Transport transport, RaftStorage storage, PlatformKeys keys, SmsGateway sms,
                       WebhookResolver webhooks, Clock wallClock) {
        this.config = config;
        this.sms = sms;
        this.dispatcher = new Dispatcher(config.nodeId(), sms, webhooks, config.smsLanes(), config.webhookLanes());
        this.sm = new PlatformStateMachine(keys, config.shortCode(), wallClock,
                new RateLimiter(config.ratePerSecond(), config.rateBurst()), dispatcher);
        this.raft = new RaftNode(config.nodeId(), config.bootstrap(), config.raft(), storage, transport, sm);
        this.metrics = new Metrics(config.nodeId());
        registerMetrics();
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

    /** Prometheus metrics of this node (GET /metrics on the status server). */
    public Metrics metrics() {
        return metrics;
    }

    private void registerMetrics() {
        metrics.gauge("sotp_raft_term", "Current Raft term", () -> raft.status().term());
        metrics.gauge("sotp_raft_is_leader", "1 if this node is the leader", () -> raft.isLeader() ? 1 : 0);
        metrics.gauge("sotp_raft_last_index", "Last log index", () -> raft.status().lastIndex());
        metrics.gauge("sotp_raft_commit_index", "Commit index", () -> raft.status().commitIndex());
        metrics.gauge("sotp_raft_applied_index", "Last applied index", () -> raft.status().lastApplied());
        metrics.gauge("sotp_raft_snapshot_index", "Index of the latest snapshot", () -> raft.status().snapshotIndex());
        metrics.gauge("sotp_raft_voters", "Voters in the cluster config", () -> raft.status().config().voters().size());
        metrics.gauge("sotp_raft_learners", "Learners in the cluster config", () -> raft.status().config().learners().size());
        metrics.gauge("sotp_raft_elections_total", "Elections this node started", () -> raft.status().elections());
        metrics.gauge("sotp_raft_commands_applied_total", "Commands applied", () -> raft.status().appliedCount());
        metrics.gauge("sotp_raft_snapshots_taken_total", "Snapshots taken", () -> raft.status().snapshotsTaken());
        metrics.gauge("sotp_raft_snapshots_installed_total", "Snapshots installed from the leader", () -> raft.status().snapshotsInstalled());
        metrics.gauge("sotp_raft_reads_total", "Read-only queries served (ReadIndex)", () -> raft.status().readsServed());
        metrics.gauge("sotp_raft_busy_total", "Requests refused as busy or rate limited", () -> raft.status().busyRejections());
        metrics.gauge("sotp_raft_max_follower_lag", "Largest gap between the leader's log and a follower's (leader only)", () -> {
            RaftNode.Status s = raft.status();
            long lag = 0;
            for (long m : s.matchIndex().values()) lag = Math.max(lag, s.lastIndex() - m);
            return lag;
        });
        metrics.gauge("sotp_outbox_entries", "Log entries whose messages are not yet confirmed sent", sm::outboxSize);
        metrics.gauge("sotp_sms_sent_total", "SMS sent by this node", () -> dispatcher.smsSent.sum());
        metrics.gauge("sotp_webhooks_sent_total", "Webhooks sent by this node", () -> dispatcher.webhooksSent.sum());
        metrics.gauge("sotp_send_retries_total", "Send retries", () -> dispatcher.retries.sum());
        metrics.gauge("sotp_send_dropped_total", "Messages given up after all retries", () -> dispatcher.dropped.sum());
        metrics.gauge("sotp_mo_received_total", "MO segments received by this node", moReceived::sum);
    }

    /**
     * Adds a node to the running cluster (it catches up as a learner, then votes) or removes one. Any node accepts
     * the request and passes it to the leader.
     */
    public CompletableFuture<RaftMessage.ClientReply> changeMembership(String op, String nodeId, String address) {
        return raft.changeMembership(op, nodeId, address, true);
    }

    /**
     * A {@link ClusterClient} that enters the cluster through this node (which forwards to the leader): for services
     * running inside the node's process, such as the bank API server.
     */
    public ClusterClient localClient(WebhookResolver.Directory webhooks) {
        bd.secureotp.cluster.raft.Transport local = new bd.secureotp.cluster.raft.Transport() {
            @Override
            public void serve(java.util.function.Function<RaftMessage, CompletableFuture<RaftMessage>> handler) {}

            @Override
            public CompletableFuture<RaftMessage> send(String nodeId, RaftMessage m, Duration timeout) {
                CompletableFuture<RaftMessage.ClientReply> f;
                if (m instanceof RaftMessage.ClientCommand c) f = raft.submit(c.command(), true);
                else if (m instanceof RaftMessage.ClientQuery q) f = raft.read(q.query(), true);
                else if (m instanceof RaftMessage.AdminRequest a) f = raft.changeMembership(a.op(), a.nodeId(), a.address(), true);
                else return CompletableFuture.failedFuture(new IllegalArgumentException("unexpected " + m));
                return f.thenApply(r -> (RaftMessage) r).orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS);
            }

            @Override
            public void close() {}
        };
        return new ClusterClient(local, List.of(config.nodeId()), webhooks);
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
