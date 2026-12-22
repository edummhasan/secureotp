package bd.secureotp.cluster.raft;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.UnaryOperator;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * One member of a Raft group (Ongaro and Ousterhout, "In Search of an Understandable Consensus Algorithm", and
 * Ongaro's thesis "Consensus: Bridging Theory and Practice"), in plain Java.
 *
 * <p>What it guarantees: a command is applied on every node in the same position of the log, once a majority of
 * voters has stored it on disk; a node that crashes and comes back catches up; any minority of voters may fail
 * (1 of 3, 2 of 5) and the group goes on, with a new leader elected in well under a second.
 *
 * <p>Features:
 * <ul>
 * <li>Elections with pre-vote, leader stickiness and check-quorum: a node that was cut off cannot depose a healthy
 *     leader, and an isolated old leader steps down and can commit nothing.</li>
 * <li>Replication with batching, group fsync, conflict-term hints, and backpressure on the leader.</li>
 * <li>Snapshots and log compaction: after {@link RaftConfig#snapshotThreshold()} entries the state machine's state is
 *     saved and the log it covers dropped; a follower too far behind gets the snapshot in chunks.</li>
 * <li>Membership changes one node at a time (thesis section 4.1): a new node joins as a learner, catches up, then
 *     becomes a voter; nodes can be removed, the leader included.</li>
 * <li>Linearizable reads without log entries (ReadIndex, thesis section 6.4): the leader confirms with a heartbeat
 *     round that it is still leader, waits until it has applied what was committed, then answers.</li>
 * </ul>
 *
 * <p>Threads: a ticker drives elections and heartbeats; RPCs go out on a pool and their replies come back on
 * transport threads; one applier thread hands committed entries, snapshots and reads to the {@link StateMachine} in
 * order; membership changes run on their own thread. Raft state is guarded by one {@link ReentrantLock}.
 */
public final class RaftNode implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(RaftNode.class.getName());

    public enum Role { FOLLOWER, CANDIDATE, LEADER }

    /** A point-in-time view for status pages, metrics and tests. */
    public record Status(String id, Role role, long term, String leaderId, long lastIndex, long commitIndex,
                         long lastApplied, long snapshotIndex, ClusterConfig config, Map<String, Long> matchIndex,
                         long elections, long appliedCount, long snapshotsTaken, long snapshotsInstalled,
                         long readsServed, long busyRejections) {}

    private record Pending(long term, CompletableFuture<RaftMessage.ClientReply> future) {}

    private record PendingRead(long readIndex, long round, byte[] query, CompletableFuture<RaftMessage.ClientReply> future) {}

    private final String id;
    private final ClusterConfig bootstrap;
    private final RaftConfig cfg;
    private final RaftStorage storage;
    private final Transport transport;
    private final StateMachine sm;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition wake = lock.newCondition();
    private Role role = Role.FOLLOWER;
    private String leaderId;
    private long commitIndex;
    private volatile long lastApplied;
    private long electionDeadline;
    private long lastBroadcast;
    private long lastLeaderContact;
    private long becameLeaderAt;
    private long leaderReadyIndex = -1;
    private boolean followerNoticePending;
    private ClusterConfig config;
    private long configIndex;
    private final Map<String, Long> nextIndex = new HashMap<>();
    private final Map<String, Long> matchIndex = new HashMap<>();
    private final Map<String, Long> lastAck = new HashMap<>();
    private final Map<String, Long> peerRound = new HashMap<>();
    private final Map<String, long[]> snapshotSend = new HashMap<>();     // peer -> {snapshot index, offset}
    private long heartbeatRound;
    private final Map<Long, Pending> pending = new HashMap<>();
    private final List<PendingRead> reads = new ArrayList<>();
    private final List<PendingRead> readyReads = new ArrayList<>();
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();
    private long incomingIndex = -1;
    private ByteArrayOutputStream incoming;
    private Snapshot pendingRestore;
    private final Semaphore admission;
    private final LongAdder elections = new LongAdder();
    private final LongAdder applied = new LongAdder();
    private final LongAdder snapshotsTaken = new LongAdder();
    private final LongAdder snapshotsInstalled = new LongAdder();
    private final LongAdder readsServed = new LongAdder();
    private final LongAdder busy = new LongAdder();

    private final ScheduledExecutorService ticker;
    private final ExecutorService rpc;
    private final ExecutorService admin;
    private final Thread applier;
    private volatile boolean running;

    /** A member of a fixed initial cluster of these ids (in-memory tests; no addresses). */
    public RaftNode(String id, List<String> allNodes, RaftConfig cfg, RaftStorage storage, Transport transport,
                    StateMachine sm) {
        this(id, ClusterConfig.ofIds(allNodes), cfg, storage, transport, sm);
    }

    /**
     * @param bootstrap the initial cluster, used only while the node's log and snapshot hold no config yet. All
     *                  founding nodes must be given the same one. A node that will join a running cluster gets
     *                  {@link ClusterConfig#empty()}: it never campaigns and waits for the leader to add it.
     */
    public RaftNode(String id, ClusterConfig bootstrap, RaftConfig cfg, RaftStorage storage, Transport transport,
                    StateMachine sm) {
        this.id = id;
        this.bootstrap = bootstrap;
        this.cfg = cfg;
        this.storage = storage;
        this.transport = transport;
        this.sm = sm;
        this.admission = new Semaphore(cfg.maxPending());
        this.ticker = Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "raft-tick-" + id));
        this.rpc = Executors.newCachedThreadPool(r -> daemon(r, "raft-rpc-" + id));
        this.admin = Executors.newSingleThreadExecutor(r -> daemon(r, "raft-admin-" + id));
        this.applier = daemon(this::applyLoop, "raft-apply-" + id);
    }

    private static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        return t;
    }

    /** Joins the group: restores the latest snapshot, answers RPCs and starts the election timer. */
    public void start() {
        Snapshot s;
        lock.lock();
        try {
            s = storage.snapshot();
            if (s != null) {
                commitIndex = s.lastIndex();
                lastApplied = s.lastIndex();
            }
            recomputeConfig();
            resetElectionDeadline();
            running = true;
        } finally {
            lock.unlock();
        }
        if (s != null) sm.restore(s.lastIndex(), s.data());
        transport.serve(this::handle);
        applier.start();
        ticker.scheduleWithFixedDelay(this::tick, 0, cfg.tick().toMillis(), TimeUnit.MILLISECONDS);
        LOG.info(() -> id + " started: term " + storage.currentTerm() + ", log " + storage.snapshotIndex() + ".."
                + storage.lastIndex() + ", " + config);
    }

    public String id() {
        return id;
    }

    public boolean isLeader() {
        lock.lock();
        try {
            return role == Role.LEADER;
        } finally {
            lock.unlock();
        }
    }

    public String leaderId() {
        lock.lock();
        try {
            return leaderId;
        } finally {
            lock.unlock();
        }
    }

    public ClusterConfig config() {
        lock.lock();
        try {
            return config;
        } finally {
            lock.unlock();
        }
    }

    public Status status() {
        lock.lock();
        try {
            return new Status(id, role, storage.currentTerm(), leaderId, storage.lastIndex(), commitIndex, lastApplied,
                    storage.snapshotIndex(), config, role == Role.LEADER ? new LinkedHashMap<>(matchIndex) : Map.of(),
                    elections.sum(), applied.sum(), snapshotsTaken.sum(), snapshotsInstalled.sum(), readsServed.sum(), busy.sum());
        } finally {
            lock.unlock();
        }
    }

    // ------------------------------------------------------------------ membership bookkeeping

    private List<String> peers() {
        List<String> p = new ArrayList<>(config.members());
        p.remove(id);
        return p;
    }

    private int majority() {
        return config.majority();
    }

    /** Voters (self included if it is one) for which the test holds. */
    private int countVoters(java.util.function.Predicate<String> peerTest) {
        int n = 0;
        for (String v : config.voters().keySet()) if (v.equals(id) || peerTest.test(v)) n++;
        return n;
    }

    private void recomputeConfig() {
        ClusterConfig c = null;
        long ci = 0;
        for (long i = storage.lastIndex(); i > storage.snapshotIndex(); i--) {
            LogEntry e = storage.entry(i);
            if (e.type() == LogEntry.Type.CONFIG) {
                c = ClusterConfig.decode(e.data());
                ci = i;
                break;
            }
        }
        if (c == null) {
            Snapshot s = storage.snapshot();
            if (s != null) {
                c = s.config();
                ci = s.lastIndex();
            } else {
                c = bootstrap;
            }
        }
        setConfig(c, ci);
    }

    /** The config in force at an index (for a snapshot taken there). */
    private ClusterConfig configAt(long index) {
        for (long i = index; i > storage.snapshotIndex(); i--) {
            LogEntry e = storage.entry(i);
            if (e.type() == LogEntry.Type.CONFIG) return ClusterConfig.decode(e.data());
        }
        Snapshot s = storage.snapshot();
        return s != null ? s.config() : bootstrap;
    }

    private void setConfig(ClusterConfig c, long index) {
        boolean changed = !c.equals(config);
        config = c;
        configIndex = index;
        if (role == Role.LEADER) {
            long now = System.nanoTime();
            for (String p : peers()) {
                nextIndex.putIfAbsent(p, storage.lastIndex() + 1);
                matchIndex.putIfAbsent(p, 0L);
                lastAck.putIfAbsent(p, now);
            }
            Set<String> members = c.members();
            nextIndex.keySet().retainAll(members);
            matchIndex.keySet().retainAll(members);
            lastAck.keySet().retainAll(members);
            peerRound.keySet().retainAll(members);
            snapshotSend.keySet().retainAll(members);
        }
        if (changed) {
            transport.updateAddresses(c.addresses());
            LOG.info(() -> id + ": cluster is now " + c + " (entry " + index + ")");
        }
    }

    private void appendLocal(List<LogEntry> entries) {
        if (entries.isEmpty()) return;
        long first = storage.lastIndex() + 1;
        storage.append(entries);
        for (int i = entries.size() - 1; i >= 0; i--) {
            if (entries.get(i).type() == LogEntry.Type.CONFIG) {
                setConfig(ClusterConfig.decode(entries.get(i).data()), first + i);
                break;
            }
        }
    }

    // ------------------------------------------------------------------ client commands

    /**
     * Replicates a command and completes when it has been applied (with its result), or at once with NOT_LEADER /
     * BUSY. A follower forwards the command to the leader (one hop) when forward is true.
     *
     * <p>NOT_LEADER after acceptance means the outcome is unknown (leadership changed before the command
     * was applied): clients retry with the same request id, and the state machine drops duplicates.
     */
    public CompletableFuture<RaftMessage.ClientReply> submit(byte[] command, boolean forward) {
        String leader;
        lock.lock();
        try {
            if (!running) return done(RaftMessage.ClientReply.notLeader(null));
            if (role == Role.LEADER) return appendAsLeader(command);
            leader = leaderId;
        } finally {
            lock.unlock();
        }
        return forward(leader, forward, new RaftMessage.ClientCommand(command));
    }

    /**
     * A linearizable read-only query (ReadIndex): no log entry, one heartbeat round. A follower forwards it to the
     * leader when forward is true.
     */
    public CompletableFuture<RaftMessage.ClientReply> read(byte[] query, boolean forward) {
        String leader;
        lock.lock();
        try {
            if (!running) return done(RaftMessage.ClientReply.notLeader(null));
            if (role == Role.LEADER) {
                if (commitIndex < leaderReadyIndex) {
                    busy.increment();
                    return done(RaftMessage.ClientReply.busy("leader is starting"));
                }
                CompletableFuture<RaftMessage.ClientReply> f = new CompletableFuture<>();
                PendingRead r = new PendingRead(commitIndex, ++heartbeatRound, query, f);
                if (countVoters(p -> false) >= majority()) {
                    readyReads.add(r);
                    wake.signalAll();
                } else {
                    reads.add(r);
                    rpc.execute(this::broadcast);
                }
                return f;
            }
            leader = leaderId;
        } finally {
            lock.unlock();
        }
        return forward(leader, forward, new RaftMessage.ClientQuery(query));
    }

    private CompletableFuture<RaftMessage.ClientReply> forward(String leader, boolean forward, RaftMessage m) {
        if (!forward || leader == null || leader.equals(id)) return done(RaftMessage.ClientReply.notLeader(leader));
        return transport.send(leader, m, cfg.forwardTimeout())
                .thenApply(r -> r instanceof RaftMessage.ClientReply c ? c : RaftMessage.ClientReply.notLeader(leader))
                .exceptionally(e -> RaftMessage.ClientReply.notLeader(null));
    }

    private static CompletableFuture<RaftMessage.ClientReply> done(RaftMessage.ClientReply r) {
        return CompletableFuture.completedFuture(r);
    }

    private CompletableFuture<RaftMessage.ClientReply> appendAsLeader(byte[] command) {
        String refused;
        try {
            refused = sm.admit(command);
        } catch (RuntimeException e) {
            return done(RaftMessage.ClientReply.error(e));
        }
        if (refused != null) {
            busy.increment();
            return done(RaftMessage.ClientReply.busy(refused));
        }
        if (!admission.tryAcquire()) {
            busy.increment();
            return done(RaftMessage.ClientReply.busy("leader overloaded"));
        }
        byte[] stamped;
        try {
            stamped = sm.beforeAppend(command);
        } catch (RuntimeException e) {
            admission.release();
            return done(RaftMessage.ClientReply.error(e));
        }
        CompletableFuture<RaftMessage.ClientReply> f = new CompletableFuture<>();
        f.whenComplete((r, e) -> admission.release());
        appendAndTrack(LogEntry.command(storage.currentTerm(), stamped), f);
        return f;
    }

    private void appendAndTrack(LogEntry e, CompletableFuture<RaftMessage.ClientReply> f) {
        appendLocal(List.of(e));
        pending.put(storage.lastIndex(), new Pending(e.term(), f));
        if (peers().isEmpty()) advanceCommit();
        else rpc.execute(this::broadcast);
    }

    // ------------------------------------------------------------------ membership changes

    /**
     * Adds a node ("add", with its address) or removes one ("remove"). Runs on the leader; a follower forwards
     * when forward is true. Adding: the node joins as a learner, catches up, then becomes a voter.
     */
    public CompletableFuture<RaftMessage.ClientReply> changeMembership(String op, String nodeId, String address, boolean forward) {
        String leader;
        lock.lock();
        try {
            if (!running) return done(RaftMessage.ClientReply.notLeader(null));
            leader = leaderId;
            if (role == Role.LEADER) {
                CompletableFuture<RaftMessage.ClientReply> f = new CompletableFuture<>();
                admin.execute(() -> f.complete(runMembership(op, nodeId, address)));
                return f;
            }
        } finally {
            lock.unlock();
        }
        return forward(leader, forward, new RaftMessage.AdminRequest(op, nodeId, address));
    }

    private RaftMessage.ClientReply runMembership(String op, String nodeId, String address) {
        try {
            switch (op) {
                case "add" -> {
                    if (address == null || address.isBlank()) throw new IllegalArgumentException("address needed");
                    proposeConfig(c -> {
                        if (c.contains(nodeId)) throw new IllegalArgumentException(nodeId + " is already a member");
                        return c.withLearner(nodeId, address);
                    });
                    long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
                    while (true) {
                        lock.lock();
                        try {
                            if (role != Role.LEADER) return RaftMessage.ClientReply.notLeader(leaderId);
                            Long m = matchIndex.get(nodeId);
                            if (m != null && m >= commitIndex - cfg.maxBatch()) break;
                        } finally {
                            lock.unlock();
                        }
                        if (System.nanoTime() > end) {
                            proposeConfig(c -> c.without(nodeId));
                            throw new IllegalStateException(nodeId + " did not catch up within 60 s; not added");
                        }
                        Thread.sleep(20);
                    }
                    proposeConfig(c -> c.promote(nodeId));
                    return RaftMessage.ClientReply.ok(("added " + nodeId).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
                case "remove" -> {
                    proposeConfig(c -> {
                        if (!c.contains(nodeId)) throw new IllegalArgumentException(nodeId + " is not a member");
                        if (c.isVoter(nodeId) && c.voters().size() == 1) throw new IllegalArgumentException("cannot remove the last voter");
                        return c.without(nodeId);
                    });
                    return RaftMessage.ClientReply.ok(("removed " + nodeId).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
                default -> throw new IllegalArgumentException("unknown membership operation " + op);
            }
        } catch (NotLeader e) {
            return RaftMessage.ClientReply.notLeader(e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return RaftMessage.ClientReply.error(e);
        } catch (Exception e) {
            return RaftMessage.ClientReply.error(e);
        }
    }

    private static final class NotLeader extends Exception {
        NotLeader(String hint) {
            super(hint, null, false, false);
        }
    }

    /** Appends one config change and waits until it is committed. One change at a time. */
    private void proposeConfig(UnaryOperator<ClusterConfig> change) throws Exception {
        CompletableFuture<RaftMessage.ClientReply> f = new CompletableFuture<>();
        lock.lock();
        try {
            if (role != Role.LEADER) throw new NotLeader(leaderId);
            if (commitIndex < leaderReadyIndex) throw new IllegalStateException("leader is starting; try again");
            if (configIndex > commitIndex) throw new IllegalStateException("another membership change is in progress");
            ClusterConfig next = change.apply(config);
            appendAndTrack(LogEntry.config(storage.currentTerm(), next), f);
        } finally {
            lock.unlock();
        }
        RaftMessage.ClientReply r = f.get(20, TimeUnit.SECONDS);
        if (r.status() == RaftMessage.ClientReply.Status.NOT_LEADER) throw new NotLeader(r.leaderHint());
        if (r.status() != RaftMessage.ClientReply.Status.OK) throw new IllegalStateException("config change failed: " + r.errorMessage());
    }

    // ------------------------------------------------------------------ timers

    private void tick() {
        try {
            boolean broadcast = false;
            lock.lock();
            try {
                if (!running) return;
                long now = System.nanoTime();
                if (role == Role.LEADER) {
                    if (now - lastBroadcast >= cfg.heartbeat().toNanos()) broadcast = true;
                    if (majority() > 1 && now - becameLeaderAt > cfg.electionTimeoutMax().toNanos()
                            && countVoters(p -> {
                                Long t = lastAck.get(p);
                                return t != null && now - t < cfg.electionTimeoutMax().toNanos();
                            }) < majority()) {
                        LOG.warning(() -> id + " lost contact with a majority; stepping down in term " + storage.currentTerm());
                        becomeFollower(storage.currentTerm(), null);
                    }
                } else if (now >= electionDeadline) {
                    if (config.isVoter(id)) startElection();
                    else resetElectionDeadline();                // learners and removed nodes never campaign
                }
            } finally {
                lock.unlock();
            }
            if (broadcast) broadcast();
        } catch (RuntimeException e) {
            LOG.log(Level.SEVERE, id + " tick failed", e);
        }
    }

    private void resetElectionDeadline() {
        long min = cfg.electionTimeoutMin().toNanos(), max = cfg.electionTimeoutMax().toNanos();
        electionDeadline = System.nanoTime() + min + ThreadLocalRandom.current().nextLong(max - min + 1);
    }

    // ------------------------------------------------------------------ elections

    /** Pre-vote first: ask whether we would win, without raising anybody's term. */
    private void startElection() {
        resetElectionDeadline();
        if (majority() <= 1) {
            startRealElection();
            return;
        }
        long term = storage.currentTerm();
        AtomicInteger votes = new AtomicInteger(1);
        RaftMessage.RequestVote req = new RaftMessage.RequestVote(term + 1, id, storage.lastIndex(),
                storage.termAt(storage.lastIndex()), true);
        for (String p : config.voters().keySet()) {
            if (p.equals(id)) continue;
            rpc.execute(() -> transport.send(p, req, cfg.rpcTimeout()).whenComplete((r, e) -> {
                if (!(r instanceof RaftMessage.VoteReply v)) return;
                lock.lock();
                try {
                    if (v.term() > storage.currentTerm()) {
                        becomeFollower(v.term(), null);
                    } else if (role != Role.LEADER && storage.currentTerm() == term && v.granted()
                            && votes.incrementAndGet() == majority()) {
                        startRealElection();
                    }
                } finally {
                    lock.unlock();
                }
            }));
        }
    }

    private void startRealElection() {
        long term = storage.currentTerm() + 1;
        storage.saveTermAndVote(term, id);
        role = Role.CANDIDATE;
        leaderId = null;
        elections.increment();
        resetElectionDeadline();
        if (majority() <= 1) {
            becomeLeader();
            return;
        }
        AtomicInteger votes = new AtomicInteger(1);
        RaftMessage.RequestVote req = new RaftMessage.RequestVote(term, id, storage.lastIndex(),
                storage.termAt(storage.lastIndex()), false);
        for (String p : config.voters().keySet()) {
            if (p.equals(id)) continue;
            rpc.execute(() -> transport.send(p, req, cfg.rpcTimeout()).whenComplete((r, e) -> {
                if (!(r instanceof RaftMessage.VoteReply v)) return;
                lock.lock();
                try {
                    if (v.term() > storage.currentTerm()) {
                        becomeFollower(v.term(), null);
                    } else if (role == Role.CANDIDATE && storage.currentTerm() == term && v.granted()
                            && votes.incrementAndGet() == majority()) {
                        becomeLeader();
                    }
                } finally {
                    lock.unlock();
                }
            }));
        }
    }

    private void becomeLeader() {
        role = Role.LEADER;
        leaderId = id;
        long now = System.nanoTime();
        becameLeaderAt = now;
        nextIndex.clear();
        matchIndex.clear();
        lastAck.clear();
        peerRound.clear();
        snapshotSend.clear();
        for (String p : peers()) {
            nextIndex.put(p, storage.lastIndex() + 1);
            matchIndex.put(p, 0L);
            lastAck.put(p, now);
        }
        appendLocal(List.of(LogEntry.noop(storage.currentTerm())));   // commits entries of earlier terms
        leaderReadyIndex = storage.lastIndex();
        LOG.info(() -> id + " is leader for term " + storage.currentTerm());
        if (peers().isEmpty()) advanceCommit();
        else rpc.execute(this::broadcast);
    }

    /** Steps down (or stays follower) in the given term; fails requests whose outcome this node can no longer report. */
    private void becomeFollower(long term, String leader) {
        if (term > storage.currentTerm()) storage.saveTermAndVote(term, null);
        if (role == Role.LEADER) followerNoticePending = true;
        if (role != Role.FOLLOWER) resetElectionDeadline();
        role = Role.FOLLOWER;
        leaderId = leader;
        leaderReadyIndex = -1;
        inFlight.clear();
        snapshotSend.clear();
        for (Pending p : pending.values()) p.future().complete(RaftMessage.ClientReply.notLeader(leader));
        pending.clear();
        for (PendingRead r : reads) r.future().complete(RaftMessage.ClientReply.notLeader(leader));
        for (PendingRead r : readyReads) r.future().complete(RaftMessage.ClientReply.notLeader(leader));
        reads.clear();
        readyReads.clear();
        wake.signalAll();
    }

    // ------------------------------------------------------------------ replication (leader)

    private void broadcast() {
        List<String> targets;
        lock.lock();
        try {
            if (role != Role.LEADER) return;
            lastBroadcast = System.nanoTime();
            targets = peers();
        } finally {
            lock.unlock();
        }
        for (String p : targets) replicate(p);
    }

    private void replicate(String peer) {
        if (!inFlight.add(peer)) return;                 // one request per follower at a time
        RaftMessage req;
        long term, round;
        lock.lock();
        try {
            if (role != Role.LEADER || !running || !config.contains(peer)) {
                inFlight.remove(peer);
                return;
            }
            term = storage.currentTerm();
            round = heartbeatRound;
            long next = nextIndex.getOrDefault(peer, storage.lastIndex() + 1);
            if (next <= storage.snapshotIndex()) {
                Snapshot s = storage.snapshot();
                long[] st = snapshotSend.get(peer);
                if (st == null || st[0] != s.lastIndex()) {
                    st = new long[] {s.lastIndex(), 0};
                    snapshotSend.put(peer, st);
                }
                int off = (int) st[1];
                int end = (int) Math.min(s.data().length, (long) off + cfg.snapshotChunk());
                req = new RaftMessage.InstallSnapshot(term, id, s.lastIndex(), s.lastTerm(), s.config().encode(), off,
                        Arrays.copyOfRange(s.data(), off, end), end == s.data().length);
            } else {
                long prev = next - 1;
                req = new RaftMessage.AppendEntries(term, id, prev, storage.termAt(prev),
                        storage.entries(next, cfg.maxBatch()), commitIndex);
            }
        } finally {
            lock.unlock();
        }
        final RaftMessage sent = req;
        transport.send(peer, sent, cfg.rpcTimeout()).whenComplete((r, e) -> {
            boolean more = false;
            lock.lock();
            try {
                inFlight.remove(peer);
                long replyTerm = r instanceof RaftMessage.AppendReply a ? a.term()
                        : r instanceof RaftMessage.InstallSnapshotReply s ? s.term() : -1;
                if (replyTerm < 0) return;
                if (replyTerm > storage.currentTerm()) {
                    becomeFollower(replyTerm, null);
                    return;
                }
                if (role != Role.LEADER || storage.currentTerm() != term || !config.contains(peer)) return;
                lastAck.put(peer, System.nanoTime());
                peerRound.merge(peer, round, Math::max);
                checkReads();
                if (r instanceof RaftMessage.AppendReply a) {
                    RaftMessage.AppendEntries ae = (RaftMessage.AppendEntries) sent;
                    if (a.success()) {
                        long match = Math.max(matchIndex.getOrDefault(peer, 0L), ae.prevIndex() + ae.entries().size());
                        matchIndex.put(peer, match);
                        nextIndex.put(peer, match + 1);
                        advanceCommit();
                        more = match < storage.lastIndex();
                    } else {
                        long next = nextIndex.getOrDefault(peer, 1L);
                        nextIndex.put(peer, Math.max(1, Math.min(next - 1, a.lastIndex() + 1)));
                        more = true;
                    }
                } else if (r instanceof RaftMessage.InstallSnapshotReply s) {
                    RaftMessage.InstallSnapshot is = (RaftMessage.InstallSnapshot) sent;
                    if (s.installed()) {
                        long match = Math.max(matchIndex.getOrDefault(peer, 0L), is.lastIndex());
                        matchIndex.put(peer, match);
                        nextIndex.put(peer, match + 1);
                        snapshotSend.remove(peer);
                        advanceCommit();
                        more = match < storage.lastIndex();
                    } else {
                        long[] st = snapshotSend.get(peer);
                        if (st != null && st[0] == is.lastIndex()) st[1] = s.nextOffset();
                        more = true;
                    }
                }
            } finally {
                lock.unlock();
            }
            if (more) rpc.execute(() -> replicate(peer));
        });
    }

    /** Commits the highest index of the current term stored on a majority of voters (Raft section 5.4.2). */
    private void advanceCommit() {
        long term = storage.currentTerm();
        for (long n = storage.lastIndex(); n > commitIndex; n--) {
            if (storage.termAt(n) != term) break;
            final long idx = n;
            int count = countVoters(p -> matchIndex.getOrDefault(p, 0L) >= idx);
            if (count >= majority()) {
                commitIndex = n;
                wake.signalAll();
                return;
            }
        }
    }

    /** Reads whose heartbeat round a majority has answered can be served once applied up to their read index. */
    private void checkReads() {
        if (reads.isEmpty()) return;
        for (Iterator<PendingRead> it = reads.iterator(); it.hasNext(); ) {
            PendingRead r = it.next();
            if (countVoters(p -> peerRound.getOrDefault(p, -1L) >= r.round()) >= majority()) {
                it.remove();
                readyReads.add(r);
                wake.signalAll();
            }
        }
    }

    // ------------------------------------------------------------------ RPC handlers

    private CompletableFuture<RaftMessage> handle(RaftMessage m) {
        if (!running) return new CompletableFuture<>();          // a stopped node answers nothing
        if (m instanceof RaftMessage.AppendEntries a) return CompletableFuture.completedFuture(onAppendEntries(a));
        if (m instanceof RaftMessage.RequestVote v) return CompletableFuture.completedFuture(onRequestVote(v));
        if (m instanceof RaftMessage.InstallSnapshot s) return CompletableFuture.completedFuture(onInstallSnapshot(s));
        if (m instanceof RaftMessage.ClientCommand c) return submit(c.command(), false).thenApply(r -> r);
        if (m instanceof RaftMessage.ClientQuery q) return read(q.query(), false).thenApply(r -> r);
        if (m instanceof RaftMessage.AdminRequest a) return changeMembership(a.op(), a.nodeId(), a.address(), false).thenApply(r -> r);
        return CompletableFuture.completedFuture(RaftMessage.ClientReply.error(new IllegalArgumentException("unexpected " + m)));
    }

    /** Common start of AppendEntries and InstallSnapshot: term check, follow the leader. Returns false if stale. */
    private boolean acceptLeader(long term, String leader) {
        if (term < storage.currentTerm()) return false;
        if (term > storage.currentTerm() || role != Role.FOLLOWER) becomeFollower(term, leader);
        leaderId = leader;
        lastLeaderContact = System.nanoTime();
        resetElectionDeadline();
        return true;
    }

    private RaftMessage.AppendReply onAppendEntries(RaftMessage.AppendEntries a) {
        lock.lock();
        try {
            if (!acceptLeader(a.term(), a.leaderId())) return new RaftMessage.AppendReply(storage.currentTerm(), false, storage.lastIndex());
            long term = storage.currentTerm();
            long prev = a.prevIndex(), prevTerm = a.prevTerm();
            List<LogEntry> entries = a.entries();
            long lastNew = a.prevIndex() + entries.size();
            long snap = storage.snapshotIndex();
            if (prev < snap) {                                  // the start is already in our snapshot (committed)
                long skip = snap - prev;
                if (skip >= entries.size()) return new RaftMessage.AppendReply(term, true, lastNew);
                prevTerm = entries.get((int) skip - 1).term();
                entries = entries.subList((int) skip, entries.size());
                prev = snap;
            }
            long last = storage.lastIndex();
            if (prev > last) return new RaftMessage.AppendReply(term, false, last);
            if (storage.termAt(prev) != prevTerm) {
                long conflictTerm = storage.termAt(prev), i = prev;
                long floor = Math.max(commitIndex, snap) + 1;
                while (i > floor && storage.termAt(i - 1) == conflictTerm) i--;
                return new RaftMessage.AppendReply(term, false, i - 1);
            }
            long index = prev;
            List<LogEntry> fresh = new ArrayList<>();
            for (LogEntry e : entries) {
                index++;
                if (!fresh.isEmpty() || index > storage.lastIndex()) {
                    fresh.add(e);
                } else if (storage.termAt(index) != e.term()) {
                    if (index <= commitIndex) throw new IllegalStateException("leader tried to overwrite a committed entry");
                    storage.truncateFrom(index);
                    if (configIndex >= index) recomputeConfig();
                    fresh.add(e);
                }
            }
            appendLocal(fresh);                                 // durable before we say yes
            if (a.leaderCommit() > commitIndex) {
                commitIndex = Math.max(commitIndex, Math.min(a.leaderCommit(), lastNew));
                wake.signalAll();
            }
            return new RaftMessage.AppendReply(term, true, lastNew);
        } finally {
            lock.unlock();
        }
    }

    private RaftMessage.InstallSnapshotReply onInstallSnapshot(RaftMessage.InstallSnapshot s) {
        lock.lock();
        try {
            if (!acceptLeader(s.term(), s.leaderId())) return new RaftMessage.InstallSnapshotReply(storage.currentTerm(), 0, false);
            long term = storage.currentTerm();
            if (s.lastIndex() <= commitIndex) {                // we already have (or will apply) that state
                incoming = null;
                return new RaftMessage.InstallSnapshotReply(term, 0, true);
            }
            if (s.offset() == 0) {
                incomingIndex = s.lastIndex();
                incoming = new ByteArrayOutputStream();
            }
            if (incoming == null || incomingIndex != s.lastIndex() || incoming.size() != s.offset()) {
                long expect = incoming != null && incomingIndex == s.lastIndex() ? incoming.size() : 0;
                return new RaftMessage.InstallSnapshotReply(term, expect, false);
            }
            incoming.writeBytes(s.chunk());
            if (!s.done()) return new RaftMessage.InstallSnapshotReply(term, incoming.size(), false);
            Snapshot snap = new Snapshot(s.lastIndex(), s.lastTerm(), ClusterConfig.decode(s.config()), incoming.toByteArray());
            incoming = null;
            storage.saveSnapshot(snap);
            recomputeConfig();
            commitIndex = Math.max(commitIndex, snap.lastIndex());
            pendingRestore = snap;
            snapshotsInstalled.increment();
            wake.signalAll();
            LOG.info(() -> id + " installed a snapshot up to entry " + snap.lastIndex() + " from " + s.leaderId());
            return new RaftMessage.InstallSnapshotReply(term, snap.data().length, true);
        } finally {
            lock.unlock();
        }
    }

    private RaftMessage.VoteReply onRequestVote(RaftMessage.RequestVote v) {
        lock.lock();
        try {
            long term = storage.currentTerm();
            long now = System.nanoTime();
            boolean leaderAlive = role == Role.LEADER
                    || (role == Role.FOLLOWER && leaderId != null && now - lastLeaderContact < cfg.electionTimeoutMin().toNanos());
            if (v.term() > term && leaderAlive) return new RaftMessage.VoteReply(term, false);   // stickiness
            if (v.term() < term) return new RaftMessage.VoteReply(term, false);
            long myLast = storage.lastIndex(), myLastTerm = storage.termAt(myLast);
            boolean upToDate = v.lastLogTerm() > myLastTerm || (v.lastLogTerm() == myLastTerm && v.lastLogIndex() >= myLast);
            if (v.preVote()) return new RaftMessage.VoteReply(term, upToDate && !leaderAlive);   // change nothing
            if (v.term() > term) {
                becomeFollower(v.term(), null);
                term = v.term();
            }
            String voted = storage.votedFor();
            if (upToDate && (voted == null || voted.equals(v.candidateId()))) {
                storage.saveTermAndVote(term, v.candidateId());
                resetElectionDeadline();
                return new RaftMessage.VoteReply(term, true);
            }
            return new RaftMessage.VoteReply(term, false);
        } finally {
            lock.unlock();
        }
    }

    // ------------------------------------------------------------------ applying

    private boolean readsRunnable() {
        for (PendingRead r : readyReads) if (r.readIndex() <= lastApplied) return true;
        return false;
    }

    private void applyLoop() {
        while (running) {
            List<LogEntry> batch = List.of();
            long first = 0;
            boolean notifyFollower;
            Snapshot restore;
            lock.lock();
            try {
                while (running && lastApplied >= commitIndex && !followerNoticePending && pendingRestore == null && !readsRunnable()) {
                    wake.await(100, TimeUnit.MILLISECONDS);
                }
                if (!running) return;
                notifyFollower = followerNoticePending;
                followerNoticePending = false;
                restore = pendingRestore;
                pendingRestore = null;
                if (restore == null && lastApplied < commitIndex) {
                    first = lastApplied + 1;
                    batch = storage.entries(first, (int) Math.min(1024, commitIndex - lastApplied));
                }
            } catch (InterruptedException e) {
                return;
            } finally {
                lock.unlock();
            }
            if (notifyFollower) safely(sm::onFollower);
            if (restore != null) {
                sm.restore(restore.lastIndex(), restore.data());
                lock.lock();
                try {
                    lastApplied = restore.lastIndex();
                } finally {
                    lock.unlock();
                }
                continue;
            }
            applyBatch(first, batch);
            serveReads();
            maybeSnapshot();
        }
    }

    private void applyBatch(long first, List<LogEntry> batch) {
        long index = first - 1;
        for (LogEntry e : batch) {
            index++;
            RaftMessage.ClientReply reply = null;
            switch (e.type()) {
                case NOOP -> {
                    long t = e.term();
                    boolean ready;
                    lock.lock();
                    try {
                        ready = role == Role.LEADER && leaderReadyIndex == index && storage.currentTerm() == t;
                    } finally {
                        lock.unlock();
                    }
                    if (ready) safely(() -> sm.onLeaderReady(t));
                }
                case CONFIG -> reply = RaftMessage.ClientReply.ok(new byte[0]);
                case COMMAND -> {
                    try {
                        reply = RaftMessage.ClientReply.ok(sm.apply(index, e.command()));
                    } catch (Exception ex) {
                        reply = RaftMessage.ClientReply.error(ex);
                    } catch (Error err) {
                        LOG.log(Level.SEVERE, id + " state machine failed at index " + index, err);
                        throw err;
                    }
                    applied.increment();
                }
            }
            Pending p;
            lock.lock();
            try {
                lastApplied = index;
                p = pending.remove(index);
            } finally {
                lock.unlock();
            }
            if (p != null) {
                p.future().complete(p.term() == e.term() && reply != null ? reply : RaftMessage.ClientReply.notLeader(null));
            }
            if (e.type() == LogEntry.Type.CONFIG) stepDownIfRemoved();
        }
    }

    /** A leader that has applied a config without itself steps down (thesis section 4.2.2); a new leader follows. */
    private void stepDownIfRemoved() {
        lock.lock();
        try {
            if (role == Role.LEADER && configIndex <= lastApplied && !config.isVoter(id)) {
                LOG.info(() -> id + " was removed from the cluster; stepping down");
                becomeFollower(storage.currentTerm(), null);
            }
        } finally {
            lock.unlock();
        }
    }

    private void serveReads() {
        List<PendingRead> now = new ArrayList<>();
        lock.lock();
        try {
            for (Iterator<PendingRead> it = readyReads.iterator(); it.hasNext(); ) {
                PendingRead r = it.next();
                if (r.readIndex() <= lastApplied) {
                    it.remove();
                    now.add(r);
                }
            }
        } finally {
            lock.unlock();
        }
        for (PendingRead r : now) {
            RaftMessage.ClientReply reply;
            try {
                reply = RaftMessage.ClientReply.ok(sm.query(r.query()));
            } catch (Exception e) {
                reply = RaftMessage.ClientReply.error(e);
            }
            readsServed.increment();
            r.future().complete(reply);
        }
    }

    private void maybeSnapshot() {
        if (cfg.snapshotThreshold() <= 0 || lastApplied - storage.snapshotIndex() < cfg.snapshotThreshold()) return;
        long at = lastApplied;
        byte[] data;
        try {
            data = sm.snapshot();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, id + " could not take a snapshot", e);
            return;
        }
        if (data == null) return;
        lock.lock();
        try {
            if (at <= storage.snapshotIndex()) return;
            storage.saveSnapshot(new Snapshot(at, storage.termAt(at), configAt(at), data));
            snapshotsTaken.increment();
        } finally {
            lock.unlock();
        }
        LOG.fine(() -> id + " took a snapshot at entry " + at + " (" + data.length + " bytes); log compacted");
    }

    private void safely(Runnable r) {
        try {
            r.run();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, id + " state machine callback failed", e);
        }
    }

    /** Stops this node (as a crash would, but tidily): no more RPCs, timers or applying. */
    @Override
    public void close() {
        lock.lock();
        try {
            if (!running && !applier.isAlive()) return;
            running = false;
            for (Pending p : pending.values()) p.future().complete(RaftMessage.ClientReply.notLeader(null));
            pending.clear();
            for (PendingRead r : reads) r.future().complete(RaftMessage.ClientReply.notLeader(null));
            for (PendingRead r : readyReads) r.future().complete(RaftMessage.ClientReply.notLeader(null));
            reads.clear();
            readyReads.clear();
            wake.signalAll();
        } finally {
            lock.unlock();
        }
        ticker.shutdownNow();
        rpc.shutdownNow();
        admin.shutdownNow();
        transport.close();
        try {
            applier.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        storage.close();
        LOG.info(() -> id + " stopped");
    }
}
