package bd.secureotp.cluster.raft;

import java.util.ArrayList;
import java.util.HashMap;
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
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * One member of a Raft group (Ongaro and Ousterhout, "In Search of an Understandable Consensus Algorithm"), in
 * plain Java.
 *
 * <p>What it guarantees: a command is applied on every node in the same position of the log, once a majority has
 * stored it on disk; a node that crashes and comes back catches up; any minority of nodes may fail (1 of 3, 2 of 5)
 * and the group goes on, with a new leader elected in well under a second.
 *
 * <p>Threads: a ticker thread drives elections and heartbeats; RPCs go out on a pool and their replies come back on
 * transport threads; one applier thread hands committed entries to the {@link StateMachine} in order. Shared Raft
 * state is guarded by one {@link ReentrantLock}; nothing slow (disk aside) happens while holding it.
 *
 * <p>Additions to the paper's core: leader stickiness (a follower that hears from a live leader ignores vote
 * requests, so a node that was cut off cannot depose a healthy leader when it returns), check-quorum (a leader that
 * cannot reach a majority steps down, so an isolated old leader stops accepting work), conflict-term hints for fast
 * log repair, batching with group fsync, and backpressure on the leader.
 */
public final class RaftNode implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(RaftNode.class.getName());

    public enum Role { FOLLOWER, CANDIDATE, LEADER }

    /** A point-in-time view for status pages and tests. */
    public record Status(String id, Role role, long term, String leaderId, long lastIndex, long commitIndex,
                         long lastApplied, Map<String, Long> matchIndex, long elections, long appliedCount) {}

    private record Pending(long term, CompletableFuture<RaftMessage.ClientReply> future) {}

    private final String id;
    private final List<String> peers;
    private final RaftConfig cfg;
    private final RaftStorage storage;
    private final Transport transport;
    private final StateMachine sm;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition commitAdvanced = lock.newCondition();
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
    private final Map<String, Long> nextIndex = new HashMap<>();
    private final Map<String, Long> matchIndex = new HashMap<>();
    private final Map<String, Long> lastAck = new HashMap<>();
    private final Map<Long, Pending> pending = new HashMap<>();
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();
    private final Semaphore admission;
    private final LongAdder elections = new LongAdder();
    private final LongAdder applied = new LongAdder();

    private final ScheduledExecutorService ticker;
    private final ExecutorService rpc;
    private final Thread applier;
    private volatile boolean running;

    public RaftNode(String id, List<String> allNodes, RaftConfig cfg, RaftStorage storage, Transport transport,
                    StateMachine sm) {
        if (!allNodes.contains(id)) throw new IllegalArgumentException(id + " is not in the node list");
        this.id = id;
        this.peers = allNodes.stream().filter(n -> !n.equals(id)).toList();
        this.cfg = cfg;
        this.storage = storage;
        this.transport = transport;
        this.sm = sm;
        this.admission = new Semaphore(cfg.maxPending());
        this.ticker = Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "raft-tick-" + id));
        this.rpc = Executors.newCachedThreadPool(r -> daemon(r, "raft-rpc-" + id));
        this.applier = daemon(this::applyLoop, "raft-apply-" + id);
    }

    private static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        return t;
    }

    /** Joins the group: answers RPCs and starts the election timer. */
    public void start() {
        running = true;
        lock.lock();
        try {
            resetElectionDeadline();
        } finally {
            lock.unlock();
        }
        transport.serve(this::handle);
        applier.start();
        ticker.scheduleWithFixedDelay(this::tick, 0, cfg.tick().toMillis(), TimeUnit.MILLISECONDS);
        LOG.info(() -> id + " started: term " + storage.currentTerm() + ", " + storage.lastIndex() + " log entries");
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

    public Status status() {
        lock.lock();
        try {
            return new Status(id, role, storage.currentTerm(), leaderId, storage.lastIndex(), commitIndex, lastApplied,
                    role == Role.LEADER ? new LinkedHashMap<>(matchIndex) : Map.of(), elections.sum(), applied.sum());
        } finally {
            lock.unlock();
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
            if (!running) return CompletableFuture.completedFuture(RaftMessage.ClientReply.notLeader(null));
            if (role == Role.LEADER) return appendAsLeader(command);
            leader = leaderId;
        } finally {
            lock.unlock();
        }
        if (!forward || leader == null || leader.equals(id)) {
            return CompletableFuture.completedFuture(RaftMessage.ClientReply.notLeader(leader));
        }
        return transport.send(leader, new RaftMessage.ClientCommand(command), cfg.forwardTimeout())
                .thenApply(r -> r instanceof RaftMessage.ClientReply c ? c : RaftMessage.ClientReply.notLeader(leader))
                .exceptionally(e -> RaftMessage.ClientReply.notLeader(null));
    }

    private CompletableFuture<RaftMessage.ClientReply> appendAsLeader(byte[] command) {
        String refused;
        try {
            refused = sm.admit(command);
        } catch (RuntimeException e) {
            return CompletableFuture.completedFuture(RaftMessage.ClientReply.error(e));
        }
        if (refused != null) return CompletableFuture.completedFuture(RaftMessage.ClientReply.busy(refused));
        if (!admission.tryAcquire()) {
            return CompletableFuture.completedFuture(RaftMessage.ClientReply.busy("leader overloaded"));
        }
        byte[] stamped;
        try {
            stamped = sm.beforeAppend(command);
        } catch (RuntimeException e) {
            admission.release();
            return CompletableFuture.completedFuture(RaftMessage.ClientReply.error(e));
        }
        long term = storage.currentTerm();
        storage.append(List.of(new LogEntry(term, stamped)));
        long index = storage.lastIndex();
        CompletableFuture<RaftMessage.ClientReply> f = new CompletableFuture<>();
        f.whenComplete((r, e) -> admission.release());
        pending.put(index, new Pending(term, f));
        if (peers.isEmpty()) advanceCommit();
        else rpc.execute(this::broadcast);
        return f;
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
                    if (!peers.isEmpty() && now - becameLeaderAt > cfg.electionTimeoutMax().toNanos() && !hasRecentQuorum(now)) {
                        LOG.warning(() -> id + " lost contact with a majority; stepping down in term " + storage.currentTerm());
                        becomeFollower(storage.currentTerm(), null);
                    }
                } else if (now >= electionDeadline) {
                    startElection();
                }
            } finally {
                lock.unlock();
            }
            if (broadcast) broadcast();
        } catch (RuntimeException e) {
            LOG.log(Level.SEVERE, id + " tick failed", e);
        }
    }

    private boolean hasRecentQuorum(long now) {
        int alive = 1;
        for (String p : peers) {
            Long t = lastAck.get(p);
            if (t != null && now - t < cfg.electionTimeoutMax().toNanos()) alive++;
        }
        return alive >= majority();
    }

    private int majority() {
        return (peers.size() + 1) / 2 + 1;
    }

    private void resetElectionDeadline() {
        long min = cfg.electionTimeoutMin().toNanos(), max = cfg.electionTimeoutMax().toNanos();
        electionDeadline = System.nanoTime() + min + ThreadLocalRandom.current().nextLong(max - min + 1);
    }

    // ------------------------------------------------------------------ elections

    /** Pre-vote first: ask whether we would win, without raising anybody's term. */
    private void startElection() {
        resetElectionDeadline();
        if (peers.isEmpty()) {
            startRealElection();
            return;
        }
        long term = storage.currentTerm();
        AtomicInteger votes = new AtomicInteger(1);
        RaftMessage.RequestVote req = new RaftMessage.RequestVote(term + 1, id, storage.lastIndex(),
                storage.termAt(storage.lastIndex()), true);
        for (String p : peers) {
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
        LOG.fine(() -> id + " starts an election for term " + term);
        if (peers.isEmpty()) {
            becomeLeader();
            return;
        }
        AtomicInteger votes = new AtomicInteger(1);
        RaftMessage.RequestVote req = new RaftMessage.RequestVote(term, id, storage.lastIndex(),
                storage.termAt(storage.lastIndex()), false);
        for (String p : peers) {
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
        for (String p : peers) {
            nextIndex.put(p, storage.lastIndex() + 1);
            matchIndex.put(p, 0L);
            lastAck.put(p, now);
        }
        storage.append(List.of(new LogEntry(storage.currentTerm(), new byte[0])));   // no-op: commits older entries
        leaderReadyIndex = storage.lastIndex();
        LOG.info(() -> id + " is leader for term " + storage.currentTerm());
        if (peers.isEmpty()) advanceCommit();
        else rpc.execute(this::broadcast);
    }

    /** Steps down (or stays follower) in the given term; fails commands whose outcome this node can no longer report. */
    private void becomeFollower(long term, String leader) {
        if (term > storage.currentTerm()) storage.saveTermAndVote(term, null);
        if (role == Role.LEADER) followerNoticePending = true;
        if (role != Role.FOLLOWER) resetElectionDeadline();
        role = Role.FOLLOWER;
        leaderId = leader;
        leaderReadyIndex = -1;
        inFlight.clear();
        if (!pending.isEmpty()) {
            for (Pending p : pending.values()) p.future().complete(RaftMessage.ClientReply.notLeader(leader));
            pending.clear();
        }
        commitAdvanced.signalAll();
    }

    // ------------------------------------------------------------------ replication (leader)

    private void broadcast() {
        lock.lock();
        try {
            if (role != Role.LEADER) return;
            lastBroadcast = System.nanoTime();
        } finally {
            lock.unlock();
        }
        for (String p : peers) replicate(p);
    }

    private void replicate(String peer) {
        if (!inFlight.add(peer)) return;                 // one request per follower at a time
        RaftMessage.AppendEntries req;
        long term;
        lock.lock();
        try {
            if (role != Role.LEADER || !running) {
                inFlight.remove(peer);
                return;
            }
            term = storage.currentTerm();
            long next = nextIndex.get(peer);
            long prev = next - 1;
            req = new RaftMessage.AppendEntries(term, id, prev, storage.termAt(prev),
                    storage.entries(next, cfg.maxBatch()), commitIndex);
        } finally {
            lock.unlock();
        }
        transport.send(peer, req, cfg.rpcTimeout()).whenComplete((r, e) -> {
            boolean more = false;
            lock.lock();
            try {
                inFlight.remove(peer);
                if (!(r instanceof RaftMessage.AppendReply a)) return;
                if (a.term() > storage.currentTerm()) {
                    becomeFollower(a.term(), null);
                    return;
                }
                if (role != Role.LEADER || storage.currentTerm() != term) return;
                lastAck.put(peer, System.nanoTime());
                if (a.success()) {
                    long match = Math.max(matchIndex.get(peer), req.prevIndex() + req.entries().size());
                    matchIndex.put(peer, match);
                    nextIndex.put(peer, match + 1);
                    advanceCommit();
                    more = match < storage.lastIndex();
                } else {
                    long hint = Math.max(1, Math.min(nextIndex.get(peer) - 1, a.lastIndex() + 1));
                    nextIndex.put(peer, hint);
                    more = true;
                }
            } finally {
                lock.unlock();
            }
            if (more) rpc.execute(() -> replicate(peer));
        });
    }

    /** Commits the highest index of the current term stored on a majority (Raft section 5.4.2). */
    private void advanceCommit() {
        long term = storage.currentTerm();
        for (long n = storage.lastIndex(); n > commitIndex; n--) {
            if (storage.termAt(n) != term) break;
            int count = 1;
            for (String p : peers) if (matchIndex.getOrDefault(p, 0L) >= n) count++;
            if (count >= majority()) {
                commitIndex = n;
                commitAdvanced.signalAll();
                return;
            }
        }
    }

    // ------------------------------------------------------------------ RPC handlers

    private CompletableFuture<RaftMessage> handle(RaftMessage m) {
        if (!running) return new CompletableFuture<>();          // a stopped node answers nothing
        if (m instanceof RaftMessage.AppendEntries a) return CompletableFuture.completedFuture(onAppendEntries(a));
        if (m instanceof RaftMessage.RequestVote v) return CompletableFuture.completedFuture(onRequestVote(v));
        if (m instanceof RaftMessage.ClientCommand c) return submit(c.command(), false).thenApply(r -> r);
        return CompletableFuture.completedFuture(RaftMessage.ClientReply.error(new IllegalArgumentException("unexpected " + m)));
    }

    private RaftMessage.AppendReply onAppendEntries(RaftMessage.AppendEntries a) {
        lock.lock();
        try {
            long term = storage.currentTerm();
            if (a.term() < term) return new RaftMessage.AppendReply(term, false, storage.lastIndex());
            if (a.term() > term || role != Role.FOLLOWER) becomeFollower(a.term(), a.leaderId());
            leaderId = a.leaderId();
            lastLeaderContact = System.nanoTime();
            resetElectionDeadline();
            term = storage.currentTerm();

            long last = storage.lastIndex();
            if (a.prevIndex() > last) return new RaftMessage.AppendReply(term, false, last);
            if (storage.termAt(a.prevIndex()) != a.prevTerm()) {
                long conflictTerm = storage.termAt(a.prevIndex()), i = a.prevIndex();
                while (i > commitIndex + 1 && storage.termAt(i - 1) == conflictTerm) i--;
                return new RaftMessage.AppendReply(term, false, i - 1);
            }
            long index = a.prevIndex();
            List<LogEntry> fresh = new ArrayList<>();
            for (LogEntry e : a.entries()) {
                index++;
                if (!fresh.isEmpty() || index > storage.lastIndex()) {
                    fresh.add(e);
                } else if (storage.termAt(index) != e.term()) {
                    if (index <= commitIndex) throw new IllegalStateException("leader tried to overwrite a committed entry");
                    storage.truncateFrom(index);
                    fresh.add(e);
                }
            }
            storage.append(fresh);                              // durable before we say yes
            long lastNew = a.prevIndex() + a.entries().size();
            if (a.leaderCommit() > commitIndex) {
                commitIndex = Math.min(a.leaderCommit(), lastNew);
                commitAdvanced.signalAll();
            }
            return new RaftMessage.AppendReply(term, true, lastNew);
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
            long myLast0 = storage.lastIndex();
            if (v.preVote()) {                                   // would we vote? change nothing
                boolean ok = v.lastLogTerm() > storage.termAt(myLast0)
                        || (v.lastLogTerm() == storage.termAt(myLast0) && v.lastLogIndex() >= myLast0);
                return new RaftMessage.VoteReply(term, ok && !leaderAlive);
            }
            if (v.term() > term) {
                becomeFollower(v.term(), null);
                term = v.term();
            }
            long myLast = storage.lastIndex(), myLastTerm = storage.termAt(myLast);
            boolean upToDate = v.lastLogTerm() > myLastTerm || (v.lastLogTerm() == myLastTerm && v.lastLogIndex() >= myLast);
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

    private void applyLoop() {
        while (running) {
            List<LogEntry> batch;
            long first;
            boolean notifyFollower;
            lock.lock();
            try {
                while (running && lastApplied >= commitIndex && !followerNoticePending) {
                    commitAdvanced.await(100, TimeUnit.MILLISECONDS);
                }
                if (!running) return;
                notifyFollower = followerNoticePending;
                followerNoticePending = false;
                first = lastApplied + 1;
                batch = first <= commitIndex ? storage.entries(first, (int) Math.min(1024, commitIndex - lastApplied)) : List.of();
            } catch (InterruptedException e) {
                return;
            } finally {
                lock.unlock();
            }
            if (notifyFollower) safely(sm::onFollower);
            long index = first - 1;
            for (LogEntry e : batch) {
                index++;
                RaftMessage.ClientReply reply = null;
                if (e.isNoop()) {
                    long t = e.term();
                    boolean ready;
                    lock.lock();
                    try {
                        ready = role == Role.LEADER && leaderReadyIndex == index && storage.currentTerm() == t;
                    } finally {
                        lock.unlock();
                    }
                    if (ready) safely(() -> sm.onLeaderReady(t));
                } else {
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
            }
        }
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
            commitAdvanced.signalAll();
        } finally {
            lock.unlock();
        }
        ticker.shutdownNow();
        rpc.shutdownNow();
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
