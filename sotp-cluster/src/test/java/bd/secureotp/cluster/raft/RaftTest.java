package bd.secureotp.cluster.raft;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Raft on a simulated network: elections, replication, crashes, partitions, many concurrent clients. */
class RaftTest {
    static final RaftConfig FAST = RaftConfig.fast();
    static final List<String> IDS = List.of("n1", "n2", "n3");

    final InMemoryNetwork net = new InMemoryNetwork();
    final Map<String, RaftNode> nodes = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, CounterMachine> machines = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, MemoryStorage> disks = new java.util.concurrent.ConcurrentHashMap<>();

    @AfterEach
    void tearDown() {
        nodes.values().forEach(RaftNode::close);
        net.close();
    }

    void startAll(List<String> ids) {
        for (String id : ids) start(id, ids);
    }

    RaftConfig raftConfig = FAST;

    void start(String id, List<String> ids) {
        startWith(id, ClusterConfig.ofIds(ids));
    }

    void startWith(String id, ClusterConfig bootstrap) {
        CounterMachine m = new CounterMachine();
        RaftNode n = new RaftNode(id, bootstrap, raftConfig, disks.computeIfAbsent(id, k -> new MemoryStorage()), net.endpoint(id), m);
        machines.put(id, m);
        nodes.put(id, n);
        n.start();
    }

    void crash(String id) {
        nodes.remove(id).close();
        machines.remove(id);
    }

    RaftNode awaitLeader() {
        long end = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < end) {
            List<RaftNode> leaders = nodes.values().stream().filter(RaftNode::isLeader).toList();
            if (leaders.size() == 1) return leaders.get(0);
            sleep(10);
        }
        throw new AssertionError("no single leader");
    }

    static void await(String what, BooleanSupplier c) {
        long end = System.currentTimeMillis() + 5000;
        while (!c.getAsBoolean()) {
            if (System.currentTimeMillis() > end) throw new AssertionError("timed out: " + what);
            sleep(10);
        }
    }

    static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
    }

    /** Submits through whoever is leader, retrying (same client id and sequence) until applied. */
    RaftMessage.ClientReply submit(String client, long seq, String value) {
        long end = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < end) {
            RaftNode any = nodes.values().stream().filter(RaftNode::isLeader).findFirst()
                    .orElse(nodes.values().iterator().next());
            try {
                RaftMessage.ClientReply r = any.submit(CounterMachine.cmd(client, seq, value), true).get(2, TimeUnit.SECONDS);
                if (r.status() == RaftMessage.ClientReply.Status.OK || r.status() == RaftMessage.ClientReply.Status.ERROR) return r;
            } catch (Exception e) {
                // retry
            }
            sleep(20);
        }
        throw new AssertionError("not applied: " + value);
    }

    @Test
    void electsExactlyOneLeaderAndReplicates() {
        startAll(IDS);
        RaftNode leader = awaitLeader();
        for (int i = 0; i < 50; i++) assertEquals(RaftMessage.ClientReply.Status.OK, submit("c", i + 1, "v" + i).status());
        await("all nodes applied", () -> machines.values().stream().allMatch(m -> m.values.size() == 50));
        for (CounterMachine m : machines.values()) assertEquals(machines.get(leader.id()).values, m.values);
        await("leader ready", () -> machines.get(leader.id()).leaderReady);
    }

    @Test
    void stateMachineErrorsAreReturnedAndDeterministic() {
        startAll(IDS);
        awaitLeader();
        RaftMessage.ClientReply r = submit("c", 1, "fail");
        assertEquals(RaftMessage.ClientReply.Status.ERROR, r.status());
        assertEquals(IllegalArgumentException.class.getName(), r.errorType());
        assertEquals(RaftMessage.ClientReply.Status.OK, submit("c", 2, "after").status());
    }

    @Test
    void followerRefusesOrForwards() throws Exception {
        startAll(IDS);
        RaftNode leader = awaitLeader();
        await("followers know the leader", () -> nodes.values().stream().allMatch(n -> leader.id().equals(n.leaderId())));
        RaftNode follower = nodes.values().stream().filter(n -> !n.isLeader()).findFirst().orElseThrow();
        RaftMessage.ClientReply refused = follower.submit(CounterMachine.cmd("c", 1, "x"), false).get(2, TimeUnit.SECONDS);
        assertEquals(RaftMessage.ClientReply.Status.NOT_LEADER, refused.status());
        assertEquals(leader.id(), refused.leaderHint());
        RaftMessage.ClientReply forwarded = follower.submit(CounterMachine.cmd("c", 2, "y"), true).get(2, TimeUnit.SECONDS);
        assertEquals(RaftMessage.ClientReply.Status.OK, forwarded.status());
    }

    @Test
    void leaderCrashLosesNothingCommittedAndNodeCatchesUpAfterRestart() {
        startAll(IDS);
        for (int i = 0; i < 30; i++) submit("c", i + 1, "a" + i);
        String old = awaitLeader().id();
        crash(old);
        RaftNode next = awaitLeader();
        assertNotEquals(old, next.id());
        for (int i = 0; i < 30; i++) submit("c", 100 + i, "b" + i);
        await("survivors applied 60", () -> machines.values().stream().allMatch(m -> m.values.size() == 60));

        start(old, IDS);                                   // comes back with its disk: replays and catches up
        await("restarted node caught up", () -> machines.get(old).values.size() == 60);
        assertEquals(machines.get(next.id()).values, machines.get(old).values);
    }

    @Test
    void isolatedLeaderStepsDownAndItsUncommittedWorkIsDiscarded() throws Exception {
        startAll(IDS);
        submit("c", 1, "before");
        RaftNode old = awaitLeader();
        net.partition(Set.of(old.id()));                   // the old leader is alone
        var lost = old.submit(CounterMachine.cmd("c", 2, "lost"), false);
        await("majority elects a new leader", () -> nodes.values().stream().anyMatch(n -> n != old && n.isLeader()));
        await("isolated leader steps down", () -> !old.isLeader());
        assertNotEquals(RaftMessage.ClientReply.Status.OK, lost.get(3, TimeUnit.SECONDS).status());
        submit("c", 3, "after");
        net.heal();
        await("all converge", () -> machines.values().stream().allMatch(m -> m.values.equals(List.of("before", "after"))));
    }

    @Test
    void rejoiningNodeDoesNotDisruptAHealthyLeader() {
        startAll(IDS);
        RaftNode leader = awaitLeader();
        String other = IDS.stream().filter(i -> !i.equals(leader.id())).findFirst().orElseThrow();
        net.takeDown(other);
        sleep(1200);                                       // it keeps starting elections, raising its term
        long term = leader.status().term();
        net.bringUp(other);
        sleep(800);
        assertTrue(leader.isLeader(), "leader stickiness keeps the healthy leader");
        assertEquals(term, leader.status().term());
        submit("c", 1, "x");
        await("rejoined node catches up", () -> machines.get(other).values.size() == 1);
    }

    @Test
    void manyConcurrentClientsThroughALeaderCrashGetExactlyOnce() throws Exception {
        List<String> five = List.of("n1", "n2", "n3", "n4", "n5");
        startAll(five);
        awaitLeader();
        int clients = 8, each = 60;
        ExecutorService pool = Executors.newFixedThreadPool(clients);
        AtomicInteger done = new AtomicInteger();
        List<Future<?>> fs = new ArrayList<>();
        for (int c = 0; c < clients; c++) {
            String client = "client" + c;
            fs.add(pool.submit(() -> {
                for (int i = 1; i <= each; i++) {
                    submit(client, i, client + "-" + i);
                    done.incrementAndGet();
                }
            }));
        }
        await("some progress", () -> done.get() > clients * each / 3);
        crash(awaitLeader().id());                         // in the middle of the load
        await("more progress", () -> done.get() > clients * each * 2 / 3);
        crash(awaitLeader().id());                         // and again: 3 of 5 left, still a majority
        for (Future<?> f : fs) f.get(30, TimeUnit.SECONDS);
        pool.shutdown();
        await("every survivor applied every command once",
                () -> machines.values().stream().allMatch(m -> m.values.size() == clients * each));
        List<String> reference = machines.values().iterator().next().values;
        for (CounterMachine m : machines.values()) assertEquals(reference, m.values, "same order everywhere");
        assertEquals(clients * each, Set.copyOf(reference).size(), "no duplicates");
    }

    @Test
    void snapshotsCompactTheLogAndAFarBehindNodeGetsTheSnapshotInChunks() {
        raftConfig = FAST.withSnapshots(20, 64);              // small chunks: a snapshot takes many messages
        startAll(IDS);
        String lagging = IDS.stream().filter(i -> !i.equals(awaitLeader().id())).findFirst().orElseThrow();
        crash(lagging);
        for (int i = 1; i <= 120; i++) submit("c", i, "value-" + i);
        RaftNode leader = awaitLeader();
        await("leader compacted its log", () -> leader.status().snapshotIndex() >= 100);
        assertTrue(leader.status().snapshotsTaken() >= 5);

        start(lagging, IDS);                                   // its log ends long before the leader's snapshot
        await("lagging node caught up from the snapshot", () -> machines.get(lagging).values.size() == 120);
        assertTrue(nodes.get(lagging).status().snapshotsInstalled() >= 1);
        assertEquals(machines.get(leader.id()).values, machines.get(lagging).values);
        submit("c", 121, "after");
        await("and keeps following", () -> machines.get(lagging).values.size() == 121);
    }

    @Test
    void wholeClusterRestartsFromSnapshots() {
        raftConfig = FAST.withSnapshots(10, 1 << 20);
        startAll(IDS);
        for (int i = 1; i <= 35; i++) submit("c", i, "v" + i);
        await("all applied", () -> machines.values().stream().allMatch(m -> m.values.size() == 35));
        for (String id : IDS) crash(id);
        startAll(IDS);
        awaitLeader();
        submit("c", 36, "v36");
        await("restored and continued", () -> machines.values().stream().allMatch(m -> m.values.size() == 36));
        assertTrue(machines.values().stream().allMatch(m -> m.restores >= 1), "state came back from the snapshot");
        assertEquals(36, Set.copyOf(machines.get("n1").values).size());
    }

    RaftMessage.ClientReply admin(String op, String id) throws Exception {
        long end = System.currentTimeMillis() + 20_000;
        while (System.currentTimeMillis() < end) {
            RaftNode any = nodes.values().stream().filter(RaftNode::isLeader).findFirst().orElse(null);
            if (any != null) {
                RaftMessage.ClientReply r = any.changeMembership(op, id, "mem:" + id, true).get(30, TimeUnit.SECONDS);
                if (r.status() != RaftMessage.ClientReply.Status.NOT_LEADER) return r;
            }
            sleep(50);
        }
        throw new AssertionError("no leader for " + op);
    }

    @Test
    void nodesCanBeAddedAndRemovedWhileRunning() throws Exception {
        startAll(IDS);
        for (int i = 1; i <= 20; i++) submit("c", i, "a" + i);

        startWith("n4", ClusterConfig.empty());                // knows nothing; waits to be added
        sleep(500);
        assertFalse(nodes.get("n4").isLeader(), "a node that is not a member never campaigns");
        RaftMessage.ClientReply added = admin("add", "n4");
        assertEquals(RaftMessage.ClientReply.Status.OK, added.status(), added.errorMessage());
        await("n4 caught up", () -> machines.get("n4").values.size() == 20);
        await("n4 votes", () -> awaitLeader().config().isVoter("n4"));
        assertEquals(4, awaitLeader().config().voters().size());

        String oldLeader = awaitLeader().id();
        RaftMessage.ClientReply removed = admin("remove", oldLeader);  // remove the leader itself
        assertEquals(RaftMessage.ClientReply.Status.OK, removed.status(), removed.errorMessage());
        crash(oldLeader);
        RaftNode next = awaitLeader();
        assertEquals(3, next.config().voters().size());
        assertFalse(next.config().contains(oldLeader));
        for (int i = 21; i <= 30; i++) submit("c", i, "b" + i);

        // 3 voters now: one more may fail.
        String victim = nodes.keySet().stream().filter(i -> !i.equals("n4") && !i.equals(awaitLeader().id())).findFirst().orElseThrow();
        crash(victim);
        submit("c", 31, "c31");
        await("survivors agree", () -> machines.values().stream().allMatch(m -> m.values.size() == 31));
    }

    @Test
    void readsAreServedWithoutLogEntriesAndAreLinearizable() throws Exception {
        startAll(IDS);
        RaftNode leader = awaitLeader();
        await("leader ready", () -> machines.get(leader.id()).leaderReady);
        for (int i = 1; i <= 10; i++) submit("c", i, "v" + i);
        long before = leader.status().lastIndex();
        RaftMessage.ClientReply r = leader.read(new byte[0], false).get(2, TimeUnit.SECONDS);
        assertEquals("10", new String(r.result(), java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(before, leader.status().lastIndex(), "a read adds nothing to the log");
        RaftNode follower = nodes.values().stream().filter(n -> !n.isLeader()).findFirst().orElseThrow();
        await("follower knows leader", () -> leader.id().equals(follower.leaderId()));
        RaftMessage.ClientReply viaFollower = follower.read(new byte[0], true).get(2, TimeUnit.SECONDS);
        assertEquals("10", new String(viaFollower.result(), java.nio.charset.StandardCharsets.UTF_8));

        net.partition(Set.of(leader.id()));                    // a cut-off leader must not answer reads
        RaftMessage.ClientReply stale = leader.read(new byte[0], false).get(3, TimeUnit.SECONDS);
        assertNotEquals(RaftMessage.ClientReply.Status.OK, stale.status());
        net.heal();
        assertTrue(leader.status().readsServed() >= 1);
    }
}
