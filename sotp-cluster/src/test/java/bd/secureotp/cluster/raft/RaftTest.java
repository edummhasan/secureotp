package bd.secureotp.cluster.raft;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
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
    static final RaftConfig FAST = new RaftConfig(Duration.ofMillis(150), Duration.ofMillis(300), Duration.ofMillis(30),
            Duration.ofMillis(100), Duration.ofMillis(5), 64, 10_000, Duration.ofSeconds(2));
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

    void start(String id, List<String> ids) {
        CounterMachine m = new CounterMachine();
        RaftNode n = new RaftNode(id, ids, FAST, disks.computeIfAbsent(id, k -> new MemoryStorage()), net.endpoint(id), m);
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
}
