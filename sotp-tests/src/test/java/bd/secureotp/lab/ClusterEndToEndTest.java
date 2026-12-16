package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.cluster.ClusterNode;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.Platform;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * The whole system with a 3-node platform cluster: mock bank -> ClusterClient -> Raft cluster over TCP -> SMPP ->
 * lab SMSC -> handset -> real applet in jCardSim. Platform nodes are killed and restarted between and during
 * journeys; customers and the bank never notice.
 */
class ClusterEndToEndTest {
    static final String PIN = "2580";

    ClusterLab lab;
    DemoBank bank;

    @BeforeEach
    void setUp() throws Exception {
        lab = new ClusterLab(3);
        bank = lab.addBank("demobank", "Demo Bank", 1001);
    }

    @AfterEach
    void tearDown() throws Exception {
        lab.close();
    }

    record Customer(String account, String msisdn, ScriptedUser user) {}

    Customer customer(int i) {
        String account = String.format("00123456%05d", 74821 + i);
        String msisdn = String.format("88017110%05d", i);
        bank.addAccount(account, msisdn);
        ScriptedUser user = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        lab.addSubscriber(msisdn, String.format("89880112345678%05d", i), user);
        return new Customer(account, msisdn, user);
    }

    void register(Customer c) {
        AtomicReference<String> code = new AtomicReference<>();
        c.user().typeWhenKnown(code::get).type(PIN).type(PIN);
        code.set(bank.enableSecureOtp(c.account()));
        await("SIM ready for " + c.msisdn(), () -> {
            String s = c.user().lastScreen();
            return s != null && s.contains("is ready");
        });
    }

    String pay(Customer c, long ref, long poisha, String payee) {
        int before = c.user().screens().size();
        c.user().choose("Show code").type(PIN);
        bank.sendOtp(c.account(), ref, poisha, payee);
        await("code on screen for " + c.msisdn(), () -> c.user().screens().size() >= before + 3);
        String screen = c.user().lastScreen();
        return screen.substring(0, screen.indexOf('\n')).replace(" ", "");
    }

    void assertAllNodesAgree() {
        await("every node applied the same log", () -> {
            List<ClusterNode> ns = lab.runningNodes();
            long applied = ns.get(0).raft().status().lastApplied();
            return ns.stream().allMatch(n -> n.raft().status().lastApplied() == applied);
        });
        List<ClusterNode> ns = lab.runningNodes();
        for (ClusterNode n : ns) assertEquals(ns.get(0).localAudit(), n.localAudit(), "audit on " + n.id());
    }

    @Test
    void paymentsKeepWorkingWhenTheLeaderDies() {
        Customer c = customer(1);
        register(c);
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(c.msisdn(), 1001));
        String code1 = pay(c, 9001, 125075, "ABC Store");
        assertTrue(bank.verifyEnteredOtp(9001, code1));
        assertAllNodesAgree();

        String dead = lab.awaitLeader().id();
        lab.killNode(dead);
        ClusterNode next = lab.awaitLeader();
        assertNotEquals(dead, next.id());

        String code2 = pay(c, 9002, 50000, "Daraz");
        assertTrue(bank.verifyEnteredOtp(9002, code2), "the code from the new leader opens on the SIM");
        assertNotEquals(code1, code2);
        assertAllNodesAgree();
    }

    @Test
    void aRestartedNodeCatchesUpAndCanTakeOver() throws Exception {
        Customer c = customer(2);
        register(c);
        String first = lab.awaitLeader().id();
        lab.killNode(first);
        assertTrue(bank.verifyEnteredOtp(9101, pay(c, 9101, 1000, "Shop A")));

        lab.startNode(first);                              // back from its log on disk
        await("restarted node caught up", () -> lab.node(first).raft().status().lastApplied()
                >= lab.awaitLeader().raft().status().commitIndex());
        assertAllNodesAgree();

        // Now kill the current leader too: the restarted node and the third node form the majority.
        lab.killNode(lab.awaitLeader().id());
        assertTrue(bank.verifyEnteredOtp(9102, pay(c, 9102, 2000, "Shop B")));
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(c.msisdn(), 1001));
    }

    @Test
    void manyCustomersAtOnce() throws Exception {
        int n = 4;
        List<Customer> cs = new ArrayList<>();
        for (int i = 0; i < n; i++) cs.add(customer(10 + i));
        ExecutorService pool = Executors.newFixedThreadPool(n);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Customer c = cs.get(i);
            long ref = 9200 + i;
            results.add(pool.submit(() -> {
                register(c);
                return bank.verifyEnteredOtp(ref, pay(c, ref, 10_000 + ref, "Merchant " + ref));
            }));
        }
        for (Future<Boolean> f : results) assertTrue(f.get(60, TimeUnit.SECONDS));
        pool.shutdown();
        assertAllNodesAgree();
        long sent = lab.runningNodes().stream().mapToLong(x -> x.status().smsSent()).sum();
        assertTrue(sent >= n * 3, "activation, ready and code for every customer");
    }
}
