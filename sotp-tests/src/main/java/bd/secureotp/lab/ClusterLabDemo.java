package bd.secureotp.lab;

import java.util.concurrent.atomic.AtomicReference;

import bd.secureotp.cluster.ClusterNode;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * High availability, printed as it happens: three platform nodes, a customer, and nodes dying in between payments.
 * Run it from Eclipse (Run As > Java Application) or with:
 *   mvn -q -pl sotp-tests exec:java -Dexec.mainClass=bd.secureotp.lab.ClusterLabDemo
 */
public final class ClusterLabDemo {
    public static void main(String[] args) throws Exception {
        String msisdn = "8801711000001", account = "0012345674821", pin = "2580";
        try (ClusterLab lab = new ClusterLab(3)) {
            System.out.println("== Three platform nodes up (Raft over TCP, encrypted logs on disk). Leader: " + lab.awaitLeader().id());
            DemoBank bank = lab.addBank("demobank", "Demo Bank", 1001);
            bank.addAccount(account, msisdn);
            ScriptedUser user = new ScriptedUser(false);
            lab.addSubscriber(msisdn, "8988011234567890123", user);

            System.out.println("\n== 1. Setup with the bank's 6-digit code");
            AtomicReference<String> code = new AtomicReference<>();
            user.typeWhenKnown(code::get).type(pin).type(pin);
            code.set(bank.enableSecureOtp(account));
            LabNetwork.await("setup", () -> user.lastScreen() != null && user.lastScreen().contains("is ready"));
            System.out.println("  [SIM] " + user.lastScreen());

            pay(lab, bank, user, account, pin, 9001, 125075, "ABC Store");

            String dead = lab.awaitLeader().id();
            System.out.println("\n== 2. Leader " + dead + " crashes.");
            lab.killNode(dead);
            long t0 = System.nanoTime();
            ClusterNode next = lab.awaitLeader();
            System.out.printf("  new leader %s elected in %d ms%n", next.id(), (System.nanoTime() - t0) / 1_000_000);
            pay(lab, bank, user, account, pin, 9002, 50000, "Daraz");

            System.out.println("\n== 3. " + dead + " comes back, replays its log from disk and catches up.");
            lab.startNode(dead);
            LabNetwork.await("catch up", () -> lab.node(dead).raft().status().lastApplied()
                    >= lab.awaitLeader().raft().status().commitIndex());
            for (ClusterNode n : lab.runningNodes()) {
                var s = n.raft().status();
                System.out.printf("  %s  %-8s term %d  applied %d%n", s.id(), s.role(), s.term(), s.lastApplied());
            }
            System.out.println("\n== Every node holds the same platform state; audit entries per node: "
                    + lab.runningNodes().stream().map(n -> n.id() + "=" + n.localAudit().size()).toList());
        }
    }

    private static void pay(ClusterLab lab, DemoBank bank, ScriptedUser user, String account, String pin,
                            long ref, long poisha, String payee) {
        user.choose("Show code").type(pin);
        int before = user.screens().size();
        bank.sendOtp(account, ref, poisha, payee);
        LabNetwork.await("code", () -> user.screens().size() >= before + 3);
        String shown = user.lastScreen();
        String otp = shown.substring(0, shown.indexOf('\n')).replace(" ", "");
        System.out.printf("%n  [bank] payment %d: Tk %,.2f to %s, sent via leader %s%n", ref, poisha / 100.0, payee,
                lab.platform.knownLeader());
        System.out.println("  [SIM] " + shown.replace("\n", " | "));
        System.out.println("  [bank] code accepted: " + bank.verifyEnteredOtp(ref, otp));
    }
}
