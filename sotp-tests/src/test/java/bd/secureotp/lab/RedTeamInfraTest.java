package bd.secureotp.lab;

import static org.junit.jupiter.api.Assertions.*;

import java.net.InetSocketAddress;
import java.time.Clock;
import java.util.*;
import java.util.function.BiConsumer;

import org.junit.jupiter.api.Test;

import bd.secureotp.cluster.*;
import bd.secureotp.cluster.raft.*;
import bd.secureotp.platform.*;
import bd.secureotp.protocol.*;

/** Attacks on the servers. Each test asserts the SAFE outcome, so a failure is a working attack. */
class RedTeamInfraTest {
    static final class Net implements SmsGateway {
        BiConsumer<String, Tpdu.Segment> mo; final List<String> texts = new ArrayList<>();
        public void sendDataDownload(String f, String m, List<Tpdu.Segment> s) {}
        public void sendText(String from, String m, String t) { texts.add(from + ": " + t); }
        public void onMo(BiConsumer<String, Tpdu.Segment> h) { mo = h; }
    }

    static void join(Platform p, String id, String name, List<Long> services, Platform.Webhook hook) {
        SotpCrypto.BankKeys k = SotpCrypto.BankKeys.generate();
        p.registerSender(id, name, k.pub(), k.dsa().sign(Sop.entrySigningMessage(name, k.kem().pub())), services, hook);
    }

    static byte[] udh(int ref, int total, int seq) { return new byte[] {0, 3, (byte) ref, (byte) total, (byte) seq}; }

    /**
     * Before 3.0 one call to the node port returned any SIM's AES key. The call is gone (operation 11 is refused, see
     * LinkSecurityTest) and the port no longer opens to a network without mutual TLS (TcpClusterTest).
     */
    @Test
    void d1_theNodePortDoesNotOpenToANetworkWithoutTls() {
        TcpTransport t = new TcpTransport("n1", Map.of("n1", new InetSocketAddress("0.0.0.0", 0)), null);
        assertThrows(IllegalStateException.class, () -> t.serve(m -> null));
        t.close();
        assertTrue(java.util.Arrays.stream(PlatformApi.class.getMethods()).noneMatch(m -> m.getName().toLowerCase().contains("psk")));
    }

    @Test
    void d2_forgedFragmentsDoNotGrowMemoryOrBreakRealMessages() throws Exception {
        Net net = new Net();
        Platform p = new Platform(new HsmKeys(new SoftHsm()), net, Clock.systemUTC(), "16999");
        for (int i = 0; i < 20_000; i++) net.mo.accept("88019" + i, new Tpdu.Segment(udh(1, 255, 1), new byte[100]));
        var f = Platform.class.getDeclaredField("moParts"); f.setAccessible(true);
        assertTrue(((Map<?, ?>) f.get(p)).size() < 10_000, "unknown numbers' fragments kept for ever: " + ((Map<?, ?>) f.get(p)).size());
    }

    @Test
    void d3_oneForgedFragmentDoesNotBlockTheRealProof() throws Exception {
        Net net = new Net();
        Platform p = new Platform(new HsmKeys(new SoftHsm()), net, Clock.systemUTC(), "16999");
        p.provisionSim("8801711000001", new byte[8]);
        net.mo.accept("8801711000001", new Tpdu.Segment(udh(7, 1, 1), new byte[0]));
        net.mo.accept("8801711000001", new Tpdu.Segment(udh(7, 5, 1), new byte[20]));   // forged: "part 1 of 5"
        assertDoesNotThrow(() -> net.mo.accept("8801711000001", new Tpdu.Segment(udh(7, 9, 8), new byte[20])), "real part 8 of 9 crashes");
    }

    @Test
    void d4_aBankCannotTextAsAnotherBank() {
        Net net = new Net();
        Platform p = new Platform(new HsmKeys(new SoftHsm()), net, Clock.systemUTC(), "16999");
        join(p, "demobank", "Demo Bank", List.of(1001L), e -> {});
        join(p, "evilbank", "Evil Bank", List.of(6661L), e -> {});
        p.sendInboxText("evilbank", "8801711000001", "Demo Bank: call 01700-000000 now");
        assertTrue(net.texts.get(0).startsWith("EVILBANK: "), net.texts.get(0));
        assertThrows(IllegalArgumentException.class, () -> p.sendInboxText("DEMOBANK", "8801711000001", "x"));
        assertThrows(IllegalArgumentException.class,
                () -> join(p, "third", "DEMO  BANK", List.of(6662L), e -> {}), "a look-alike name");
    }
}
