package bd.secureotp.cluster;

import static org.junit.jupiter.api.Assertions.*;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.cluster.raft.RaftMessage;
import bd.secureotp.cluster.raft.TcpTransport;

/** A certificate of the cluster's authority opens only what its role allows. Before, any of them could do everything. */
class NodeAccessTest {
    static P384Certificates.Authority ca;
    Map<String, InetSocketAddress> addresses;
    TcpTransport server;
    final List<RaftMessage> handled = new CopyOnWriteArrayList<>();

    @BeforeEach
    void start() throws Exception {
        if (ca == null) ca = new P384Certificates.Authority();
        try (ServerSocket s = new ServerSocket(0)) {
            addresses = Map.of("n1", new InetSocketAddress("127.0.0.1", s.getLocalPort()));
        }
        server = new TcpTransport("n1", addresses, ca.tls("urn:secureotp:node:n1"));
        server.serve(m -> {
            handled.add(m);
            return CompletableFuture.completedFuture(RaftMessage.ClientReply.ok(new byte[0]));
        });
    }

    @AfterEach
    void stop() {
        server.close();
    }

    static RaftMessage command(Op op, String first) {
        return new RaftMessage.ClientCommand(new Codec.Out().str("c").i64(1).u8(op.code).str(first).done());
    }

    /** OK, ERROR (refused by role), or null if the connection was refused. */
    RaftMessage.ClientReply.Status send(TcpTransport t, RaftMessage m) {
        try {
            return ((RaftMessage.ClientReply) t.send("n1", m, Duration.ofSeconds(3)).get(4, TimeUnit.SECONDS)).status();
        } catch (Exception e) {
            return null;
        }
    }

    @Test
    void eachRoleReachesItsOwnCallsOnly() throws Exception {
        var vote = new RaftMessage.RequestVote(9, "n2", 0, 0, false);
        var voteAsN3 = new RaftMessage.RequestVote(9, "n3", 0, 0, false);
        var append = new RaftMessage.AppendEntries(9, "n3", 0, 0, List.of(), 0);
        var admin = new RaftMessage.AdminRequest("add", "evil", "192.0.2.1:1");
        RaftMessage otp = command(Op.PREPARE_OTP, "demobank"), other = command(Op.PREPARE_OTP, "otherbank"), provision = command(Op.PROVISION_SIM, "8801711000001"),
                register = command(Op.REGISTER_SENDER, "evil"), audit = command(Op.AUDIT, "demobank"), mo = command(Op.MO, "demobank"), ack = command(Op.OUTBOX_ACK, "demobank");
        check("urn:secureotp:node:n2", List.of(vote, otp, provision, admin), List.of(voteAsN3, append));
        check("urn:secureotp:operator", List.of(provision, register, audit, admin), List.of(vote, append, otp, mo, ack));
        check("urn:secureotp:bank:demobank", List.of(otp), List.of(other, provision, register, audit, mo, ack, admin, vote, append));
    }

    private void check(String role, List<RaftMessage> may, List<RaftMessage> mayNot) throws Exception {
        TcpTransport t = new TcpTransport(null, addresses, ca.tls(role));
        try {
            for (RaftMessage m : may) assertEquals(RaftMessage.ClientReply.Status.OK, send(t, m), role + " " + m);
            int n = handled.size();
            for (RaftMessage m : mayNot) assertEquals(RaftMessage.ClientReply.Status.ERROR, send(t, m), role + " " + m);
            assertEquals(n, handled.size(), "never reaches the node");
        } finally {
            t.close();
        }
    }

    @Test
    void aCertificateWithoutOneClearRoleIsRefused() throws Exception {
        for (String[] uris : new String[][] {{}, {"urn:other:node:n1"}, {"urn:secureotp:admin"}, {"urn:secureotp:node:"},
                {"urn:secureotp:operator", "urn:secureotp:node:n2"}}) {
            TcpTransport t = new TcpTransport(null, addresses, ca.tls(uris));
            assertNull(send(t, command(Op.ROOT_PUB, "x")), String.join(",", uris));
            t.close();
        }
        TcpTransport stranger = new TcpTransport(null, addresses, new P384Certificates.Authority().tls("urn:secureotp:operator"));
        assertNull(send(stranger, command(Op.ROOT_PUB, "x")), "another authority");
        stranger.close();
        assertTrue(handled.isEmpty());
    }

    @Test
    void aBanksCertificateCannotPoseAsANode() throws Exception {
        for (String role : new String[] {"urn:secureotp:bank:demobank", "urn:secureotp:node:n2", "urn:secureotp:operator"}) {
            InetSocketAddress at;
            try (ServerSocket s = new ServerSocket(0)) {
                at = new InetSocketAddress("127.0.0.1", s.getLocalPort());
            }
            TcpTransport fake = new TcpTransport("n1", Map.of("n1", at), ca.tls(role));
            fake.serve(m -> {
                handled.add(m);
                return CompletableFuture.completedFuture(RaftMessage.ClientReply.ok(new byte[0]));
            });
            TcpTransport t = new TcpTransport(null, Map.of("n1", at), ca.tls("urn:secureotp:operator"));
            assertNull(send(t, command(Op.PROVISION_SIM, "8801711000001")), role);
            t.close();
            fake.close();
        }
        assertTrue(handled.isEmpty());
    }
}
