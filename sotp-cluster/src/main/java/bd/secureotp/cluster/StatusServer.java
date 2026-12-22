package bd.secureotp.cluster;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import bd.secureotp.cluster.raft.RaftNode;

/**
 * Health and status over HTTP, with the JDK's built-in server (for load balancers, Kubernetes probes, monitoring).
 *
 * GET /health  200 "leader" or "follower of nX" when the node is part of a working cluster, 503 while there is none
 * GET /leader  200 only on the leader (point a load balancer for bank traffic here, or let ClusterClient find it)
 * GET /status  JSON: role, term, leader, log and commit positions, members, replication progress, sending counters
 * GET /metrics Prometheus text format
 * POST /admin/add-node?id=n4&address=host:port, POST /admin/remove-node?id=n4   (header "Authorization: Bearer
 *              &lt;admin token&gt;"; disabled when no token is configured)
 */
public final class StatusServer implements AutoCloseable {
    private final HttpServer http;

    public StatusServer(ClusterNode node, InetSocketAddress at) throws IOException {
        this(node, at, null);
    }

    /** @param adminToken secret for the membership endpoints, or null to disable them */
    public StatusServer(ClusterNode node, InetSocketAddress at, String adminToken) throws IOException {
        if (adminToken != null) PlainText.require(at, "the admin endpoints (the admin token travels over it)");
        http = HttpServer.create(at, 0);
        http.setExecutor(Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, "status-http-" + node.id());
            t.setDaemon(true);
            return t;
        }));
        http.createContext("/health", ex -> {
            RaftNode.Status s = node.raft().status();
            if (s.role() == RaftNode.Role.LEADER) reply(ex, 200, "leader\n", "text/plain");
            else if (s.leaderId() != null) reply(ex, 200, "follower of " + s.leaderId() + "\n", "text/plain");
            else reply(ex, 503, "no leader\n", "text/plain");
        });
        http.createContext("/leader", ex -> {
            if (node.isLeader()) reply(ex, 200, "leader\n", "text/plain");
            else reply(ex, 503, "not leader\n", "text/plain");
        });
        http.createContext("/status", ex -> reply(ex, 200, json(node.status()), "application/json"));
        http.createContext("/metrics", ex -> reply(ex, 200, node.metrics().render(), "text/plain; version=0.0.4"));
        http.createContext("/admin/", ex -> admin(ex, node, adminToken));
        http.start();
    }

    public int port() {
        return http.getAddress().getPort();
    }

    private static void admin(HttpExchange ex, ClusterNode node, String token) throws IOException {
        if (token == null) {
            reply(ex, 404, "admin endpoints are disabled (no admin token configured)\n", "text/plain");
            return;
        }
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if (auth == null || !java.security.MessageDigest.isEqual(auth.getBytes(StandardCharsets.UTF_8),
                ("Bearer " + token).getBytes(StandardCharsets.UTF_8))) {
            reply(ex, 401, "unauthorised\n", "text/plain");
            return;
        }
        if (!"POST".equals(ex.getRequestMethod())) {
            reply(ex, 405, "POST only\n", "text/plain");
            return;
        }
        Map<String, String> q = BankApiServer.query(ex.getRequestURI().getRawQuery());
        String path = ex.getRequestURI().getPath();
        String op = path.endsWith("/add-node") ? "add" : path.endsWith("/remove-node") ? "remove" : null;
        if (op == null || q.get("id") == null) {
            reply(ex, 400, "use /admin/add-node?id=..&address=host:port or /admin/remove-node?id=..\n", "text/plain");
            return;
        }
        try {
            var r = node.changeMembership(op, q.get("id"), q.get("address")).get(90, java.util.concurrent.TimeUnit.SECONDS);
            switch (r.status()) {
                case OK -> reply(ex, 200, new String(r.result(), StandardCharsets.UTF_8) + "\n", "text/plain");
                case ERROR -> reply(ex, 409, r.errorMessage() + "\n", "text/plain");
                default -> reply(ex, 503, "no leader reachable; try again\n", "text/plain");
            }
        } catch (Exception e) {
            reply(ex, 503, "failed: " + e + "\n", "text/plain");
        }
    }

    static String json(ClusterNode.Status st) {
        RaftNode.Status r = st.raft();
        StringBuilder b = new StringBuilder("{");
        b.append("\"id\":").append(HttpWebhook.quote(r.id())).append(',');
        b.append("\"role\":\"").append(r.role()).append("\",");
        b.append("\"term\":").append(r.term()).append(',');
        b.append("\"leader\":").append(HttpWebhook.quote(r.leaderId())).append(',');
        b.append("\"lastIndex\":").append(r.lastIndex()).append(',');
        b.append("\"commitIndex\":").append(r.commitIndex()).append(',');
        b.append("\"lastApplied\":").append(r.lastApplied()).append(',');
        b.append("\"snapshotIndex\":").append(r.snapshotIndex()).append(',');
        b.append("\"voters\":").append(names(r.config().voters().keySet())).append(',');
        b.append("\"learners\":").append(names(r.config().learners().keySet())).append(',');
        b.append("\"elections\":").append(r.elections()).append(',');
        b.append("\"commandsApplied\":").append(r.appliedCount()).append(',');
        b.append("\"matchIndex\":{");
        int i = 0;
        for (Map.Entry<String, Long> e : r.matchIndex().entrySet()) {
            if (i++ > 0) b.append(',');
            b.append(HttpWebhook.quote(e.getKey())).append(':').append(e.getValue());
        }
        b.append("},");
        b.append("\"dispatching\":").append(st.dispatching()).append(',');
        b.append("\"outboxEntries\":").append(st.outboxEntries()).append(',');
        b.append("\"smsSent\":").append(st.smsSent()).append(',');
        b.append("\"webhooksSent\":").append(st.webhooksSent()).append(',');
        b.append("\"sendRetries\":").append(st.sendRetries()).append(',');
        b.append("\"sendDropped\":").append(st.sendDropped()).append(',');
        b.append("\"moReceived\":").append(st.moReceived());
        return b.append("}\n").toString();
    }

    private static String names(java.util.Collection<String> ids) {
        StringBuilder b = new StringBuilder("[");
        for (String i : ids) {
            if (b.length() > 1) b.append(',');
            b.append(HttpWebhook.quote(i));
        }
        return b.append(']').toString();
    }

    private static void reply(HttpExchange ex, int code, String body, String type) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream o = ex.getResponseBody()) {
            o.write(b);
        }
    }

    @Override
    public void close() {
        http.stop(0);
    }
}
