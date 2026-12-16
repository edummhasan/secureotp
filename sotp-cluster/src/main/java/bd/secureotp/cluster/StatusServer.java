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
 * GET /status  JSON: role, term, leader, log and commit positions, replication progress, sending counters
 */
public final class StatusServer implements AutoCloseable {
    private final HttpServer http;

    public StatusServer(ClusterNode node, InetSocketAddress at) throws IOException {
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
        http.start();
    }

    public int port() {
        return http.getAddress().getPort();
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
