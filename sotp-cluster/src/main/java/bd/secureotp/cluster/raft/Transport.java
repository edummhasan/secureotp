package bd.secureotp.cluster.raft;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

/**
 * How nodes (and clients) reach each other. Request/response, asynchronous: a reply completes the returned future,
 * a lost peer or a timeout completes it exceptionally. Two implementations: {@link TcpTransport} for real
 * deployments and {@link InMemoryNetwork} for tests that cut links and crash nodes deterministically.
 */
public interface Transport extends AutoCloseable {
    /** Starts answering requests addressed to this node. The handler may complete its future later. */
    void serve(Function<RaftMessage, CompletableFuture<RaftMessage>> handler);

    /** Sends a request to a node and returns its reply. */
    CompletableFuture<RaftMessage> send(String nodeId, RaftMessage request, Duration timeout);

    /** The cluster's member list changed: these are the addresses to use from now on (id -> "host:port"). */
    default void updateAddresses(java.util.Map<String, String> addresses) {}

    @Override
    void close();
}
