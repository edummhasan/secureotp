package bd.secureotp.cluster.raft;

import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;

/**
 * A simulated network for tests: every message is encoded with {@link Wire} and delivered on a thread pool, so
 * nodes run truly concurrently. Tests can take a node down, cut it off, or split the cluster in two.
 */
public final class InMemoryNetwork implements AutoCloseable {
    private final Map<String, Function<RaftMessage, CompletableFuture<RaftMessage>>> handlers = new ConcurrentHashMap<>();
    private final Set<String> down = ConcurrentHashMap.newKeySet();
    private final Map<String, Integer> side = new ConcurrentHashMap<>();   // partition group; absent = group 0
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "net-sim");
        t.setDaemon(true);
        return t;
    });

    /** The endpoint of one node (or of a client, which only sends). */
    public Transport endpoint(String nodeId) {
        return new Endpoint(nodeId);
    }

    /** The node stops answering and sending (a crash or a pulled cable). */
    public void takeDown(String nodeId) {
        down.add(nodeId);
    }

    public void bringUp(String nodeId) {
        down.remove(nodeId);
    }

    /** Splits the network: nodes in the given set reach each other, and nobody else. */
    public void partition(Set<String> group) {
        side.clear();
        for (String n : group) side.put(n, 1);
    }

    public void heal() {
        side.clear();
    }

    private boolean linked(String a, String b) {
        return !down.contains(a) && !down.contains(b) && side.getOrDefault(a, 0).equals(side.getOrDefault(b, 0));
    }

    @Override
    public void close() {
        pool.shutdownNow();
    }

    private final class Endpoint implements Transport {
        private final String self;

        Endpoint(String self) {
            this.self = self;
        }

        @Override
        public void serve(Function<RaftMessage, CompletableFuture<RaftMessage>> handler) {
            handlers.put(self, handler);
        }

        @Override
        public CompletableFuture<RaftMessage> send(String nodeId, RaftMessage request, Duration timeout) {
            CompletableFuture<RaftMessage> reply = new CompletableFuture<>();
            byte[] wire = Wire.encode(request);
            pool.execute(() -> {
                var h = handlers.get(nodeId);
                if (h == null || !linked(self, nodeId)) {
                    return;                                   // lost: the caller times out, as on a real network
                }
                h.apply(Wire.decode(wire)).whenComplete((r, err) -> {
                    if (err != null) reply.completeExceptionally(err);
                    else if (linked(self, nodeId)) reply.complete(Wire.decode(Wire.encode(r)));
                });
            });
            return reply.orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
                    .exceptionallyCompose(e -> CompletableFuture.failedFuture(
                            e instanceof TimeoutException ? new TimeoutException("no reply from " + nodeId) : e));
        }

        @Override
        public void close() {
            handlers.remove(self);
        }
    }
}
