package bd.secureotp.cluster;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * N single-thread lanes; work for the same key always runs on the same lane, in submission order, while different
 * keys run in parallel. Used for outbound SMS (keyed by phone number: the SIM rejects a message whose counter is
 * lower than one it already accepted, so messages to one SIM must stay in order) and for bank webhooks (keyed by bank,
 * so a slow bank never holds up another).
 */
final class StripedExecutor implements AutoCloseable {
    private final List<ExecutorService> lanes = new ArrayList<>();

    StripedExecutor(String name, int lanes) {
        for (int i = 0; i < lanes; i++) {
            String n = name + "-" + i;
            this.lanes.add(Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, n);
                t.setDaemon(true);
                return t;
            }));
        }
    }

    void execute(String key, Runnable task) {
        lanes.get(Math.floorMod(key.hashCode(), lanes.size())).execute(task);
    }

    @Override
    public void close() {
        for (ExecutorService e : lanes) e.shutdownNow();
        for (ExecutorService e : lanes) {
            try {
                e.awaitTermination(1, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
