package bd.secureotp.cluster.raft;

import java.time.Duration;

/**
 * Timing and limits. Election timeouts are randomised in [min, max] so that one node usually wins at once; the
 * heartbeat must be well below the minimum, and an RPC timeout below that too.
 *
 * @param maxBatch          entries per AppendEntries (and per fsync on the follower)
 * @param maxPending        commands accepted but not yet applied on the leader before it answers BUSY (backpressure)
 * @param forwardTimeout    how long a follower waits for the leader when it forwards a local command
 * @param snapshotThreshold take a snapshot and compact the log after this many applied entries (0: never)
 * @param snapshotChunk     bytes per InstallSnapshot message
 */
public record RaftConfig(Duration electionTimeoutMin, Duration electionTimeoutMax, Duration heartbeat,
                         Duration rpcTimeout, Duration tick, int maxBatch, int maxPending, Duration forwardTimeout,
                         long snapshotThreshold, int snapshotChunk) {
    public static RaftConfig defaults() {
        return new RaftConfig(Duration.ofMillis(300), Duration.ofMillis(600), Duration.ofMillis(60),
                Duration.ofMillis(250), Duration.ofMillis(10), 512, 20_000, Duration.ofSeconds(5), 10_000, 1 << 20);
    }

    /** Fast timings for tests and the lab on one machine. */
    public static RaftConfig fast() {
        return new RaftConfig(Duration.ofMillis(150), Duration.ofMillis(300), Duration.ofMillis(30),
                Duration.ofMillis(100), Duration.ofMillis(5), 64, 10_000, Duration.ofSeconds(2), 10_000, 1 << 20);
    }

    public RaftConfig withSnapshots(long threshold, int chunk) {
        return new RaftConfig(electionTimeoutMin, electionTimeoutMax, heartbeat, rpcTimeout, tick, maxBatch, maxPending,
                forwardTimeout, threshold, chunk);
    }

    public RaftConfig {
        if (electionTimeoutMax.compareTo(electionTimeoutMin) < 0) throw new IllegalArgumentException("max < min");
        if (heartbeat.compareTo(electionTimeoutMin) >= 0) throw new IllegalArgumentException("heartbeat must be < election timeout");
        if (snapshotChunk < 1) throw new IllegalArgumentException("snapshotChunk");
    }
}
