package bd.secureotp.cluster.raft;

import java.time.Duration;

/**
 * Timing and limits. Election timeouts are randomised in [min, max] so that one node usually wins at once; the
 * heartbeat must be well below the minimum, and an RPC timeout below that too.
 *
 * @param maxBatch    entries per AppendEntries (and per fsync on the follower)
 * @param maxPending  commands accepted but not yet applied on the leader before it answers BUSY (backpressure)
 * @param forwardTimeout how long a follower waits for the leader when it forwards a local command
 */
public record RaftConfig(Duration electionTimeoutMin, Duration electionTimeoutMax, Duration heartbeat,
                         Duration rpcTimeout, Duration tick, int maxBatch, int maxPending, Duration forwardTimeout) {
    public static RaftConfig defaults() {
        return new RaftConfig(Duration.ofMillis(300), Duration.ofMillis(600), Duration.ofMillis(60),
                Duration.ofMillis(250), Duration.ofMillis(10), 512, 20_000, Duration.ofSeconds(5));
    }

    public RaftConfig {
        if (electionTimeoutMax.compareTo(electionTimeoutMin) < 0) throw new IllegalArgumentException("max < min");
        if (heartbeat.compareTo(electionTimeoutMin) >= 0) throw new IllegalArgumentException("heartbeat must be < election timeout");
    }
}
