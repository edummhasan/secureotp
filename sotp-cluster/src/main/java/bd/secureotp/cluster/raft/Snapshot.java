package bd.secureotp.cluster.raft;

/**
 * The state machine's state as of a log index, with the cluster config in force there. Entries up to lastIndex
 * can then be dropped from the log (compaction), and a follower that is too far behind gets this instead.
 */
public record Snapshot(long lastIndex, long lastTerm, ClusterConfig config, byte[] data) {}
