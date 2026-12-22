package bd.secureotp.cluster.raft;

/**
 * One entry of the replicated log. Its index is its position (from 1).
 * COMMAND: a state machine command. NOOP: a new leader's first entry, so entries of earlier terms can be committed.
 * CONFIG: the cluster's member list ({@link ClusterConfig}); it takes effect on each node as soon as it is in its log.
 */
public record LogEntry(long term, Type type, byte[] data) {
    public enum Type { COMMAND, NOOP, CONFIG }

    public LogEntry {
        if (term < 1) throw new IllegalArgumentException("term must be >= 1");
        if (type == null) throw new IllegalArgumentException("type");
        if (data == null) data = new byte[0];
    }

    public static LogEntry command(long term, byte[] command) {
        return new LogEntry(term, Type.COMMAND, command);
    }

    public static LogEntry noop(long term) {
        return new LogEntry(term, Type.NOOP, new byte[0]);
    }

    public static LogEntry config(long term, ClusterConfig c) {
        return new LogEntry(term, Type.CONFIG, c.encode());
    }

    /** The command bytes (for COMMAND entries). */
    public byte[] command() {
        return data;
    }
}
