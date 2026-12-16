package bd.secureotp.cluster.raft;

/**
 * One entry of the replicated log. Its index is its position (from 1). An empty command is a leader's no-op,
 * which a new leader appends in its own term so that entries from earlier terms can be committed.
 */
public record LogEntry(long term, byte[] command) {
    public LogEntry {
        if (term < 1) throw new IllegalArgumentException("term must be >= 1");
        if (command == null) command = new byte[0];
    }

    public boolean isNoop() {
        return command.length == 0;
    }
}
