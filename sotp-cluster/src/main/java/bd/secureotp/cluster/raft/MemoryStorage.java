package bd.secureotp.cluster.raft;

import java.util.ArrayList;
import java.util.List;

/** Raft state in memory only: for tests. A node that restarts with it has forgotten everything. */
public final class MemoryStorage implements RaftStorage {
    private long term;
    private String votedFor;
    private final List<LogEntry> log = new ArrayList<>();

    @Override
    public long currentTerm() {
        return term;
    }

    @Override
    public String votedFor() {
        return votedFor;
    }

    @Override
    public void saveTermAndVote(long term, String votedFor) {
        this.term = term;
        this.votedFor = votedFor;
    }

    @Override
    public long lastIndex() {
        return log.size();
    }

    @Override
    public long termAt(long index) {
        return index == 0 ? 0 : log.get((int) index - 1).term();
    }

    @Override
    public LogEntry entry(long index) {
        return log.get((int) index - 1);
    }

    @Override
    public List<LogEntry> entries(long from, int max) {
        int start = (int) from - 1, end = (int) Math.min(log.size(), start + (long) max);
        return start >= end ? List.of() : new ArrayList<>(log.subList(start, end));
    }

    @Override
    public void append(List<LogEntry> entries) {
        log.addAll(entries);
    }

    @Override
    public void truncateFrom(long index) {
        while (log.size() >= index) log.remove(log.size() - 1);
    }

    @Override
    public void close() {}
}
