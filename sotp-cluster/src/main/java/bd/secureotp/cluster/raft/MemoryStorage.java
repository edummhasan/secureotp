package bd.secureotp.cluster.raft;

import java.util.ArrayList;
import java.util.List;

/** Raft state in memory only: for tests. Survives a node object being replaced, not a JVM exit. */
public final class MemoryStorage implements RaftStorage {
    private long term;
    private String votedFor;
    private final List<LogEntry> log = new ArrayList<>();      // log.get(0) is index base+1
    private long base;
    private Snapshot snapshot;

    @Override
    public synchronized long currentTerm() {
        return term;
    }

    @Override
    public synchronized String votedFor() {
        return votedFor;
    }

    @Override
    public synchronized void saveTermAndVote(long term, String votedFor) {
        this.term = term;
        this.votedFor = votedFor;
    }

    @Override
    public synchronized long lastIndex() {
        return base + log.size();
    }

    @Override
    public synchronized long snapshotIndex() {
        return base;
    }

    @Override
    public synchronized long termAt(long index) {
        if (index == base) return snapshot == null ? 0 : snapshot.lastTerm();
        if (index < base) throw new IllegalArgumentException("index " + index + " was compacted");
        return log.get((int) (index - base - 1)).term();
    }

    @Override
    public synchronized LogEntry entry(long index) {
        return log.get((int) (index - base - 1));
    }

    @Override
    public synchronized List<LogEntry> entries(long from, int max) {
        if (from <= base) throw new IllegalArgumentException("index " + from + " was compacted");
        int start = (int) (from - base - 1), end = (int) Math.min(log.size(), start + (long) max);
        return start >= end ? List.of() : new ArrayList<>(log.subList(start, end));
    }

    @Override
    public synchronized void append(List<LogEntry> entries) {
        log.addAll(entries);
    }

    @Override
    public synchronized void truncateFrom(long index) {
        while (base + log.size() >= index && !log.isEmpty()) log.remove(log.size() - 1);
    }

    @Override
    public synchronized void saveSnapshot(Snapshot s) {
        if (s.lastIndex() <= base) return;
        boolean keep = s.lastIndex() <= lastIndex() && termAt(s.lastIndex()) == s.lastTerm();
        List<LogEntry> rest = keep ? new ArrayList<>(log.subList((int) (s.lastIndex() - base), log.size())) : List.of();
        log.clear();
        log.addAll(rest);
        base = s.lastIndex();
        snapshot = s;
    }

    @Override
    public synchronized Snapshot snapshot() {
        return snapshot;
    }

    @Override
    public void close() {}
}
