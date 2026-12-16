package bd.secureotp.cluster.raft;

import java.util.List;

/**
 * Durable Raft state: the current term, the vote cast in it, the latest snapshot, and the log after it. Every method
 * that changes state must be durable when it returns. Indexes start at 1. Entries up to snapshotIndex() are gone
 * from the log (compacted); termAt(snapshotIndex()) is the snapshot's term. Callers serialise access.
 */
public interface RaftStorage extends AutoCloseable {
    long currentTerm();

    String votedFor();

    void saveTermAndVote(long term, String votedFor);

    /** Index of the last entry (the snapshot's index if the log after it is empty). */
    long lastIndex();

    /** 0 when there is no snapshot. */
    long snapshotIndex();

    /** Term of the entry at index, for snapshotIndex() <= index <= lastIndex() (0 for index 0). */
    long termAt(long index);

    LogEntry entry(long index);

    /** Up to max entries starting at from (from > snapshotIndex()). */
    List<LogEntry> entries(long from, int max);

    /** Appends after lastIndex(). */
    void append(List<LogEntry> entries);

    /** Removes the entry at index and everything after it (a follower dropping a conflicting tail). */
    void truncateFrom(long index);

    /**
     * Stores a snapshot and drops the log it covers. If the log holds the snapshot's last entry (same term), the
     * entries after it are kept; otherwise the whole log is dropped (a follower that installed a leader's snapshot).
     */
    void saveSnapshot(Snapshot s);

    /** The latest snapshot, or null. */
    Snapshot snapshot();

    @Override
    void close();
}
