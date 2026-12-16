package bd.secureotp.cluster.raft;

import java.util.List;

/**
 * Durable Raft state: the current term, the vote cast in it, and the log. Every method that changes state must be
 * durable when it returns (a node may only answer a vote or an append after its storage says so). Indexes start at 1;
 * index 0 is the empty log, with term 0. Callers serialise access (the node's lock); implementations need not.
 */
public interface RaftStorage extends AutoCloseable {
    long currentTerm();

    String votedFor();

    void saveTermAndVote(long term, String votedFor);

    long lastIndex();

    /** Term of the entry at index, 0 for index 0. */
    long termAt(long index);

    LogEntry entry(long index);

    /** Up to max entries starting at from (inclusive). */
    List<LogEntry> entries(long from, int max);

    /** Appends after lastIndex(). */
    void append(List<LogEntry> entries);

    /** Removes the entry at index and everything after it (a follower dropping a conflicting tail). */
    void truncateFrom(long index);

    @Override
    void close();
}
