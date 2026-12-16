package bd.secureotp.cluster.raft;

import java.util.List;

/** Messages between nodes (Raft RPCs) and from clients to nodes. Encoded by {@link Wire}. */
public sealed interface RaftMessage {
    /**
     * A candidate asks for a vote (Raft section 5.2). With preVote, it only asks whether it would win (Ongaro's
     * thesis, section 9.6): nobody changes term or vote, so a node that was cut off cannot disrupt the cluster.
     */
    record RequestVote(long term, String candidateId, long lastLogIndex, long lastLogTerm, boolean preVote)
            implements RaftMessage {}

    record VoteReply(long term, boolean granted) implements RaftMessage {}

    /** Heartbeat (no entries) or replication (Raft section 5.3). */
    record AppendEntries(long term, String leaderId, long prevIndex, long prevTerm, List<LogEntry> entries,
                         long leaderCommit) implements RaftMessage {}

    /**
     * @param lastIndex on success the follower's match index; on failure a hint where the leader should retry
     *                  (the follower's last index, or the first index of the conflicting term)
     */
    record AppendReply(long term, boolean success, long lastIndex) implements RaftMessage {}

    /**
     * The leader sends its snapshot to a follower that is too far behind (Raft section 7), in chunks.
     * @param config the cluster config in force at lastIndex
     */
    record InstallSnapshot(long term, String leaderId, long lastIndex, long lastTerm, byte[] config, long offset,
                           byte[] chunk, boolean done) implements RaftMessage {}

    /** @param nextOffset the byte the follower expects next; installed is true once the whole snapshot is in place */
    record InstallSnapshotReply(long term, long nextOffset, boolean installed) implements RaftMessage {}

    /** A read-only query, answered by the leader without a log entry (ReadIndex). */
    record ClientQuery(byte[] query) implements RaftMessage {}

    /** Membership change: op "add" (with address) or "remove". Answered with a ClientReply. */
    record AdminRequest(String op, String nodeId, String address) implements RaftMessage {}

    /** A command from a client (or forwarded by a follower) to be replicated and applied. */
    record ClientCommand(byte[] command) implements RaftMessage {}

    /**
     * @param status     OK, NOT_LEADER (retry at leaderHint), ERROR (the command failed; errorType/errorMessage),
     *                   BUSY (overloaded or rate limited: back off and retry)
     */
    record ClientReply(Status status, byte[] result, String leaderHint, String errorType, String errorMessage)
            implements RaftMessage {
        public enum Status { OK, NOT_LEADER, ERROR, BUSY }

        public static ClientReply ok(byte[] result) {
            return new ClientReply(Status.OK, result, null, null, null);
        }

        public static ClientReply notLeader(String hint) {
            return new ClientReply(Status.NOT_LEADER, null, hint, null, null);
        }

        public static ClientReply busy(String why) {
            return new ClientReply(Status.BUSY, null, null, "Busy", why);
        }

        public static ClientReply error(Throwable t) {
            return new ClientReply(Status.ERROR, null, null, t.getClass().getName(), String.valueOf(t.getMessage()));
        }
    }
}
