package bd.secureotp.cluster.raft;

/**
 * The service replicated by Raft. Every node applies the same committed commands in the same order, so a
 * deterministic state machine ends up in the same state on every node. Only the leader acts on the outside world.
 * All callbacks run on the node's single applier thread, so implementations need no locking of their own.
 */
public interface StateMachine {
    /**
     * Leader only, before a client command is appended: a chance to refuse it at once (rate limit, overload).
     * Return null to accept, or a reason.
     */
    default String admit(byte[] command) {
        return null;
    }

    /** Leader only, before append: may add values every node must agree on, such as the leader's clock. */
    default byte[] beforeAppend(byte[] command) {
        return command;
    }

    /**
     * Applies a committed command; returns its encoded result. A thrown exception is the command's result too
     * (it must be deterministic): the caller gets it as an ERROR reply. Never called for leader no-ops.
     */
    byte[] apply(long index, byte[] command) throws Exception;

    /** This node is leader and has applied every entry before its own first entry in this term. */
    default void onLeaderReady(long term) {}

    /** This node is no longer leader. */
    default void onFollower() {}
}
