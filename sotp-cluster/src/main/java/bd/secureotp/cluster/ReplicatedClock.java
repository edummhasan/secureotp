package bd.secureotp.cluster;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

/**
 * The platform's clock inside the cluster. It does not read the node's own clock: it shows the time the leader
 * stamped on the log entry being applied, so every node computes exactly the same timestamps, cooling-off ends and
 * counters. Never goes backwards, even if a new leader's clock is a little behind the old one's.
 */
final class ReplicatedClock extends Clock {
    private volatile long millis;
    private volatile long queryMillis;

    /** For a read-only query: the leader's own time (never earlier than the replicated time). 0 to clear. */
    void queryAt(long leaderNow) {
        queryMillis = leaderNow == 0 ? 0 : Math.max(leaderNow, millis);
    }

    long replicatedMillis() {
        return millis;
    }

    void set(long m) {
        millis = m;
    }

    void advanceTo(long leaderMillis) {
        if (leaderMillis > millis) millis = leaderMillis;
    }

    @Override
    public long millis() {
        long q = queryMillis;
        return q != 0 ? q : millis;
    }

    @Override
    public Instant instant() {
        return Instant.ofEpochMilli(millis());
    }

    @Override
    public ZoneId getZone() {
        return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
        throw new UnsupportedOperationException();
    }
}
