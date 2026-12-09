package bd.secureotp.lab;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicLong;

/** A clock the lab can move forward. Starts at 2026-12-06 09:00 Dhaka. */
public final class MutableClock extends Clock {
    private final AtomicLong millis = new AtomicLong(1_796_540_400_000L);

    public void advanceSeconds(long s) {
        millis.addAndGet(s * 1000);
    }

    @Override
    public ZoneId getZone() {
        return ZoneOffset.ofHours(6);
    }

    @Override
    public Clock withZone(ZoneId zone) {
        return this;
    }

    @Override
    public Instant instant() {
        return Instant.ofEpochMilli(millis.get());
    }
}
