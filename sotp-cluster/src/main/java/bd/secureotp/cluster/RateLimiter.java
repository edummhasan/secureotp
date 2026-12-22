package bd.secureotp.cluster;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Token bucket per bank, with a short lock per bucket only (banks never wait on each other). Applied on the leader before a call
 * enters the log, so a bank that floods the platform slows only itself.
 */
final class RateLimiter {
    private final double perSecond;
    private final double burst;
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    /** @param perSecond sustained calls per second per bank (0 or less: no limit) */
    RateLimiter(double perSecond, double burst) {
        this.perSecond = perSecond;
        this.burst = Math.max(1, burst);
    }

    boolean tryAcquire(String key) {
        if (perSecond <= 0) return true;
        return buckets.computeIfAbsent(key, k -> new Bucket(burst)).take(perSecond, burst);
    }

    private static final class Bucket {
        private double tokens;
        private long last = System.nanoTime();

        Bucket(double tokens) {
            this.tokens = tokens;
        }

        synchronized boolean take(double rate, double cap) {
            long now = System.nanoTime();
            tokens = Math.min(cap, tokens + (now - last) / 1e9 * rate);
            last = now;
            if (tokens < 1) return false;
            tokens -= 1;
            return true;
        }
    }
}
