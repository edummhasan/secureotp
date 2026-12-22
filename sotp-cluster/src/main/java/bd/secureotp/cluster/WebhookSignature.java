package bd.secureotp.cluster;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform's ML-DSA-65 signature on a webhook, and the check a bank does before it believes one.
 *
 * <p>Header {@code SOTP-Signature: t=<unix seconds>,v1=<base64>} over
 * {@code "SOTP webhook v1" || 0 || event id || 0 || t || 0 || body}. The bank pins the platform's public key.
 */
public final class WebhookSignature {
    public static final String HEADER = "SOTP-Signature";
    /** How far the clocks may differ, and so how long an old event could be replayed if ids were not remembered. */
    private static final long TOLERANCE_S = 300;
    private static final int REMEMBERED = 100_000;

    private final byte[] platformKey;
    private final Map<String, Boolean> seen = new LinkedHashMap<>(256, 0.75f, false) {
        private static final long serialVersionUID = 1;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) {
            return size() > REMEMBERED;
        }
    };

    /** @param platformKey the platform's pinned ML-DSA-65 public key */
    public WebhookSignature(byte[] platformKey) {
        this.platformKey = platformKey.clone();
    }

    static String sign(java.util.function.UnaryOperator<byte[]> signer, String eventId, long time, String body) {
        return "t=" + time + ",v1=" + Base64.getEncoder().encodeToString(signer.apply(message(eventId, time, body)));
    }

    private static byte[] message(String eventId, long time, String body) {
        return ("SOTP webhook v1\0" + eventId + "\0" + time + "\0" + body).getBytes(StandardCharsets.UTF_8);
    }

    /** True if the platform sent exactly this event, recently. Does not say whether it is a repeat: see {@link #firstTime}. */
    public boolean valid(String eventId, String header, String body, long now) {
        if (eventId == null || header == null || body == null || !header.startsWith("t=")) return false;
        int comma = header.indexOf(",v1=");
        if (comma < 0) return false;
        try {
            long t = Long.parseLong(header.substring(2, comma));
            if (Math.abs(now - t) > TOLERANCE_S) return false;
            return SotpCrypto.verify(platformKey, message(eventId, t, body), Base64.getDecoder().decode(header.substring(comma + 4)));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** The platform delivers at least once: true the first time this event id is seen, false for a repeat. */
    public synchronized boolean firstTime(String eventId) {
        return seen.put(eventId, Boolean.TRUE) == null;
    }
}
