package bd.secureotp.cluster;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;

import bd.secureotp.platform.Platform;

/**
 * POSTs a bank event as JSON with the JDK HTTP client. Byte fields are base64. A non-2xx answer or a network error
 * throws, and the dispatcher retries with back-off. Production: HTTPS with the bank's pinned certificate (PQ-TLS).
 */
final class HttpWebhook implements Platform.Webhook {
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    private final URI uri;

    HttpWebhook(String url) {
        this.uri = URI.create(url);
    }

    @Override
    public void onEvent(Platform.Event e) {
        send("unknown", e);
    }

    void send(String eventId, Platform.Event e) {
        HttpRequest req = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json").header("Idempotency-Key", eventId)
                .POST(HttpRequest.BodyPublishers.ofString(json(eventId, e))).build();
        try {
            HttpResponse<Void> r = HTTP.send(req, HttpResponse.BodyHandlers.discarding());
            if (r.statusCode() / 100 != 2) throw new IllegalStateException("webhook answered " + r.statusCode());
        } catch (java.io.IOException ex) {
            throw new IllegalStateException("webhook unreachable: " + ex.getMessage(), ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", ex);
        }
    }

    static String json(String eventId, Platform.Event e) {
        StringBuilder b = new StringBuilder("{");
        field(b, "eventId", eventId);
        field(b, "type", e.type());
        field(b, "msisdn", e.msisdn());
        b.append("\"serviceId\":").append(e.serviceId()).append(',');
        b.append("\"keyVersion\":").append(e.keyVersion()).append(',');
        field(b, "simId", b64(e.simId()));
        field(b, "signPub", b64(e.signPub()));
        field(b, "boxPub", b64(e.boxPub()));
        field(b, "tag", b64(e.tag()));
        b.append("\"reference\":").append(e.reference()).append(',');
        field(b, "accountRef", e.accountRef());
        field(b, "replaces", b64(e.replaces()));
        b.append("\"coolingUntil\":").append(e.coolingUntil()).append(',');
        field(b, "slotKey", b64(e.slotKey()));
        Platform.HandoverProof h = e.handover();
        if (h == null) {
            b.append("\"handover\":null");
        } else {
            b.append("\"handover\":{");
            field(b, "oldSimId", b64(h.oldSimId()));
            b.append("\"keyVersion\":").append(h.keyVersion()).append(',');
            b.append("\"counter\":").append(h.counter()).append(',');
            field(b, "requestBody", b64(h.requestBody()));
            b.append("\"decision\":").append(h.decision()).append(',');
            field(b, "signature", b64(h.signature()));
            field(b, "newSimId", b64(h.newSimId()));
            b.append("\"newSignPub\":").append(quote(b64(h.newSignPub()))).append('}');
        }
        return b.append('}').toString();
    }

    private static String b64(byte[] v) {
        return v == null ? null : Base64.getEncoder().encodeToString(v);
    }

    private static void field(StringBuilder b, String name, String value) {
        b.append('"').append(name).append("\":").append(quote(value)).append(',');
    }

    static String quote(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }
}
