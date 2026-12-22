package bd.secureotp.cluster;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformApi;
import bd.secureotp.protocol.Sop;

/**
 * A bank's side of the HTTPS/JSON bank API ({@link BankApiServer}), as a {@link PlatformApi}. It shows what a bank
 * written in any language sends, and lets the Java mock bank run over HTTP. Every call carries an Idempotency-Key
 * and is retried (with the same key) on 503 or a network error, so a repeat never runs twice.
 *
 * <p>Operator calls (adding banks, personalising SIMs, the catalog) are not part of the bank API; they go to the
 * operator connection given here, or throw if there is none.
 */
public final class HttpPlatformClient implements PlatformApi {
    private final HttpClient http;
    private final URI base;
    private final String apiKey;
    private final PlatformApi operator;

    /**
     * @param baseUrl  e.g. https://platform.example:8443
     * @param operator the operator's own connection for onboarding calls, or null
     */
    public HttpPlatformClient(String baseUrl, String apiKey, PlatformApi operator) {
        this(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build(), baseUrl, apiKey, operator);
    }

    public HttpPlatformClient(HttpClient http, String baseUrl, String apiKey, PlatformApi operator) {
        this.http = http;
        this.base = URI.create(baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl);
        this.apiKey = apiKey;
        this.operator = operator;
    }

    // ------------------------------------------------------------------ transport

    private Map<String, Object> call(String method, String path, Map<String, Object> body) {
        String key = UUID.randomUUID().toString();
        long backoff = 50;
        RuntimeException last = null;
        for (int attempt = 0; attempt < 8; attempt++) {
            HttpRequest.Builder b = HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(25))
                    .header("Authorization", "Bearer " + apiKey).header("Idempotency-Key", key);
            if (body == null) b.method(method, HttpRequest.BodyPublishers.noBody());
            else b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(Json.write(body)));
            try {
                HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
                Map<String, Object> json = r.body().isBlank() ? Map.of() : Json.parseObject(r.body());
                String msg = json.get("error") instanceof String s ? s : "HTTP " + r.statusCode();
                switch (r.statusCode()) {
                    case 200: return json;
                    case 400: throw new IllegalArgumentException(msg);
                    case 403: throw new SecurityException(msg);
                    case 409: throw new IllegalStateException(msg);
                    case 401: throw new SecurityException("API key refused");
                    case 503: last = new ClusterUnavailableException(msg); break;
                    default: throw new IllegalStateException(msg);
                }
            } catch (IOException e) {
                last = new ClusterUnavailableException("platform API unreachable: " + e.getMessage());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("interrupted", e);
            }
            try {
                Thread.sleep(backoff);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("interrupted", e);
            }
            backoff = Math.min(backoff * 2, 2000);
        }
        throw last;
    }

    private static Map<String, Object> body(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    private static byte[] unb64(Object o) {
        return o == null ? null : Base64.getDecoder().decode((String) o);
    }

    private static Platform.SlotState state(Object o) {
        return o == null ? null : Platform.SlotState.valueOf((String) o);
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private PlatformApi operator() {
        if (operator == null) throw new UnsupportedOperationException("an operator call, not part of the bank API");
        return operator;
    }

    // ------------------------------------------------------------------ operator calls

    @Override
    public void registerSender(String senderId, String displayName, byte[] institutionPub, List<Long> serviceIds,
                               Platform.Webhook webhook) {
        operator().registerSender(senderId, displayName, institutionPub, serviceIds, webhook);
    }

    @Override
    public byte[][] signedCatalog() {
        return operator().signedCatalog();
    }

    @Override
    public byte[] rootPublicKey() {
        return operator().rootPublicKey();
    }

    @Override
    public void provisionSim(String msisdn, byte[] simId) {
        operator().provisionSim(msisdn, simId);
    }

    @Override
    public byte[] personalisationPsk(byte[] simId) {
        return operator().personalisationPsk(simId);
    }

    @Override
    public byte[] currentSim(String msisdn) {
        return operator().currentSim(msisdn);
    }

    @Override
    public List<String> audit() {
        return operator().audit();
    }

    // ------------------------------------------------------------------ bank calls (senderId comes from the API key)

    @Override
    public void setWordingMode(String senderId, Platform.WordingMode mode) {
        call("PUT", "/v1/wording", body("mode", mode.name()));
    }

    @Override
    public Platform.WordingMode wordingMode(String senderId) {
        return Platform.WordingMode.valueOf((String) call("GET", "/v1/wording", null).get("mode"));
    }

    @Override
    public long startRegistration(String senderId, String msisdn, long serviceId) {
        return startRegistration(senderId, msisdn, serviceId, msisdn);
    }

    @Override
    public long startRegistration(String senderId, String msisdn, long serviceId, String accountRef) {
        return (Long) call("POST", "/v1/registrations", body("msisdn", msisdn, "serviceId", serviceId, "accountRef", accountRef))
                .get("registrationId");
    }

    @Override
    public byte[] activationToSign(long regId, String hint, int policy) {
        return unb64(call("POST", "/v1/registrations/" + regId + "/activation-message", body("hint", hint, "policy", (long) policy))
                .get("message"));
    }

    @Override
    public byte[] registrationSim(long regId) {
        return unb64(call("GET", "/v1/registrations/" + regId, null).get("simId"));
    }

    @Override
    public void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy) {
        call("POST", "/v1/registrations/" + regId + "/confirm", body("signature", b64(signature), "hint", hint, "policy", (long) policy));
    }

    @Override
    public Platform.SlotState confirmSlot(String senderId, String msisdn, long serviceId) {
        return state(call("POST", "/v1/slots/confirm", body("serviceId", serviceId, "msisdn", msisdn)).get("state"));
    }

    @Override
    public Platform.SlotState confirmSlot(String senderId, byte[] simId, long serviceId) {
        return state(call("POST", "/v1/slots/confirm", body("serviceId", serviceId, "simId", b64(simId))).get("state"));
    }

    @Override
    public void rejectSlot(String senderId, String msisdn, long serviceId) {
        call("POST", "/v1/slots/reject", body("serviceId", serviceId, "msisdn", msisdn));
    }

    @Override
    public void rejectSlot(String senderId, byte[] simId, long serviceId) {
        call("POST", "/v1/slots/reject", body("serviceId", serviceId, "simId", b64(simId)));
    }

    @Override
    public void confirmEndpointChange(String senderId, byte[] simId, long serviceId) {
        call("POST", "/v1/slots/endpoint-change", body("serviceId", serviceId, "simId", b64(simId)));
    }

    @Override
    public Platform.Ticket prepareOtp(String senderId, String msisdn, long serviceId) {
        Map<String, Object> r = call("POST", "/v1/otp/prepare", body("serviceId", serviceId, "msisdn", msisdn));
        return new Platform.Ticket((Long) r.get("ticketId"), unb64(r.get("header")), unb64(r.get("boxPub")));
    }

    @Override
    public void deliverPrepared(String senderId, long ticketId, byte[] message) {
        call("POST", "/v1/otp/deliver", body("ticketId", ticketId, "message", b64(message)));
    }

    @Override
    public void sealPrepared(String senderId, long ticketId, byte[] body) {
        call("POST", "/v1/otp/seal", body("ticketId", ticketId, "body", b64(body)));
    }

    @Override
    public void sendOtp(String senderId, String msisdn, long serviceId, Sop.OtpBody otp) {
        call("POST", "/v1/otp/send", body("serviceId", serviceId, "msisdn", msisdn, "otp", otp.otp(),
                "ttlSeconds", (long) otp.ttlSeconds(), "amountPoisha", otp.amountPoisha(), "payee", otp.payee(),
                "reference", otp.reference()));
    }

    @Override
    public void revoke(String senderId, String msisdn, long serviceId) {
        call("POST", "/v1/slots/revoke", body("serviceId", serviceId, "msisdn", msisdn));
    }

    @Override
    public Object[] unlockToSign(String senderId, String msisdn, long serviceId) {
        Map<String, Object> r = call("POST", "/v1/unlock/prepare", body("serviceId", serviceId, "msisdn", msisdn));
        return new Object[] {r.get("counter"), unb64(r.get("message"))};
    }

    @Override
    public void sendUnlock(String senderId, String msisdn, long serviceId, long counter, byte[] signature) {
        call("POST", "/v1/unlock/send", body("serviceId", serviceId, "msisdn", msisdn, "counter", counter, "signature", b64(signature)));
    }

    @Override
    public void sendInboxText(String from, String msisdn, String text) {
        call("POST", "/v1/inbox", body("from", from, "msisdn", msisdn, "text", text));
    }

    @Override
    public Platform.SlotState slotState(String msisdn, long serviceId) {
        return state(call("GET", "/v1/slots/state?serviceId=" + serviceId + "&msisdn=" + enc(msisdn), null).get("state"));
    }

    @Override
    public Platform.SlotState slotState(byte[] simId, long serviceId) {
        return state(call("GET", "/v1/slots/state?serviceId=" + serviceId + "&simId=" + enc(b64(simId)), null).get("state"));
    }
}
