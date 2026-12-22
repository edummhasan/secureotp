package bd.secureotp.cluster;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformApi;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform's bank API over HTTPS and JSON, for banks whose systems are not in Java. JDK built-in server only.
 *
 * <p>Each bank authenticates with its own API key ({@code Authorization: Bearer <key>}); the key decides which bank
 * the call is for, so a bank can never act for another (the platform also checks that the service belongs to it).
 * Byte fields are base64. Retries are safe: send an {@code Idempotency-Key} header and a repeat gets the first answer
 * (the same key with a different request is refused with 422). TLS is hybrid post-quantum ({@link PqTls}); plain HTTP is for loopback and the lab.
 * Errors: 400 bad request, 401 no or wrong key, 403 not your service, 409 wrong state, 503 cluster unavailable.
 *
 * <pre>
 * POST /v1/registrations                     {msisdn, serviceId, accountRef}         -> {registrationId}
 * GET  /v1/registrations/{id}                                                        -> {simId}
 * POST /v1/registrations/{id}/activation-message {hint, policy}                     -> {message}
 * POST /v1/registrations/{id}/confirm        {signature, hint, policy}
 * POST /v1/slots/confirm                     {serviceId, simId | msisdn, confirmTag} -> {state}
 * POST /v1/slots/reject                      {serviceId, simId | msisdn, tags}
 * POST /v1/handover/prepare                  {serviceId, simId}                      -> {ticketId, header, keyHash}
 * POST /v1/slots/endpoint-change             {serviceId, simId, movedTag?}
 * POST /v1/slots/revoke                      {serviceId, msisdn, tag}
 * GET  /v1/slots/state?serviceId=..&msisdn=.. (or &simId=..)                          -> {state}
 * POST /v1/otp/prepare                       {serviceId, msisdn}                     -> {ticketId, header, keyHash}
 * POST /v1/otp/deliver                       {ticketId, message}       (sealed by the bank; for codes, unlocks and moves)
 * POST /v1/unlock/prepare                    {serviceId, msisdn}                     -> {ticketId, header, keyHash}
 * POST /v1/inbox                             {msisdn, text}
 * PUT  /v1/keys                              {publicKey, entrySignature}     (a new setup key, signed by the bank)
 * GET  /v1/wording  -> {mode};  PUT /v1/wording {mode}   (BUILT_IN or BANK_WORDING)
 * </pre>
 */
public final class BankApiServer implements AutoCloseable {
    private static final int MAX_BODY = 64 * 1024;
    private static final int IDEMPOTENCY_ENTRIES = 50_000;

    static {
        // A client that sends its request one byte at a time must not hold a thread for ever (JDK server limits, seconds).
        if (System.getProperty("sun.net.httpserver.maxReqTime") == null) System.setProperty("sun.net.httpserver.maxReqTime", "20");
        if (System.getProperty("sun.net.httpserver.maxRspTime") == null) System.setProperty("sun.net.httpserver.maxRspTime", "60");
    }

    private record Response(int status, String body) {}

    /** The first request with an idempotency key: what it asked, and its answer. */
    private record First(String request, CompletableFuture<Response> answer) {}

    private final HttpServer http;
    private final PlatformApi platform;
    private final Map<String, String> senderByKey;
    private final Metrics metrics;
    private final ThreadPoolExecutor workers;
    private final Map<String, First> idempotent = new ConcurrentHashMap<>();
    private final java.util.Deque<String> idempotentOrder = new java.util.concurrent.ConcurrentLinkedDeque<>();

    /**
     * @param platform    usually a {@link ClusterClient} pointing at the cluster
     * @param senderByKey API key -> bank (sender id)
     * @param tls         server TLS context (production), or null for plain HTTP (lab)
     * @param metrics     where to count requests, or null
     */
    public BankApiServer(PlatformApi platform, Map<String, String> senderByKey, InetSocketAddress at, SSLContext tls,
                         Metrics metrics) throws IOException {
        if (tls == null) PlainText.require(at, "the bank API");
        this.platform = platform;
        this.senderByKey = Map.copyOf(senderByKey);
        this.metrics = metrics;
        if (tls != null) {
            HttpsServer s = HttpsServer.create(at, 0);
            s.setHttpsConfigurator(PqTls.server(tls));
            http = s;
        } else {
            http = HttpServer.create(at, 0);
        }
        // Bounded: under overload a bank gets 503 at once instead of waiting in an endless queue.
        workers = new ThreadPoolExecutor(8, 64, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(2_000), r -> {
            Thread t = new Thread(r, "bank-api");
            t.setDaemon(true);
            return t;
        }, (r, ex) -> {
            throw new java.util.concurrent.RejectedExecutionException("busy");
        });
        http.setExecutor(command -> {
            try {
                workers.execute(command);
            } catch (java.util.concurrent.RejectedExecutionException e) {
                command.run();                               // the handler sees the pool is full and answers 503
            }
        });
        http.createContext("/v1/", this::handle);
        http.start();
    }

    public int port() {
        return http.getAddress().getPort();
    }

    private void handle(HttpExchange ex) throws IOException {
        String endpoint = "unknown";
        Response r;
        try {
            if (workers.getQueue().remainingCapacity() == 0) {
                r = new Response(503, err("server busy; retry with back-off"));
            } else {
                String sender = authenticate(ex);
                if (sender == null) {
                    r = new Response(401, err("missing or wrong API key"));
                } else {
                    endpoint = ex.getRequestMethod() + " " + template(ex.getRequestURI().getPath());
                    String body = readBody(ex);
                    String key = ex.getRequestHeaders().getFirst("Idempotency-Key");
                    r = key == null ? route(ex, sender, body) : once(sender + "\u0000" + key, endpoint(ex) + "\u0000" + Hex.encode(SotpCrypto.sha384(body.getBytes(StandardCharsets.UTF_8))), () -> route(ex, sender, body));
                }
            }
        } catch (IllegalArgumentException e) {
            r = new Response(400, err(e.getMessage()));
        } catch (Exception e) {
            r = new Response(500, err("internal error"));
        }
        if (metrics != null) {
            metrics.counter("sotp_api_requests_total", "Bank API requests by endpoint and status",
                    "endpoint=\"" + Metrics.escape(endpoint) + "\",status=\"" + r.status() + "\"").increment();
        }
        byte[] b = r.body().getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(r.status(), b.length);
        try (OutputStream o = ex.getResponseBody()) {
            o.write(b);
        }
    }

    /** Runs the call once per idempotency key; concurrent repeats wait for the first and get its answer. */
    private static String endpoint(HttpExchange ex) {
        return ex.getRequestMethod() + " " + ex.getRequestURI();
    }

    private Response once(String key, String request, java.util.function.Supplier<Response> call) {
        CompletableFuture<Response> mine = new CompletableFuture<>();
        First earlier = idempotent.putIfAbsent(key, new First(request, mine));
        if (earlier != null) {
            if (!earlier.request().equals(request)) return new Response(422, err("this Idempotency-Key was used for a different request"));
            return earlier.answer().join();
        }
        Response r;
        try {
            r = call.get();
        } catch (RuntimeException e) {
            idempotent.remove(key);
            mine.completeExceptionally(e);
            throw e;
        }
        if (r.status() >= 500) idempotent.remove(key);        // not a final answer: let the retry run again
        mine.complete(r);
        idempotentOrder.add(key);
        while (idempotentOrder.size() > IDEMPOTENCY_ENTRIES) {
            String old = idempotentOrder.poll();
            if (old != null) idempotent.remove(old);
        }
        return r;
    }

    private String authenticate(HttpExchange ex) {
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) return null;
        String given = auth.substring(7).trim();
        for (Map.Entry<String, String> e : senderByKey.entrySet()) {
            if (java.security.MessageDigest.isEqual(e.getKey().getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8))) {
                return e.getValue();
            }
        }
        return null;
    }

    private static String readBody(HttpExchange ex) throws IOException {
        try (InputStream in = ex.getRequestBody()) {
            byte[] b = in.readNBytes(MAX_BODY + 1);
            if (b.length > MAX_BODY) throw new IllegalArgumentException("request body too large");
            return new String(b, StandardCharsets.UTF_8);
        }
    }

    private static String template(String path) {
        return path.replaceAll("/registrations/\\d+", "/registrations/{id}");
    }

    // ------------------------------------------------------------------ routing

    private Response route(HttpExchange ex, String sender, String body) {
        String method = ex.getRequestMethod(), path = ex.getRequestURI().getPath();
        Map<String, Object> in = body.isBlank() ? Map.of() : Json.parseObject(body);
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            if (method.equals("POST") && path.equals("/v1/registrations")) {
                String msisdn = str(in, "msisdn");
                String account = in.containsKey("accountRef") ? str(in, "accountRef") : msisdn;
                out.put("registrationId", platform.startRegistration(sender, msisdn, lng(in, "serviceId"), account));
            } else if (path.matches("/v1/registrations/\\d+(/.*)?")) {
                String[] p = path.split("/");
                long id = Long.parseLong(p[3]);
                String tail = p.length > 4 ? p[4] : "";
                if (method.equals("GET") && tail.isEmpty()) {
                    out.put("simId", b64(platform.registrationSim(sender, id)));
                } else if (method.equals("POST") && tail.equals("activation-message")) {
                    out.put("message", b64(platform.activationToSign(sender, id, str(in, "hint"), (int) lng(in, "policy"))));
                } else if (method.equals("POST") && tail.equals("confirm")) {
                    platform.institutionConfirm(sender, id, bytes(in, "signature"), str(in, "hint"), (int) lng(in, "policy"));
                } else {
                    return notFound();
                }
            } else if (method.equals("POST") && path.equals("/v1/slots/confirm")) {
                long sid = lng(in, "serviceId");
                Platform.SlotState s = in.containsKey("simId") ? platform.confirmSlot(sender, bytes(in, "simId"), sid, bytes(in, "confirmTag"))
                        : platform.confirmSlot(sender, str(in, "msisdn"), sid, bytes(in, "confirmTag"));
                out.put("state", s.name());
            } else if (method.equals("POST") && path.equals("/v1/slots/reject")) {
                long sid = lng(in, "serviceId");
                if (in.containsKey("simId")) platform.rejectSlot(sender, bytes(in, "simId"), sid, bytes(in, "tags"));
                else platform.rejectSlot(sender, str(in, "msisdn"), sid, bytes(in, "tags"));
            } else if (method.equals("POST") && path.equals("/v1/slots/endpoint-change")) {
                platform.confirmEndpointChange(sender, bytes(in, "simId"), lng(in, "serviceId"), in.containsKey("movedTag") ? bytes(in, "movedTag") : null);
            } else if (method.equals("POST") && path.equals("/v1/handover/prepare")) {
                ticket(out, platform.prepareHandover(sender, bytes(in, "simId"), lng(in, "serviceId")));
            } else if (method.equals("POST") && path.equals("/v1/slots/revoke")) {
                platform.revoke(sender, str(in, "msisdn"), lng(in, "serviceId"), bytes(in, "tag"));
            } else if (method.equals("GET") && path.equals("/v1/slots/state")) {
                Map<String, String> q = query(ex.getRequestURI().getRawQuery());
                long sid = Long.parseLong(need(q, "serviceId"));
                if (!platform.ownsService(sender, sid)) throw new SecurityException("service " + sid + " is not yours");
                Platform.SlotState s = q.containsKey("simId") ? platform.slotState(Base64.getDecoder().decode(q.get("simId")), sid)
                        : platform.slotState(need(q, "msisdn"), sid);
                out.put("state", s == null ? null : s.name());
            } else if (method.equals("POST") && path.equals("/v1/otp/prepare")) {
                ticket(out, platform.prepareOtp(sender, str(in, "msisdn"), lng(in, "serviceId")));
            } else if (method.equals("POST") && path.equals("/v1/otp/deliver")) {
                platform.deliverPrepared(sender, lng(in, "ticketId"), bytes(in, "message"));
            } else if (method.equals("POST") && path.equals("/v1/unlock/prepare")) {
                ticket(out, platform.prepareUnlock(sender, str(in, "msisdn"), lng(in, "serviceId")));
            } else if (method.equals("POST") && path.equals("/v1/inbox")) {
                platform.sendInboxText(sender, str(in, "msisdn"), str(in, "text"));
            } else if (path.equals("/v1/keys") && method.equals("PUT")) {
                platform.rekeySender(sender, bytes(in, "publicKey"), bytes(in, "entrySignature"));
            } else if (path.equals("/v1/wording") && method.equals("GET")) {
                out.put("mode", platform.wordingMode(sender).name());
            } else if (path.equals("/v1/wording") && method.equals("PUT")) {
                platform.setWordingMode(sender, Platform.WordingMode.valueOf(str(in, "mode")));
            } else {
                return notFound();
            }
            return new Response(200, Json.write(out));
        } catch (ClusterUnavailableException e) {
            return new Response(503, err(e.getMessage()));
        } catch (SecurityException e) {
            return new Response(403, err(e.getMessage()));
        } catch (IllegalArgumentException e) {
            return new Response(400, err(e.getMessage()));
        } catch (IllegalStateException e) {
            return new Response(409, err(e.getMessage()));
        }
    }

    private static void ticket(Map<String, Object> out, Platform.Ticket t) {
        out.put("ticketId", t.id());
        out.put("header", b64(t.header()));
        out.put("keyHash", b64(t.keyHash()));
    }

    private static Response notFound() {
        return new Response(404, err("no such endpoint"));
    }

    private static String err(String message) {
        return Json.write(Map.of("error", message == null ? "error" : message));
    }

    private static String str(Map<String, Object> in, String k) {
        Object v = in.get(k);
        if (!(v instanceof String s)) throw new IllegalArgumentException("field '" + k + "' (text) is required");
        return s;
    }

    private static long lng(Map<String, Object> in, String k) {
        Object v = in.get(k);
        if (!(v instanceof Long l)) throw new IllegalArgumentException("field '" + k + "' (whole number) is required");
        return l;
    }

    private static byte[] bytes(Map<String, Object> in, String k) {
        try {
            return Base64.getDecoder().decode(str(in, k));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("field '" + k + "' must be base64");
        }
    }

    private static String b64(byte[] b) {
        return b == null ? null : Base64.getEncoder().encodeToString(b);
    }

    private static String need(Map<String, String> q, String k) {
        String v = q.get(k);
        if (v == null) throw new IllegalArgumentException("query parameter '" + k + "' is required");
        return v;
    }

    static Map<String, String> query(String raw) {
        Map<String, String> m = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) return m;
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            String k = URLDecoder.decode(eq < 0 ? part : part.substring(0, eq), StandardCharsets.UTF_8);
            String v = eq < 0 ? "" : URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
            m.put(k, v);
        }
        return m;
    }

    @Override
    public void close() {
        http.stop(0);
        workers.shutdownNow();
    }
}
