package bd.secureotp.mockbank;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * The bank's web app for SecureOTP (route R8), in plain JDK: com.sun.net.httpserver, JSON written by hand, a static
 * page with no third-party code. The same JSON API serves the bank's phone app.
 *
 * <pre>
 * POST /api/session                      {"account":"..."}   lab sign-in, returns {"token":"..."}
 * GET  /api/secureotp                    status
 * POST /api/secureotp/turn-on            setup code (8 digits, 30 minutes)
 * POST /api/secureotp/turn-off
 * POST /api/secureotp/report-lost
 * GET  /                                 the page (index.html, app.js, portal.css)
 * </pre>
 *
 * Every API call but sign-in needs "Authorization: Bearer token". Answers are never cached. LAB ONLY: plain HTTP on
 * localhost; a real bank serves this behind its own TLS, login and second factor.
 */
public final class PortalServer implements AutoCloseable {
    private static final Pattern ACCOUNT = Pattern.compile("\"account\"\\s*:\\s*\"([0-9A-Za-z-]{1,34})\"");

    private final BankPortal portal;
    private final HttpServer server;
    private final ExecutorService pool = Executors.newFixedThreadPool(4);

    public PortalServer(BankPortal portal, int port) throws IOException {
        this.portal = portal;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", this::handle);
        server.setExecutor(pool);
        server.start();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    private void handle(HttpExchange x) throws IOException {
        try (x) {
            String path = x.getRequestURI().getPath();
            String method = x.getRequestMethod();
            try {
                switch (method + " " + path) {
                    case "GET /", "GET /index.html" -> resource(x, "index.html", "text/html; charset=utf-8");
                    case "GET /app.js" -> resource(x, "app.js", "text/javascript; charset=utf-8");
                    case "GET /portal.css" -> resource(x, "portal.css", "text/css; charset=utf-8");
                    case "POST /api/session" -> {
                        Matcher m = ACCOUNT.matcher(body(x));
                        if (!m.find()) {
                            json(x, 400, "{\"error\":\"account missing\"}");
                            return;
                        }
                        json(x, 200, "{\"token\":\"" + portal.signIn(m.group(1)) + "\"}");
                    }
                    case "GET /api/secureotp" -> json(x, 200, status(portal.status(token(x))));
                    case "POST /api/secureotp/turn-on" -> {
                        BankPortal.SetupCode c = portal.turnOn(token(x));
                        json(x, 200, "{\"code\":" + q(c.grouped()) + ",\"expiresAt\":" + c.expiresAt()
                                + ",\"accountHint\":" + q(c.accountHint()) + ",\"number\":" + q(c.maskedNumber())
                                + ",\"instructions\":" + q(c.instructions()) + "}");
                    }
                    case "POST /api/secureotp/turn-off" -> {
                        String t = token(x);
                        portal.turnOff(t);
                        json(x, 200, status(portal.status(t)));
                    }
                    case "POST /api/secureotp/report-lost" -> {
                        String t = token(x);
                        portal.reportLost(t);
                        json(x, 200, status(portal.status(t)));
                    }
                    default -> json(x, 404, "{\"error\":\"not found\"}");
                }
            } catch (SecurityException e) {
                json(x, 401, "{\"error\":" + q(e.getMessage()) + "}");
            } catch (IllegalStateException | IllegalArgumentException e) {
                json(x, 409, "{\"error\":" + q(e.getMessage()) + "}");
            }
        }
    }

    private static String status(BankPortal.StatusView v) {
        return "{\"status\":" + q(v.status().name()) + ",\"number\":" + q(v.maskedNumber()) + ",\"message\":"
                + q(v.message()) + ",\"inPersonHelp\":" + q(v.inPersonHelp()) + "}";
    }

    private static String token(HttpExchange x) {
        String h = x.getRequestHeaders().getFirst("Authorization");
        return h != null && h.startsWith("Bearer ") ? h.substring(7).trim() : null;
    }

    private static String body(HttpExchange x) throws IOException {
        try (InputStream in = x.getRequestBody()) {
            return new String(in.readNBytes(4096), StandardCharsets.UTF_8);
        }
    }

    private void resource(HttpExchange x, String name, String type) throws IOException {
        try (InputStream in = PortalServer.class.getResourceAsStream("/portal/" + name)) {
            if (in == null) {
                json(x, 404, "{\"error\":\"not found\"}");
                return;
            }
            send(x, 200, type, in.readAllBytes());
        }
    }

    private static void json(HttpExchange x, int code, String body) throws IOException {
        send(x, code, "application/json; charset=utf-8", body.getBytes(StandardCharsets.UTF_8));
    }

    private static void send(HttpExchange x, int code, String type, byte[] body) throws IOException {
        var h = x.getResponseHeaders();
        h.set("Content-Type", type);
        h.set("Cache-Control", "no-store");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
        h.set("Referrer-Policy", "no-referrer");
        x.sendResponseHeaders(code, body.length);
        try (OutputStream out = x.getResponseBody()) {
            out.write(body);
        }
    }

    /** JSON string literal. */
    static String q(String s) {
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
                    if (c < 0x20 || c == '<' || c == '>' || c == '&') b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }

    @Override
    public void close() {
        server.stop(0);
        pool.shutdownNow();
    }
}
