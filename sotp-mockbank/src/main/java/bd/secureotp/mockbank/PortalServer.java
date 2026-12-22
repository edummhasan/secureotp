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

import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsServer;

/**
 * The bank's web app for SecureOTP (route R8), in plain JDK: com.sun.net.httpserver, JSON written by hand, a static
 * page with no third-party code. The same JSON API serves the bank's phone app.
 *
 * <pre>
 * POST /api/session                      {"account":"...","password":"...","code":"123456"}   returns {"token":"..."}
 * POST /api/session/confirm              {"code":"123456"}   a new authenticator code, before something that matters
 * DELETE /api/session                    sign out
 * GET  /api/secureotp                    status
 * POST /api/secureotp/turn-on            setup code (8 digits, 30 minutes)
 * POST /api/secureotp/turn-off
 * POST /api/secureotp/report-lost
 * GET  /                                 the page (index.html, app.js, portal.css)
 * </pre>
 *
 * Every API call but sign-in needs "Authorization: Bearer token". Answers are never cached. 403 with "codeNeeded" means: confirm
 * first. Plain HTTP works on this machine only; anywhere else the server needs a TLS context.
 */
public final class PortalServer implements AutoCloseable {

    private final BankPortal portal;
    private final HttpServer server;
    private final ExecutorService pool = Executors.newFixedThreadPool(4);

    /** Plain HTTP on this machine only. */
    public PortalServer(BankPortal portal, int port) throws IOException {
        this(portal, new InetSocketAddress("127.0.0.1", port), null);
    }

    public PortalServer(BankPortal portal, InetSocketAddress at, SSLContext tls) throws IOException {
        this.portal = portal;
        if (tls == null) {
            if (!at.getAddress().isLoopbackAddress()) throw new IllegalArgumentException("the portal needs TLS on " + at);
            server = HttpServer.create(at, 0);
        } else {
            HttpsServer s = HttpsServer.create(at, 0);
            s.setHttpsConfigurator(new HttpsConfigurator(tls));
            server = s;
        }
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
                        String b = body(x);
                        json(x, 200, "{\"token\":\"" + portal.signIn(text(b, "account", 34), text(b, "password", 200), text(b, "code", 6)) + "\"}");
                    }
                    case "POST /api/session/confirm" -> {
                        portal.confirm(token(x), text(body(x), "code", 6));
                        json(x, 200, "{}");
                    }
                    case "DELETE /api/session" -> {
                        portal.signOut(token(x));
                        json(x, 200, "{}");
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
            } catch (BankPortal.CodeNeeded e) {
                json(x, 403, "{\"codeNeeded\":true,\"error\":" + q(e.getMessage()) + "}");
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

    /** A text field of a small, flat JSON object. IllegalArgumentException if it is missing or too long. */
    private static String text(String json, String field, int max) {
        Matcher m = Pattern.compile("\"" + field + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(json);
        if (!m.find()) throw new IllegalArgumentException(field + " missing");
        StringBuilder b = new StringBuilder();
        String s = m.group(1);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') {
                c = s.charAt(++i);
                switch (c) {
                    case 'n' -> c = '\n';
                    case 'r' -> c = '\r';
                    case 't' -> c = '\t';
                    case 'b' -> c = '\b';
                    case 'f' -> c = '\f';
                    case 'u' -> {
                        if (i + 4 >= s.length()) throw new IllegalArgumentException("bad " + field);
                        c = (char) Integer.parseInt(s.substring(i + 1, i + 5), 16);
                        i += 4;
                    }
                    default -> { }
                }
            }
            b.append(c);
        }
        if (b.length() > max) throw new IllegalArgumentException(field + " too long");
        return b.toString();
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
        if (x instanceof HttpsExchange) h.set("Strict-Transport-Security", "max-age=31536000");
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
