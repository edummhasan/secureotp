package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.BankPortal;
import bd.secureotp.mockbank.CustomerSignIn;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.mockbank.PortalServer;
import bd.secureotp.platform.Platform;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * Route R8: a foreign resident (passport, no NID, no USSD banking) manages SecureOTP from the bank's web app over
 * real HTTP, while every key is still made on the SIM in jCardSim and the code and PIN are typed on the SIM screen.
 */
class PortalTest {
    static final String NUMBER = "8801911000045", ICCID = "8988011234567845821", SWAP_ICCID = "8988011234567845999";
    static final String ACCOUNT = "7001000045821";
    static final String PIN = "4826";
    static final long SID = 1001;

    LabNetwork lab;
    DemoBank bank;
    BankPortal portal;
    PortalServer server;
    ScriptedUser user;
    LabNetwork.Subscriber sub;
    final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void setUp() throws Exception {
        lab = new LabNetwork();
        bank = lab.addBank("demobank", "Demo Bank", SID);
        bank.addAccount(ACCOUNT, NUMBER, DemoBank.IdDocument.PASSPORT);
        portal = new BankPortal(bank, lab.platform, lab.clock);
        app = portal.enrol(ACCOUNT, "correct \"horse\" battery");
        server = new PortalServer(portal, 0);
        user = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        sub = lab.addSubscriber(NUMBER, ICCID, user);
    }

    @AfterEach
    void tearDown() throws Exception {
        server.close();
        lab.close();
    }

    // ------------------------------------------------------------------ HTTP helpers
    record Reply(int status, String body) {
        String field(String name) {
            Matcher m = Pattern.compile("\"" + name + "\":\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(body);
            return m.find() ? m.group(1) : null;
        }
    }

    Reply call(String method, String path, String token, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + path))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (token != null) b.header("Authorization", "Bearer " + token);
        HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals("no-store", r.headers().firstValue("Cache-Control").orElse(null));
        return new Reply(r.statusCode(), r.body());
    }

    static final String PASSWORD = "correct \\\"horse\\\" battery";        // as JSON
    byte[] app;

    String appCode() {
        return CustomerSignIn.codeAt(app, lab.clock.millis() / 1000);
    }

    Reply signIn(String account, String password, String code) throws Exception {
        return call("POST", "/api/session", null, "{\"account\":\"" + account + "\",\"password\":\"" + password + "\",\"code\":\"" + code + "\"}");
    }

    String signIn() throws Exception {
        lab.clock.advanceSeconds(30);                        // each code works once
        Reply r = signIn(ACCOUNT, PASSWORD, appCode());
        assertEquals(200, r.status());
        return r.field("token");
    }

    /** Turn on from the web page; the customer reads the code off the page and types it, then the PIN, on the SIM. */
    String turnOnFromWeb(String token, ScriptedUser u, boolean firstBank) throws Exception {
        AtomicReference<String> code = new AtomicReference<>();
        u.typeWhenKnown(code::get);
        if (firstBank) u.type(PIN).type(PIN);
        Reply r = call("POST", "/api/secureotp/turn-on", token, null);
        assertEquals(200, r.status(), r.body());
        String shown = r.field("code");
        assertTrue(shown.matches("\\d{4} \\d{4}"), "8 digits, grouped: " + shown);
        code.set(shown.replace(" ", ""));
        return shown;
    }

    String showCode(ScriptedUser u, long ref, long poisha) {
        int before = u.screens().size();
        u.choose("Show code").type(PIN);
        bank.sendOtp(ACCOUNT, ref, poisha, "ABC Store");
        await("code on screen", () -> u.screens().size() >= before + 3 && u.lastScreen().contains("Never tell"));
        String screen = u.lastScreen();
        return screen.substring(0, screen.indexOf('\n')).replace(" ", "");
    }

    // ------------------------------------------------------------------ tests
    @Test
    void foreignResidentTurnsOnFromTheWebWithoutUssd() throws Exception {
        String token = signIn();
        Reply before = call("GET", "/api/secureotp", token, null);
        assertEquals("OFF", before.field("status"));
        assertTrue(before.field("inPersonHelp").contains("passport"), "passport holders are sent to a branch, not an NID agent");
        assertEquals("+880 19** ***045", before.field("number"));

        turnOnFromWeb(token, user, true);
        await("SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));
        assertTrue(user.screens().stream().anyMatch(s -> s.startsWith("Set up SecureOTP for Demo Bank account ending 5821.")));
        assertEquals("ACTIVE", call("GET", "/api/secureotp", token, null).field("status"));
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(NUMBER, SID));

        String code = showCode(user, 7101, 1_250_050);
        assertTrue(bank.verifyEnteredOtp(7101, code), "codes reach the SIM as on every other route");

        Reply again = call("POST", "/api/secureotp/turn-on", token, null);
        assertEquals(409, again.status(), "already on for this SIM");
    }

    @Test
    void theWebNeverHoldsAKeyOrThePin() throws Exception {
        String token = signIn();
        turnOnFromWeb(token, user, true);
        await("SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));
        Reply s = call("GET", "/api/secureotp", token, null);
        assertFalse(s.body().contains(PIN), "the PIN is typed on the SIM only");
        assertFalse(s.body().toLowerCase().contains("key"), "no key material in any answer");
        assertTrue(user.screens().stream().anyMatch(x -> x.startsWith("Choose a 4-6 digit SecureOTP PIN")), "PIN chosen on the SIM");
    }

    @Test
    void anExpiredWebCodeIsRejected() throws Exception {
        String token = signIn();
        AtomicReference<String> code = new AtomicReference<>();
        user.typeWhenKnown(code::get).type(PIN).type(PIN);
        Reply r = call("POST", "/api/secureotp/turn-on", token, null);
        assertEquals("WAITING_FOR_SIM", call("GET", "/api/secureotp", token, null).field("status"));
        lab.clock.advanceSeconds((int) DemoBank.LONG_SETUP_CODE_TTL_S + 1);      // the customer comes back too late
        code.set(r.field("code").replace(" ", ""));
        await("bank refused the late code", () -> bank.log().contains("setup.rejected " + ACCOUNT));
        await("SIM told", () -> user.lastScreen() != null && user.lastScreen().startsWith("The setup code did not match."));
        assertNotEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(NUMBER, SID));
    }

    @Test
    void turningOffFromTheWebRemovesTheBankFromTheSim() throws Exception {
        String token = signIn();
        turnOnFromWeb(token, user, true);
        await("SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));

        Reply r = call("POST", "/api/secureotp/report-lost", token, null);
        assertEquals(200, r.status(), r.body());
        assertEquals("OFF", r.field("status"));
        await("SIM told", () -> "Demo Bank was removed from SecureOTP.".equals(user.lastScreen()));
        assertEquals(Platform.SlotState.REVOKED, lab.platform.slotState(NUMBER, SID));
        assertThrows(IllegalStateException.class, () -> bank.sendOtp(ACCOUNT, 7102, 0, "ABC Store"));
        await("plain SMS notice to the registered number",
                () -> sub.handset().inbox().stream().anyMatch(m -> m.contains("SecureOTP was turned off")));
        assertTrue(bank.log().contains("secureotp.turned_off " + ACCOUNT + " lost_reported_online"));

        // The customer can turn it on again later on the same SIM: a fresh setup, the existing PIN kept.
        turnOnFromWeb(token, user, false);
        await("SIM ready again", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));
        assertTrue(bank.verifyEnteredOtp(7103, showCode(user, 7103, 0)));
    }

    @Test
    void newSimOnTheSameNumberIsSetUpFromTheWebWithCoolingOff() throws Exception {
        String token = signIn();
        turnOnFromWeb(token, user, true);
        await("SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));

        ScriptedUser newUser = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        lab.swapSim(NUMBER, SWAP_ICCID, newUser);
        user = newUser;
        turnOnFromWeb(token, newUser, true);
        await("new SIM ready with cooling-off", () -> newUser.lastScreen() != null && newUser.lastScreen().contains("48 hours"));
        Reply s = call("GET", "/api/secureotp", token, null);
        assertEquals("LIMITED_AFTER_SIM_CHANGE", s.field("status"));
        assertTrue(s.field("message").contains("48-hour"));
        assertThrows(IllegalStateException.class, () -> bank.sendOtp(ACCOUNT, 7104, 2_000_000, "ABC Store"));
    }

    @Test
    void passportHoldersAreNotRecoveredByAnNidCheck() {
        assertThrows(IllegalArgumentException.class,
                () -> bank.unlockPinAfterCheck(ACCOUNT, DemoBank.InPersonCheck.AGENT_NID_BIOMETRIC));
        assertThrows(IllegalArgumentException.class,
                () -> bank.approveReplacementAfterCheck(ACCOUNT, DemoBank.InPersonCheck.BRANCH_NID));
        assertTrue(bank.log().contains("check.refused " + ACCOUNT + " AGENT_NID_BIOMETRIC"));
    }

    @Test
    void theApiNeedsASignedInSession() throws Exception {
        assertEquals(401, call("GET", "/api/secureotp", null, null).status());
        assertEquals(401, call("POST", "/api/secureotp/turn-on", "forged", null).status());
        String token = signIn();
        assertEquals(200, call("DELETE", "/api/session", token, null).status());
        assertEquals(401, call("POST", "/api/secureotp/turn-off", token, null).status());
        lab.clock.advanceSeconds(1);
        String t2 = signIn();
        lab.clock.advanceSeconds((int) BankPortal.SESSION_TTL_S + 1);
        assertEquals(401, call("GET", "/api/secureotp", t2, null).status(), "sessions expire");
    }

    @Test
    void signInNeedsBothStepsAndTellsAStrangerNothing() throws Exception {
        String wrong = appCode().equals("000000") ? "111111" : "000000";
        Reply[] refused = {signIn(ACCOUNT, "not the password", appCode()), signIn(ACCOUNT, PASSWORD, wrong), signIn("0000000000000", PASSWORD, wrong)};
        for (Reply r : refused) {
            assertEquals(401, r.status());
            assertEquals(refused[0].body(), r.body(), "the same answer whatever was wrong");
        }
        String code = appCode();
        assertEquals(200, signIn(ACCOUNT, PASSWORD, code).status());
        assertEquals(401, signIn(ACCOUNT, PASSWORD, code).status(), "a code seen over the shoulder works once");
        assertEquals(409, call("POST", "/api/session", null, "{\"account\":\"" + ACCOUNT + "\"}").status(), "account alone");
        lab.clock.advanceSeconds(60);
        for (int i = 0; i < CustomerSignIn.MAX_FAILURES; i++) signIn(ACCOUNT, "guess number " + i, wrong);
        lab.clock.advanceSeconds(60);
        assertEquals(401, signIn(ACCOUNT, PASSWORD, appCode()).status(), "locked after five tries");
        lab.clock.advanceSeconds((int) CustomerSignIn.LOCK_S);
        assertEquals(200, signIn(ACCOUNT, PASSWORD, appCode()).status());
        assertThrows(IllegalArgumentException.class, () -> portal.enrol(ACCOUNT, "short"));
    }

    @Test
    void aPageLeftOpenCannotTurnAnythingOnOrOff() throws Exception {
        String token = signIn();
        lab.clock.advanceSeconds((int) BankPortal.FRESH_S + 1);
        for (String action : new String[] {"turn-on", "turn-off", "report-lost"}) {
            Reply r = call("POST", "/api/secureotp/" + action, token, null);
            assertEquals(403, r.status());
            assertTrue(r.body().contains("\"codeNeeded\":true"));
        }
        assertEquals(200, call("GET", "/api/secureotp", token, null).status(), "looking is fine");
        String wrong = appCode().equals("000000") ? "111111" : "000000";
        assertEquals(401, call("POST", "/api/session/confirm", token, "{\"code\":\"" + wrong + "\"}").status());
        assertEquals(200, call("POST", "/api/session/confirm", token, "{\"code\":\"" + appCode() + "\"}").status());
        assertEquals(200, call("POST", "/api/secureotp/turn-on", token, null).status());
    }

    @Test
    void authenticatorCodesFollowRfc6238() {
        byte[] secret = "12345678901234567890123456789012".getBytes();        // RFC 6238 appendix B, SHA-256, last 6 digits
        assertEquals("119246", CustomerSignIn.codeAt(secret, 59));
        assertEquals("084774", CustomerSignIn.codeAt(secret, 1111111109L));
        assertEquals("062674", CustomerSignIn.codeAt(secret, 1111111111L));
        assertEquals("737706", CustomerSignIn.codeAt(secret, 20000000000L));
        assertTrue(CustomerSignIn.appLink("Demo Bank", ACCOUNT, "12345678901234567890".getBytes()).contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&"));
        assertThrows(IllegalArgumentException.class, () -> new PortalServer(portal, new java.net.InetSocketAddress("0.0.0.0", 0), null));
    }

    @Test
    void thePageIsServedWithoutThirdPartyCode() throws Exception {
        Reply page = call("GET", "/", null, null);
        assertEquals(200, page.status());
        assertTrue(page.body().contains("Turn on SecureOTP"));
        assertFalse(page.body().contains("http://") || page.body().contains("https://"), "no external scripts or fonts");
        assertEquals(200, call("GET", "/app.js", null, null).status());
        assertEquals(200, call("GET", "/portal.css", null, null).status());
    }
}
