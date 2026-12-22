package bd.secureotp.mockbank;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import bd.secureotp.platform.Platform;

/**
 * SecureOTP inside the bank's own app or internet banking: route R8 (docs/JOURNEYS_R8_PORTAL.md). It needs no USSD,
 * so it serves customers who have no USSD banking menu, such as foreign residents who hold a passport, not an NID.
 *
 * The portal is a control panel, never a key store. A web page or phone app cannot reach the SIM's keys (browsers
 * have no SIM access at all; iPhone apps neither; Android apps only through OMAPI with operator access rules), and
 * SecureOTP does not want them to: every key is still made and kept on the SIM, and the customer still types the
 * setup code and the SecureOTP PIN on the SIM's own screen. What the portal adds is a signed-in place to:
 *
 *  - turn SecureOTP on (shows an 8-digit setup code that lasts 30 minutes; the SIM screen opens by itself),
 *  - see the status (off, waiting for the SIM, on, limited after a SIM change, waiting for the old SIM),
 *  - move to a new SIM on the same number (turn on again: the usual move and cooling-off rules apply),
 *  - turn SecureOTP off or report the phone lost (removes the bank from the SIM at once),
 *  - see where to go for what cannot be done online (PIN unlock, lost SIM on a new number), by document type.
 *
 * Changing the registered number, unlocking the PIN and recovering without the old SIM stay in person: a stolen
 * online login must never be enough to point a bank's codes at another SIM.
 *
 * Sign-in takes a password and a code from an authenticator app ({@link CustomerSignIn}). Turning SecureOTP on or off, or
 * reporting the phone lost, needs a sign-in or a new code from the last 5 minutes: a page left open is not enough.
 */
public final class BankPortal {
    /** Internet banking codes are read off another screen, so they are longer and last longer than USSD codes. */
    public static final int CODE_DIGITS = 8;
    public static final long SESSION_TTL_S = 900, FRESH_S = 300;

    public record Session(String accountNo, long expiresAt, long provedAt) {}

    /** Signed in too long ago for this: give a new code from the authenticator app ({@link #confirm}). */
    public static final class CodeNeeded extends IllegalStateException {
        private static final long serialVersionUID = 1;

        CodeNeeded() {
            super("Enter a new code from your authenticator app first.");
        }
    }

    /** What the turn-on screen shows. */
    public record SetupCode(String code, String grouped, long expiresAt, String accountHint, String maskedNumber,
            String instructions) {}

    /** What the status screen shows. */
    public record StatusView(DemoBank.Status status, String maskedNumber, String message, String inPersonHelp) {}

    private final DemoBank bank;
    private final Platform platform;
    private final Clock clock;
    private final CustomerSignIn signIn;
    private final SecureRandom rng = new SecureRandom();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private volatile boolean labHook;
    private volatile String lastCodeShown;          // lab hook only: lets the virtual phone "read" the page

    public BankPortal(DemoBank bank, Platform platform, Clock clock) {
        this.bank = bank;
        this.platform = platform;
        this.clock = clock;
        this.signIn = new CustomerSignIn(clock);
    }

    /** The bank verified the customer and gives them internet banking. Returns the secret for the authenticator app. */
    public byte[] enrol(String accountNo, String password) {
        bank.idDocument(accountNo);                  // unknown account -> IllegalArgumentException
        sessions.values().removeIf(s -> s.accountNo().equals(accountNo));
        return signIn.enrol(accountNo, password);
    }

    /** Password and authenticator code. Returns a session token; SecurityException if either is wrong. */
    public String signIn(String accountNo, String password, String code) {
        signIn.check(accountNo, password, code);
        sessions.values().removeIf(s -> now() > s.expiresAt());
        byte[] t = new byte[24];
        rng.nextBytes(t);
        String token = HexFormat.of().formatHex(t);
        sessions.put(token, new Session(accountNo, now() + SESSION_TTL_S, now()));
        return token;
    }

    /** A new authenticator code from someone already signed in. */
    public void confirm(String token, String code) {
        String acct = account(token);
        signIn.checkCode(acct, code);
        sessions.computeIfPresent(token, (t, s) -> new Session(acct, s.expiresAt(), now()));
    }

    private String freshAccount(String token) {
        String acct = account(token);
        if (now() - sessions.get(token).provedAt() > FRESH_S) throw new CodeNeeded();
        return acct;
    }

    public void signOut(String token) {
        if (token != null) sessions.remove(token);
    }

    /** The account behind a live session, or SecurityException. */
    public String account(String token) {
        Session s = token == null ? null : sessions.get(token);
        if (s == null || now() > s.expiresAt()) {
            if (s != null) sessions.remove(token);
            throw new SecurityException("not signed in");
        }
        return s.accountNo();
    }

    /**
     * "Turn on SecureOTP". Also the way to move to a new SIM on the same number (a SIM swap at the operator): the bank
     * sees that the number's SIM is not the one it sends codes to and sets the account up there, with cooling-off.
     */
    public SetupCode turnOn(String token) {
        String acct = freshAccount(token);
        DemoBank.Status st = bank.status(acct);
        if (st == DemoBank.Status.WAITING_FOR_OLD_SIM) {
            throw new IllegalStateException("A move to a new SIM is already waiting for your old SIM.");
        }
        if (st == DemoBank.Status.ACTIVE || st == DemoBank.Status.LIMITED_AFTER_SIM_CHANGE) {
            byte[] inUse = bank.simInUse(acct);
            byte[] onNumber = platform.currentSim(registeredNumber(acct));
            if (onNumber == null || Arrays.equals(inUse, onNumber)) {
                throw new IllegalStateException("SecureOTP is already on for this account on this SIM.");
            }
        }
        String code = bank.enableSecureOtp(acct, CODE_DIGITS, DemoBank.LONG_SETUP_CODE_TTL_S);
        if (labHook) lastCodeShown = code;
        String grouped = code.substring(0, 4) + " " + code.substring(4);
        String hint = acct.substring(acct.length() - 4);
        String text = "Your setup code is " + grouped + ". A SecureOTP screen will open on the phone with number "
                + bank.maskedNumber(acct) + " within a minute. Enter this code there, then your SecureOTP PIN"
                + " (or choose one if this is your first bank). Never type your PIN on this page. The code works for "
                + (DemoBank.LONG_SETUP_CODE_TTL_S / 60) + " minutes.";
        return new SetupCode(code, grouped, now() + DemoBank.LONG_SETUP_CODE_TTL_S, hint, bank.maskedNumber(acct), text);
    }

    public StatusView status(String token) {
        String acct = account(token);
        DemoBank.Status st = bank.status(acct);
        String msg = switch (st) {
            case OFF -> "SecureOTP is off. " + bank.name + " sends codes by its usual method.";
            case WAITING_FOR_SIM -> "Waiting for you to enter the setup code on your SIM screen.";
            case ACTIVE -> "SecureOTP is on. Codes from " + bank.name + " go to your SIM only.";
            case LIMITED_AFTER_SIM_CHANGE -> "SecureOTP is on. Payments above Tk 5,000 wait until a 48-hour safety"
                    + " period ends, because your SIM, its PIN or SecureOTP itself was changed.";
            case WAITING_FOR_OLD_SIM -> "Approve the move on your old phone. If you no longer have it, "
                    + inPersonHelp(acct);
        };
        return new StatusView(st, bank.maskedNumber(acct), msg, inPersonHelp(acct));
    }

    /** "Turn off SecureOTP". */
    public void turnOff(String token) {
        bank.turnOff(freshAccount(token), "customer_online");
    }

    /** "My phone is lost or stolen": same as turning off, logged as a loss. */
    public void reportLost(String token) {
        bank.turnOff(freshAccount(token), "lost_reported_online");
    }

    /** Where to go for what the portal deliberately cannot do. */
    public String inPersonHelp(String accountNo) {
        return bank.idDocument(accountNo) == DemoBank.IdDocument.PASSPORT
                ? "For a forgotten SecureOTP PIN, a new phone number or a lost SIM, visit any " + bank.name
                        + " branch with your passport and valid visa or work permit."
                : "For a forgotten SecureOTP PIN, a new phone number or a lost SIM, visit any " + bank.name
                        + " branch or agent with your NID.";
    }

    /** Lab demo only: remember the code the page showed last, so that the virtual phone can "read" it. Off by default. */
    public BankPortal withLabHook() {
        labHook = true;
        return this;
    }

    /** The code the page showed last, or null unless {@link #withLabHook} was called. */
    public String lastCodeShown() {
        return lastCodeShown;
    }

    private String registeredNumber(String acct) {
        return bank.registeredNumber(acct);
    }

    private long now() {
        return clock.millis() / 1000;
    }
}
