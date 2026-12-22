package bd.secureotp.mockbank;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Sign-in to internet banking: a password (kept as Argon2id, never as text) and a six-digit code from an authenticator app
 * (TOTP, RFC 6238, HMAC-SHA-256). Each code works once. Five wrong tries lock the account's sign-in for 15 minutes. The answer
 * is the same for a wrong password, a wrong code, an account that does not exist and a locked one.
 *
 * <p>A criminal who gets a customer to type both into a false page within half a minute can still sign in. That is why turning
 * SecureOTP on or off online also limits payments, and why SIM changes that matter stay in person. A bank that wants
 * to stop false pages as well uses passkeys (WebAuthn) here.
 */
public final class CustomerSignIn {
    public static final int MAX_FAILURES = 5, MIN_PASSWORD = 10;
    public static final long LOCK_S = 900, STEP_S = 30;
    private static final int MEMORY_KB = 19 * 1024, PASSES = 2, MAX_REMEMBERED = 100_000;
    private static final String REFUSED = "The sign-in details are not right, or there were too many tries. Try again, or in 15 minutes.";

    private static final class Login {
        final byte[] salt, hash, secret;
        long lastStep;

        Login(byte[] salt, byte[] hash, byte[] secret) {
            this.salt = salt;
            this.hash = hash;
            this.secret = secret;
        }
    }

    private final Clock clock;
    private final SecureRandom rng = new SecureRandom();
    private final Map<String, Login> logins = new HashMap<>();
    private final Login nobody;
    /** Times of recent wrong tries, for names that do not exist too. Oldest forgotten first. */
    private final Map<String, ArrayDeque<Long>> failures = new LinkedHashMap<>() {
        private static final long serialVersionUID = 1;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, ArrayDeque<Long>> e) {
            return size() > MAX_REMEMBERED;
        }
    };

    public CustomerSignIn(Clock clock) {
        this.clock = clock;
        nobody = login(java.util.HexFormat.of().formatHex(random(16)));
    }

    /**
     * After the bank has verified the customer (at a branch, or when the account was opened).
     *
     * @return the authenticator app's secret, shown once (see {@link #appLink})
     */
    public synchronized byte[] enrol(String accountNo, String password) {
        if (password == null || password.length() < MIN_PASSWORD) throw new IllegalArgumentException("use a password of " + MIN_PASSWORD + " characters or more");
        Login l = login(password);
        logins.put(accountNo, l);
        failures.remove(accountNo);
        return l.secret.clone();
    }

    /** What the QR code for the authenticator app says. */
    public static String appLink(String bank, String accountNo, byte[] secret) {
        String last4 = accountNo.substring(Math.max(0, accountNo.length() - 4));
        return "otpauth://totp/" + bank.replace(" ", "%20") + ":account%20ending%20" + last4 + "?secret=" + base32(secret) + "&issuer=" + bank.replace(" ", "%20")
                + "&algorithm=SHA256&digits=6&period=" + STEP_S;
    }

    /** Both steps. @throws SecurityException with one message for every reason */
    public synchronized void check(String accountNo, String password, String code) {
        Login known = logins.get(accountNo), l = known != null ? known : nobody;
        boolean locked = locked(accountNo);
        boolean ok = MessageDigest.isEqual(argon2(password == null ? "" : password, l.salt), l.hash);     // same work for everyone
        long step = matchingStep(l, code);
        if (locked || known == null || !ok || step < 0) {
            if (!locked) failed(accountNo);
            throw new SecurityException(REFUSED);
        }
        l.lastStep = step;
        failures.remove(accountNo);
    }

    /** The second step alone, for someone already signed in who wants to do something that matters. */
    public synchronized void checkCode(String accountNo, String code) {
        Login l = logins.get(accountNo);
        long step = l == null || locked(accountNo) ? -1 : matchingStep(l, code);
        if (step < 0) {
            if (!locked(accountNo)) failed(accountNo);
            throw new SecurityException(REFUSED);
        }
        l.lastStep = step;
        failures.remove(accountNo);
    }

    private boolean locked(String accountNo) {
        ArrayDeque<Long> f = failures.get(accountNo);
        if (f == null) return false;
        f.removeIf(t -> t <= now() - LOCK_S);
        return f.size() >= MAX_FAILURES;
    }

    private void failed(String accountNo) {
        failures.computeIfAbsent(accountNo, k -> new ArrayDeque<>()).addLast(now());
    }

    /** The time step this code belongs to (now, or one step either way for a clock that is off), or -1. Never one already used. */
    private long matchingStep(Login l, String code) {
        long step = now() / STEP_S, found = -1;
        byte[] given = (code == null ? "" : code).getBytes(StandardCharsets.UTF_8);
        for (long s = step - 1; s <= step + 1; s++) {
            boolean same = MessageDigest.isEqual(totp(l.secret, s).getBytes(StandardCharsets.UTF_8), given);
            if (same && s > l.lastStep) found = s;
        }
        return found;
    }

    /** The code an authenticator app shows at this time. */
    public static String codeAt(byte[] secret, long epochSeconds) {
        return totp(secret, epochSeconds / STEP_S);
    }

    private static String totp(byte[] secret, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int at = h[h.length - 1] & 0x0F;
            return String.format("%06d", (ByteBuffer.wrap(h).getInt(at) & 0x7FFFFFFF) % 1_000_000);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private Login login(String password) {
        byte[] salt = random(16);
        return new Login(salt, argon2(password, salt), random(32));
    }

    private static byte[] argon2(String password, byte[] salt) {
        Argon2BytesGenerator g = new Argon2BytesGenerator();
        g.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withSalt(salt).withMemoryAsKB(MEMORY_KB).withIterations(PASSES)
                .withParallelism(1).build());
        byte[] out = new byte[32];
        g.generateBytes(password.getBytes(StandardCharsets.UTF_8), out);
        return out;
    }

    private byte[] random(int n) {
        byte[] b = new byte[n];
        rng.nextBytes(b);
        return b;
    }

    static String base32(byte[] b) {
        StringBuilder s = new StringBuilder();
        long bits = 0;
        int n = 0;
        for (byte x : b) {
            bits = bits << 8 | (x & 0xFF);
            for (n += 8; n >= 5; n -= 5) s.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt((int) (bits >> (n - 5)) & 31));
            bits &= 0xFF;
        }
        if (n > 0) s.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt((int) (bits << (5 - n)) & 31));
        return s.toString();
    }

    private long now() {
        return clock.millis() / 1000;
    }
}
