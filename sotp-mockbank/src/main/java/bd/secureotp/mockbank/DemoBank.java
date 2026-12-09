package bd.secureotp.mockbank;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * A fictional bank, as SecureOTP sees one (mirrors reference-python/secureotp/institution.py, SIM only).
 *
 * Registration: the bank verifies its own customer, issues a 6-digit setup code through its own channel and keeps
 * it, signs the activation, and later checks the SIM's setup proof with its own private key and that code.
 * A proof that does not check (wrong code, or keys swapped on the way) is rejected.
 * OTP: end-to-end by default: the bank seals the OTP to the SIM's public key itself. It checks entered codes
 * against its own issue time and TTL, accepts each once, and burns it after 3 wrong attempts.
 */
public final class DemoBank implements Platform.Webhook {
    public final String senderId;
    public final String name;
    public final long serviceId;
    private final SotpCrypto.KeyPair key;          // in production: the bank's HSM
    private final Clock clock;
    private final SecureRandom rng = new SecureRandom();
    private Platform platform;

    /** A customer account the bank has already verified (KYC). */
    public record Account(String accountNo, String msisdn) {}

    private record PendingSetup(String code, String msisdn, int tries) {}

    private record Issued(String msisdn, String otp, long issuedAt, int ttl, long amount, String payee, int[] attempts, boolean[] used) {}

    private record Keys(byte[] signPub, byte[] boxPub, int keyVersion) {}

    private final Map<String, Account> accounts = new ConcurrentHashMap<>();
    private final Map<String, PendingSetup> setups = new ConcurrentHashMap<>();
    private final Map<String, Keys> keys = new ConcurrentHashMap<>();
    private final Map<Long, Issued> issued = new ConcurrentHashMap<>();
    private final List<String> log = new CopyOnWriteArrayList<>();

    public DemoBank(String senderId, String name, long serviceId, Clock clock) {
        this.senderId = senderId;
        this.name = name;
        this.serviceId = serviceId;
        this.key = SotpCrypto.KeyPair.generate();
        this.clock = clock;
    }

    public byte[] publicKey() {
        return key.pub();
    }

    /** Signs the bank up with the platform (adds it to the catalog). */
    public void join(Platform p) {
        this.platform = p;
        p.registerSender(senderId, name, key.pub(), List.of(serviceId), this);
    }

    public void addAccount(String accountNo, String msisdn) {
        accounts.put(accountNo, new Account(accountNo, msisdn));
    }

    // ------------------------------------------------------------------ registration
    /**
     * "Enable SecureOTP" in the bank's own channel (USSD, app, branch). The customer is already signed in, so the
     * bank knows the account. Returns the 6-digit setup code, which the bank shows ONLY in its own channel.
     */
    public String enableSecureOtp(String accountNo) {
        Account a = accounts.get(accountNo);
        if (a == null) throw new IllegalArgumentException("unknown account");
        String code = String.format("%06d", rng.nextInt(1_000_000));
        String hint = accountNo.substring(accountNo.length() - 4);
        long reg = platform.startRegistration(senderId, a.msisdn(), serviceId);
        byte[] sig = SotpCrypto.sign(key.d(), platform.activationToSign(reg, hint, Sop.DEFAULT_POLICY));
        setups.put(a.msisdn(), new PendingSetup(code, a.msisdn(), 0));
        platform.institutionConfirm(senderId, reg, sig, hint, Sop.DEFAULT_POLICY);
        log.add("setup.code_issued " + a.msisdn());
        return code;
    }

    @Override
    public void onEvent(Platform.Event e) {
        switch (e.type()) {
            case "slot.activated" -> onSlotActivated(e);
            case "fraud.reported" -> log.add("fraud.reported " + e.msisdn() + " ref " + e.reference());
            default -> { }
        }
    }

    /** Checks the SIM's setup proof with the bank's own key and the code it issued (one try per code). */
    public boolean checkSetupProof(byte[] simId, int keyVersion, byte[] signPub, byte[] boxPub, byte[] tag, String code) {
        byte[] k = SotpCrypto.slotProofKey(SotpCrypto.ecdh(key.d(), boxPub), code);
        byte[] expected = SotpCrypto.proof(k, Sop.slotProofMessage(simId, serviceId, keyVersion, signPub, boxPub));
        return java.security.MessageDigest.isEqual(expected, tag);
    }

    private void onSlotActivated(Platform.Event e) {
        PendingSetup s = setups.remove(e.msisdn());              // one try per code
        if (s != null && checkSetupProof(e.simId(), e.keyVersion(), e.signPub(), e.boxPub(), e.tag(), s.code())) {
            keys.put(e.msisdn(), new Keys(e.signPub(), e.boxPub(), e.keyVersion()));
            log.add("setup.confirmed " + e.msisdn());
            platform.confirmSlot(senderId, e.msisdn(), serviceId);
        } else {
            log.add("setup.rejected " + e.msisdn());
            platform.rejectSlot(senderId, e.msisdn(), serviceId);
        }
    }

    public boolean hasKeys(String msisdn) {
        return keys.containsKey(msisdn);
    }

    // ------------------------------------------------------------------ OTP
    /**
     * Issues a 6-digit OTP and sends it end to end: the bank seals it to the SIM's public receiving key itself,
     * using the header the platform reserved. The platform never has the code.
     */
    public void sendOtp(String msisdn, long reference, long amountPoisha, String payee) {
        if (!keys.containsKey(msisdn)) throw new IllegalStateException("SecureOTP not set up for this customer");
        String otp = String.format("%06d", rng.nextInt(1_000_000));
        int ttl = 180;
        issued.put(reference, new Issued(msisdn, otp, clock.millis() / 1000, ttl, amountPoisha, payee, new int[1], new boolean[1]));
        Platform.Ticket t = platform.prepareOtp(senderId, msisdn, serviceId);
        if (!java.util.Arrays.equals(t.boxPub(), keys.get(msisdn).boxPub())) {
            throw new SecurityException("platform offered a receiving key the bank did not confirm");
        }
        byte[] msg = Sop.boxSeal(keys.get(msisdn).boxPub(), Sop.Header.decode(t.header()),
                new Sop.OtpBody(otp, ttl, amountPoisha, payee, reference).encode(), null);
        platform.deliverPrepared(senderId, t.id(), msg);
        log.add("otp.sent " + msisdn + " ref " + reference);
    }

    /** The customer types the code on the bank's own screen. TTL, single use, 3 attempts. */
    public synchronized boolean verifyEnteredOtp(long reference, String entered) {
        Issued i = issued.get(reference);
        if (i == null || i.used()[0] || i.attempts()[0] >= 3) return false;
        if (clock.millis() / 1000 > i.issuedAt() + i.ttl()) return false;
        if (!i.otp().equals(entered)) {
            i.attempts()[0]++;
            return false;
        }
        i.used()[0] = true;
        if (i.amount() > 0) receipt(i);
        return true;
    }

    /** Optional plain receipt to the inbox: never contains the code. */
    private void receipt(Issued i) {
        long taka = i.amount() / 100, poisha = i.amount() % 100;
        platform.sendInboxText(name.replace(" ", "").toUpperCase(), i.msisdn(),
                String.format("%s: code used for Tk %,d.%02d to %s. Not you? Call your bank.", name, taka, poisha, i.payee()));
    }

    /** Branch staff re-verified the customer in person: let the locked SIM take a new PIN. */
    public void unlockPinAfterCheck(String msisdn) {
        Object[] u = platform.unlockToSign(senderId, msisdn, serviceId);
        byte[] sig = SotpCrypto.sign(key.d(), (byte[]) u[1]);
        platform.sendUnlock(senderId, msisdn, serviceId, (long) u[0], sig);
    }

    public List<String> log() {
        return new ArrayList<>(log);
    }

    /** Test hook: the OTP the bank issued (the test plays the customer reading it off the SIM instead). */
    String issuedOtp(long reference) {
        return issued.get(reference).otp();
    }

    @Override
    public String toString() {
        return name + " (" + senderId + ", key " + Hex.encode(SotpCrypto.h16(key.pub())) + ")";
    }
}
