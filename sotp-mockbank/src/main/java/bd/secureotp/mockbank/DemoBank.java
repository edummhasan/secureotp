package bd.secureotp.mockbank;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformApi;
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
 * Change of SIM: keys belong to the ACCOUNT. Setting the account up on another SIM leaves the old keys in use until
 * the old SIM's signed approval (checked here with the old key), the bank's own in-person check, or, after a SIM
 * swap, at once but with a payment limit during the 48-hour cooling-off.
 */
public final class DemoBank implements Platform.Webhook {
    /** Largest payment allowed during SIM-change cooling-off: Tk 5,000.00. */
    public static final long COOLING_LIMIT_POISHA = 500_000;

    public final String senderId;
    public final String name;
    public final long serviceId;
    private final SotpCrypto.KeyPair key;          // in production: the bank's HSM
    private final Clock clock;
    private final SecureRandom rng = new SecureRandom();
    private PlatformApi platform;

    private record PendingSetup(String code, String accountNo) {}

    private record Issued(String msisdn, String otp, long issuedAt, int ttl, long amount, String payee, int[] attempts, boolean[] used) {}

    /** Keys the bank accepted for an account, on one SIM. */
    private record Keys(byte[] simId, String msisdn, byte[] signPub, byte[] boxPub, int keyVersion, byte[] slotKey, long limitedUntil) {
        Keys limited(long until) {
            return new Keys(simId, msisdn, signPub, boxPub, keyVersion, slotKey, until);
        }
    }

    private final Map<String, String> accounts = new ConcurrentHashMap<>();       // account -> registered number
    private final Map<String, PendingSetup> setups = new ConcurrentHashMap<>();   // by sim id (hex)
    private final Map<String, Keys> current = new ConcurrentHashMap<>();          // account -> keys in use
    private final Map<String, Keys> pending = new ConcurrentHashMap<>();          // account -> new SIM awaiting the move
    private final Map<Long, Issued> issued = new ConcurrentHashMap<>();
    private volatile String wording;                                              // null = the SIM's built-in wording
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
    public void join(PlatformApi p) {
        this.platform = p;
        p.registerSender(senderId, name, key.pub(), List.of(serviceId), this);
    }

    /**
     * Use the bank's own wording on the code screen, e.g. "{code} is your code for {amount} to {payee}. Never share it."
     * Up to 160 characters (70 in Bangla); {code} exactly once. Null goes back to the SIM's built-in wording.
     */
    public void useOwnWording(String template) {
        if (template != null) Sop.encodeWording(template);    // validates now, not at the first payment
        wording = template;
        platform.setWordingMode(senderId, template == null ? Platform.WordingMode.BUILT_IN : Platform.WordingMode.BANK_WORDING);
    }

    public void addAccount(String accountNo, String msisdn) {
        accounts.put(accountNo, msisdn);
    }

    /** The customer changed their registered number at the bank (after the bank's own checks). */
    public void changeNumber(String accountNo, String msisdn) {
        if (!accounts.containsKey(accountNo)) throw new IllegalArgumentException("unknown account");
        accounts.put(accountNo, msisdn);
        log.add("account.number_changed " + accountNo);
    }

    // ------------------------------------------------------------------ registration
    /**
     * "Enable SecureOTP" in the bank's own channel (USSD, app, branch). The customer is already signed in, so the
     * bank knows the account. Returns the 6-digit setup code, which the bank shows ONLY in its own channel.
     * For an account that already has SecureOTP on another SIM, this starts a move to the number's current SIM.
     */
    public String enableSecureOtp(String accountNo) {
        String msisdn = accounts.get(accountNo);
        if (msisdn == null) throw new IllegalArgumentException("unknown account");
        String code = String.format("%06d", rng.nextInt(1_000_000));
        String hint = accountNo.substring(accountNo.length() - 4);
        long reg = platform.startRegistration(senderId, msisdn, serviceId, accountNo);
        byte[] sig = SotpCrypto.sign(key.d(), platform.activationToSign(reg, hint, Sop.DEFAULT_POLICY));
        setups.put(Hex.encode(platform.registrationSim(reg)), new PendingSetup(code, accountNo));
        platform.institutionConfirm(senderId, reg, sig, hint, Sop.DEFAULT_POLICY);
        log.add("setup.code_issued " + accountNo);
        return code;
    }

    /** Event ids already handled (the platform cluster delivers at least once). Production: a table with expiry. */
    private final java.util.Set<String> handledEvents = ConcurrentHashMap.newKeySet();

    @Override
    public void onEvent(String eventId, Platform.Event e) {
        if (!handledEvents.add(eventId)) {
            log.add("event.repeat_ignored " + e.type());
            return;
        }
        onEvent(e);
    }

    @Override
    public void onEvent(Platform.Event e) {
        switch (e.type()) {
            case "slot.activated" -> onSlotActivated(e);
            case "fraud.reported" -> log.add("fraud.reported " + e.msisdn() + " ref " + e.reference());
            case "account.endpoint_changed" -> onSimSwapped(e);
            case "account.handover_approved", "fraud.endpoint_change_rejected" -> onHandoverAnswer(e);
            default -> { }
        }
    }

    /**
     * Checks the SIM's setup proof with the bank's own key, the code it issued (one try per code) and the slot's
     * pre-shared key (hybrid 2.1).
     */
    public boolean checkSetupProof(byte[] simId, int keyVersion, byte[] signPub, byte[] boxPub, byte[] tag, String code, byte[] slotKey) {
        if (slotKey == null || slotKey.length != 32) return false;
        byte[] k = SotpCrypto.slotProofKey3(SotpCrypto.ecdh(key.d(), boxPub), slotKey, code);
        byte[] expected = SotpCrypto.proof3(k, Sop.slotProofMessage(simId, serviceId, keyVersion, signPub, boxPub));
        return MessageDigest.isEqual(expected, tag);
    }

    private void onSlotActivated(Platform.Event e) {
        PendingSetup s = setups.remove(Hex.encode(e.simId()));      // one try per code, only for a SIM we signed for
        if (s == null || !s.accountNo().equals(e.accountRef())
                || !checkSetupProof(e.simId(), e.keyVersion(), e.signPub(), e.boxPub(), e.tag(), s.code(), e.slotKey())) {
            log.add("setup.rejected " + (s == null ? e.msisdn() : s.accountNo()));
            platform.rejectSlot(senderId, e.simId(), serviceId);
            return;
        }
        String acct = s.accountNo();
        Keys k = new Keys(e.simId(), e.msisdn(), e.signPub(), e.boxPub(), e.keyVersion(), e.slotKey().clone(), 0);
        Keys old = current.get(acct);
        boolean move = old != null && !Arrays.equals(old.simId(), e.simId());
        if (move) pending.put(acct, k);
        log.add("setup.confirmed " + acct);
        Platform.SlotState st = platform.confirmSlot(senderId, e.simId(), serviceId);
        if (st == Platform.SlotState.ACTIVE) {
            pending.remove(acct);
            current.put(acct, k);
        } else if (st == Platform.SlotState.COOLING) {
            pending.remove(acct);
            current.put(acct, k.limited(clock.millis() / 1000 + Platform.COOLING_OFF_S));
        }
    }

    /** SIM swap: the old SIM could not answer. The new SIM works, with a payment limit until cooling-off ends. */
    private void onSimSwapped(Platform.Event e) {
        String acct = e.accountRef();
        Keys k = current.get(acct);
        if (k != null && Arrays.equals(k.simId(), e.simId())) current.put(acct, k.limited(e.coolingUntil()));
        log.add("account.sim_swapped " + acct);
    }

    /**
     * The old SIM answered the move. The bank does not take the platform's word: it checks the old key's signature
     * itself, and that the request the customer approved names exactly the new SIM and its new key.
     */
    private void onHandoverAnswer(Platform.Event e) {
        String acct = e.accountRef();
        Keys old = current.get(acct), neu = pending.get(acct);
        Platform.HandoverProof p = e.handover();
        boolean valid = old != null && neu != null && p != null
                && Arrays.equals(p.oldSimId(), old.simId()) && p.keyVersion() == old.keyVersion()
                && Arrays.equals(p.newSimId(), neu.simId())
                && Arrays.equals(Hex.slice(p.requestBody(), 1, 9), neu.simId())
                && Arrays.equals(Hex.slice(p.requestBody(), 9, 25), SotpCrypto.h16(neu.signPub()))
                && SotpCrypto.verify(old.signPub(), Sop.handoverSigningMessage(p.oldSimId(), serviceId, p.keyVersion(),
                        p.counter(), p.requestBody(), p.decision()), p.signature());
        if (!valid) {
            log.add("move.proof_invalid " + acct);
            return;
        }
        pending.remove(acct);
        if (p.decision() == Sop.DECISION_APPROVE) {
            current.put(acct, neu);
            log.add("move.approved " + acct);
        } else {
            log.add("fraud.endpoint_change_rejected " + acct);
        }
    }

    /** The old SIM is lost or never answered: branch staff re-verified the customer in person. */
    public void approveReplacementAfterCheck(String accountNo) {
        Keys neu = pending.get(accountNo);
        Keys cur = current.get(accountNo);
        Keys target = neu != null ? neu : cur;
        if (target == null) throw new IllegalStateException("no change of SIM for this account");
        platform.confirmEndpointChange(senderId, target.simId(), serviceId);
        pending.remove(accountNo);
        current.put(accountNo, target.limited(0));
        log.add("move.bank_confirmed " + accountNo);
    }

    public boolean hasKeys(String accountNo) {
        return current.containsKey(accountNo);
    }

    /** The SIM the bank sends this account's codes to (sim id), or null. */
    public byte[] simInUse(String accountNo) {
        Keys k = current.get(accountNo);
        return k == null ? null : k.simId().clone();
    }

    /** True while a SIM-change cooling-off limits payments on this account. */
    public boolean limited(String accountNo) {
        Keys k = current.get(accountNo);
        return k != null && clock.millis() / 1000 < k.limitedUntil();
    }

    // ------------------------------------------------------------------ OTP
    /**
     * Issues a 6-digit OTP and sends it end to end: the bank seals it to the SIM's public receiving key itself,
     * using the header the platform reserved. The platform never has the code.
     */
    public void sendOtp(String accountNo, long reference, long amountPoisha, String payee) {
        Keys k = current.get(accountNo);
        if (k == null) throw new IllegalStateException("SecureOTP not set up for this customer");
        if (limited(accountNo) && amountPoisha > COOLING_LIMIT_POISHA) {
            log.add("otp.refused_cooling " + accountNo + " ref " + reference);
            throw new IllegalStateException("payment above the limit during the SIM-change cooling-off");
        }
        String otp = String.format("%06d", rng.nextInt(1_000_000));
        int ttl = 180;
        issued.put(reference, new Issued(k.msisdn(), otp, clock.millis() / 1000, ttl, amountPoisha, payee, new int[1], new boolean[1]));
        Platform.Ticket t = platform.prepareOtp(senderId, k.msisdn(), serviceId);
        if (!Arrays.equals(t.boxPub(), k.boxPub())) {
            throw new SecurityException("platform offered a receiving key the bank did not confirm");
        }
        byte[] body = new Sop.OtpBody(otp, ttl, amountPoisha, payee, reference).encode();
        String w = wording;
        if (w != null) {
            // The bank signs its wording (with the code and the header) so the SIM shows only what this bank wrote.
            body = Hex.concat(body, Sop.encodeWording(w));
            byte[] sig = SotpCrypto.sign(key.d(), Sop.wordingSigningMessage(k.simId(), serviceId, k.keyVersion(), t.header(), body));
            body = Hex.concat(body, sig);
        }
        byte[] msg = Sop.boxSeal(k.boxPub(), k.slotKey(), Sop.Header.decode(t.header()), body, null);
        platform.deliverPrepared(senderId, t.id(), msg);
        log.add("otp.sent " + accountNo + " ref " + reference);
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
    public void unlockPinAfterCheck(String accountNo) {
        Keys k = current.get(accountNo);
        if (k == null) throw new IllegalStateException("SecureOTP not set up for this customer");
        String msisdn = k.msisdn();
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
