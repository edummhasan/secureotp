package bd.secureotp.mockbank;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CopyOnWriteArrayList;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformApi;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * A fictional bank, as SecureOTP Classic-384 sees one (SIM only).
 *
 * Registration: the bank verifies its own customer, issues a setup code through its own channel and keeps it, signs the
 * activation with its P-384 key, and checks that the setup code was typed on that SIM and that the two public keys it got are that
 * SIM's own. From then on the bank and the SIM share a key nobody else can work out, the platform included.
 * OTP: the bank seals each code itself, checks entered codes against its own issue time and TTL, accepts each once,
 * burns it after 3 wrong attempts, and limits how many it sends.
 * Limits: payments above Tk 5,000 are refused for 48 hours after a SIM change, after SecureOTP was turned off online,
 * after the customer reported a request they did not make,
 * and after another bank reset the PIN on the SIM. Turning SecureOTP off and on again does not shorten that.
 */
public final class DemoBank implements Platform.Webhook {
    /** Largest payment allowed during SIM-change cooling-off: Tk 5,000.00. */
    public static final long COOLING_LIMIT_POISHA = 500_000;

    public final String senderId;
    public final String name;
    public final long serviceId;
    private final SotpCrypto.KeyPair key = SotpCrypto.KeyPair.generate();   // in production: kept by the bank
    private final Clock clock;
    private final SecureRandom rng = new SecureRandom();
    private PlatformApi platform;

    /** Setup codes shown on the customer's own phone (bank USSD menu, bank app) last this long. */
    public static final long SETUP_CODE_TTL_S = 600;
    /** Setup codes shown on another screen (internet banking on a laptop) or handed over in person last this long. */
    public static final long LONG_SETUP_CODE_TTL_S = 1800;

    /** The identity document the bank verified the customer with. Foreign residents have a passport, not an NID. */
    public enum IdDocument { NID, PASSPORT }

    /**
     * How the bank re-verified the customer in person before a SIM recovery or a PIN unlock. NID checks (branch, or
     * an agent's NID biometric match) cannot verify a passport holder: they go to a branch with passport and visa.
     */
    public enum InPersonCheck {
        BRANCH_NID(IdDocument.NID), AGENT_NID_BIOMETRIC(IdDocument.NID), BRANCH_PASSPORT_AND_VISA(IdDocument.PASSPORT);

        public final IdDocument document;

        InPersonCheck(IdDocument document) {
            this.document = document;
        }

        /** The branch check that fits a customer's document. */
        public static InPersonCheck branchFor(IdDocument d) {
            return d == IdDocument.PASSPORT ? BRANCH_PASSPORT_AND_VISA : BRANCH_NID;
        }
    }

    /** What the bank's own screens (app, internet banking, USSD) can say about SecureOTP on an account. */
    public enum Status { OFF, WAITING_FOR_SIM, ACTIVE, LIMITED_AFTER_SIM_CHANGE, WAITING_FOR_OLD_SIM }

    private record PendingSetup(String code, String accountNo, long expiresAt, String hint, int policy) {}

    private record Issued(String accountNo, String msisdn, String otp, long issuedAt, int ttl, long amount, String payee, int[] attempts, boolean[] used) {}

    /** One SIM's keys for an account: its two public keys, and the key only it and the bank can work out. keyHash names them. */
    private record Keys(byte[] simId, String msisdn, byte[] keyHash, byte[] signPub, byte[] boxPub, byte[] bankKey, int keyVersion) {
        Sop.Address address(long serviceId) {
            return new Sop.Address(simId, serviceId, keyVersion);
        }

        /** Only this SIM can open it, and it sees that only this bank can have written it. */
        byte[] seal(long serviceId, Platform.Ticket t, byte[] body) {
            return Sop.seal(bankKey, boxPub, address(serviceId), Sop.Header.decode(t.header()), body);
        }
    }

    /** What the rate limits need to remember about an account. Production: a table with expiry. */
    private static final class History {
        final java.util.ArrayDeque<Long> codes = new java.util.ArrayDeque<>(), wrong = new java.util.ArrayDeque<>(), setups = new java.util.ArrayDeque<>();
    }

    private static final long HOUR = 3600, DAY = 24 * HOUR;
    /** Codes per account: enough for a busy customer, too few to guess or to pester someone with. */
    public static final int MAX_CODES_PER_10_MIN = 5, MAX_WRONG_PER_DAY = 9, MAX_SETUPS_PER_DAY = 5;

    private final Map<String, String> accounts = new ConcurrentHashMap<>();       // account -> registered number
    private final Map<String, IdDocument> documents = new ConcurrentHashMap<>();  // account -> verified document
    private final Map<String, PendingSetup> setups = new ConcurrentHashMap<>();   // by sim id (hex)
    private final Map<String, Keys> current = new ConcurrentHashMap<>();          // account -> keys in use
    private final Map<String, Keys> pending = new ConcurrentHashMap<>();          // account -> new SIM awaiting the move
    private final Map<Long, Issued> issued = new ConcurrentHashMap<>();
    private final Map<String, Long> limitedUntil = new ConcurrentHashMap<>();     // account -> end of the payment limit
    private final Map<String, CountDownLatch> confirming = new ConcurrentHashMap<>();
    private final Map<String, History> history = new ConcurrentHashMap<>();
    private volatile int policy = Sop.DEFAULT_POLICY;
    private volatile CodeChannel codeChannel;
    private volatile String wording;                                              // null = the SIM's built-in wording
    private final List<String> log = new CopyOnWriteArrayList<>();

    public DemoBank(String senderId, String name, long serviceId, Clock clock) {
        this.senderId = senderId;
        this.name = name;
        this.serviceId = serviceId;
        this.clock = clock;
    }

    /** The bank's P-384 public key. The bank gives it to the platform and, itself, to the card issuer. */
    public byte[] publicKey() {
        return key.pub();
    }

    /** Signs the bank up with the platform (adds it to the catalog). */
    public void join(PlatformApi p) {
        this.platform = p;
        p.registerSender(senderId, name, key.pub(), entrySignature(), List.of(serviceId), this);
    }

    /** The bank vouches for its own name and key in the SIMs' catalog. */
    public byte[] entrySignature() {
        return key.sign(Sop.entrySigningMessage(name, key.pub()));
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

    /**
     * Whether customers may choose to see the bank, amount and payee on the alert itself, before the PIN. The bank can only make a
     * customer's choice stricter. Counts for setups from now on.
     */
    public void allowDetailsOnAlert(boolean allow) {
        policy = allow ? Sop.POL_DETAILS_ON_ALERT : 0;
    }

    /**
     * How the bank gives a customer the setup code they asked for from the SIM menu or by SMS: its app, a call, the branch. Without
     * one the bank does not serve such requests. If the number has a new SIM, the bank must not simply call it: the caller may be a thief.
     */
    public interface CodeChannel {
        void give(String accountNo, String code, boolean newSim);
    }

    public void serveCustomerRequests(CodeChannel channel) {
        codeChannel = channel;
    }

    /** An account opened with an NID (Bangladeshi customer). */
    public void addAccount(String accountNo, String msisdn) {
        addAccount(accountNo, msisdn, IdDocument.NID);
    }

    /** An account whose holder the bank verified with this document (PASSPORT for a foreign resident). */
    public void addAccount(String accountNo, String msisdn, IdDocument document) {
        accounts.put(accountNo, msisdn);
        documents.put(accountNo, document);
    }

    /** The number the bank has on file for the account (changed only after the bank's own checks). */
    public String registeredNumber(String accountNo) {
        String m = accounts.get(accountNo);
        if (m == null) throw new IllegalArgumentException("unknown account");
        return m;
    }

    public IdDocument idDocument(String accountNo) {
        IdDocument d = documents.get(accountNo);
        if (d == null) throw new IllegalArgumentException("unknown account");
        return d;
    }

    /** The registered number, masked for the bank's screens: "+880 17** ***001". */
    public String maskedNumber(String accountNo) {
        String m = accounts.get(accountNo);
        if (m == null) throw new IllegalArgumentException("unknown account");
        if (m.length() < 8) return "***";
        return "+" + m.substring(0, 3) + " " + m.substring(3, 5) + "** ***" + m.substring(m.length() - 3);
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
        return enableSecureOtp(accountNo, 6, SETUP_CODE_TTL_S);
    }

    /**
     * As {@link #enableSecureOtp(String)}, with a code of 6 to 8 digits that the SIM must use within ttlSeconds.
     * Internet banking and in-person routes use 8 digits and {@link #LONG_SETUP_CODE_TTL_S}, because the code is read
     * off another screen or a slip rather than seconds later on the same phone.
     */
    public String enableSecureOtp(String accountNo, int digits, long ttlSeconds) {
        if (digits < 6 || digits > 8) throw new IllegalArgumentException("setup codes have 6 to 8 digits");
        String msisdn = accounts.get(accountNo);
        if (msisdn == null) throw new IllegalArgumentException("unknown account");
        History h = historyOf(accountNo);
        synchronized (h) {                                       // not this: the platform may be waiting for our answer to a request
            h.setups.removeIf(t -> t <= now() - DAY);
            if (h.setups.size() >= MAX_SETUPS_PER_DAY) throw new IllegalStateException("too many setup codes for this account today");
            h.setups.addLast(now());
            setups.values().removeIf(s -> now() > s.expiresAt() + DAY);
        }
        int bound = (int) Math.pow(10, digits);
        String code = String.format("%0" + digits + "d", rng.nextInt(bound));
        String hint = accountNo.substring(accountNo.length() - 4);
        int pol = policy;
        long reg = platform.startRegistration(senderId, msisdn, serviceId, accountNo);
        byte[] sig = key.sign(platform.activationToSign(senderId, reg, hint, pol));
        setups.put(Hex.encode(platform.registrationSim(senderId, reg)), new PendingSetup(code, accountNo, now() + ttlSeconds, hint, pol));
        platform.institutionConfirm(senderId, reg, sig, hint, pol);
        log.add("setup.code_issued " + accountNo);
        return code;
    }

    /** Event ids already handled (the platform cluster delivers at least once). Production: a table with expiry. */
    private final java.util.Set<String> handledEvents = java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(
            new java.util.LinkedHashMap<String, Boolean>() {
                private static final long serialVersionUID = 1;

                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) {
                    return size() > 100_000;
                }
            }));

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
            case "fraud.reported" -> onFraudReported(e);
            case "sim.pin_reset" -> onPinReset(e);
            case "account.endpoint_changed" -> onSimSwapped(e);
            case "registration.requested" -> onRequested(e);
            case "account.handover_approved", "fraud.endpoint_change_rejected" -> onHandoverAnswer(e);
            default -> { }
        }
    }

    /**
     * The key the bank shares with a SIM that sent these two public keys, or null if they are not keys. Nobody but the bank and
     * that SIM can compute it.
     */
    private byte[] bankKeyFor(byte[] simId, int keyVersion, byte[] simKeys) {
        if (simKeys == null || simKeys.length != SotpCrypto.SIM_KEYS_LEN || !SotpCrypto.isPublicKey(SotpCrypto.signPubOf(simKeys))
                || !SotpCrypto.isPublicKey(SotpCrypto.boxPubOf(simKeys))) return null;
        return SotpCrypto.bankKey(key.ecdh(SotpCrypto.boxPubOf(simKeys)), simId, serviceId, keyVersion, key.pub(), simKeys);
    }

    /** The key for a setup typed on that SIM with this code, under the account ending and policy the bank signed, or null. */
    public byte[] openSetup(byte[] simId, int keyVersion, byte[] simKeys, byte[] proof, String code, String hint, int policy) {
        byte[] k = bankKeyFor(simId, keyVersion, simKeys);
        return k != null && SotpCrypto.equal(SotpCrypto.slotProof(k, code, simId, serviceId, keyVersion, simKeys, hint, policy), proof) ? k : null;
    }

    /** The bank's word that a setup has ended (Sop.ST_BLOCKED, ST_FAILED, ST_MOVED or REVOKE_SLOT). The SIM believes no one else. */
    private byte[] notice(Keys k, int status) {
        return SotpCrypto.noticeTag(k.bankKey(), k.simId(), serviceId, k.keyVersion(), status);
    }

    private void onSlotActivated(Platform.Event e) {
        PendingSetup s = setups.remove(Hex.encode(e.simId()));      // one try per code, only for a SIM we signed for
        byte[] bankKey = bankKeyFor(e.simId(), e.keyVersion(), e.simKeys());
        if (s == null || !s.accountNo().equals(e.accountRef()) || now() > s.expiresAt()
                || openSetup(e.simId(), e.keyVersion(), e.simKeys(), e.proof(), s.code(), s.hint(), s.policy()) == null) {
            log.add("setup.rejected " + (s == null ? e.msisdn() : s.accountNo()));
            byte[] tag = bankKey == null ? new byte[0] : SotpCrypto.noticeTag(bankKey, e.simId(), serviceId, e.keyVersion(), Sop.ST_FAILED);
            platform.rejectSlot(senderId, e.simId(), serviceId, tag);
            return;
        }
        String acct = s.accountNo();
        Keys k = new Keys(e.simId(), e.msisdn(), SotpCrypto.slotKeyHash(e.simKeys()), SotpCrypto.signPubOf(e.simKeys()),
                SotpCrypto.boxPubOf(e.simKeys()), bankKey, e.keyVersion());
        Keys old = current.get(acct);
        boolean move = old != null && !Arrays.equals(old.simId(), e.simId());
        if (move) pending.put(acct, k);
        log.add("setup.confirmed " + acct);
        CountDownLatch done = new CountDownLatch(1);
        confirming.put(acct, done);                                  // the SIM may say "ready" before we have noted it
        try {
            confirm(acct, k, bankKey);
        } finally {
            confirming.remove(acct, done);
            done.countDown();
        }
    }

    private void confirm(String acct, Keys k, byte[] bankKey) {
        Platform.SlotState st = platform.confirmSlot(senderId, k.simId(), serviceId,
                SotpCrypto.confirmTag(bankKey, k.simId(), serviceId, k.keyVersion()));
        if (st == Platform.SlotState.ACTIVE || st == Platform.SlotState.COOLING) {
            pending.remove(acct);
            current.put(acct, k);
            if (st == Platform.SlotState.COOLING) limitUntil(acct, now() + Platform.COOLING_OFF_S);
        } else if (st == Platform.SlotState.PENDING_HANDOVER) {
            askOldSim(acct, k);
        }
    }

    /** "Move to a new SIM?" on the old SIM, sealed so that only that SIM can open it. */
    private void askOldSim(String acct, Keys neu) {
        Keys old = current.get(acct);
        if (old == null) return;                                    // nobody to ask: the customer comes to the bank
        try {
            Platform.Ticket t = platform.prepareHandover(senderId, neu.simId(), serviceId);
            platform.deliverPrepared(senderId, t.id(), old.seal(serviceId, t, question(neu)));
        } catch (IllegalStateException unreachable) {
            log.add("move.old_sim_unreachable " + acct);
        }
    }

    private static byte[] question(Keys neu) {
        return Sop.handoverRequestBody(neu.simId(), neu.keyHash(), "a new SIM");
    }

    /** The SIM behind the number changed. The new SIM works, with a payment limit until cooling-off ends. */
    private void onSimSwapped(Platform.Event e) {
        limitUntil(e.accountRef(), e.coolingUntil());
        log.add("account.sim_swapped " + e.accountRef());
    }

    /** Only the SIM can write a report: it is signed with a key that never leaves the SIM. */
    private void onFraudReported(Platform.Event e) {
        String acct = e.accountRef();
        Keys k = current.get(acct);
        if (k == null || !SotpCrypto.verify(k.signPub(), SotpCrypto.moSigningMessage(k.simId(), serviceId, k.keyVersion(), e.report()), e.proof())) {
            log.add("fraud.report_invalid " + e.msisdn());
            return;
        }
        limitUntil(acct, now() + Platform.COOLING_OFF_S);              // someone is trying: keep what they could take small
        Issued i = issued.get(e.reference());
        if (i != null && i.accountNo().equals(acct)) i.used()[0] = true;        // the reported code no longer works
        log.add("fraud.reported " + e.msisdn() + " ref " + e.reference());
    }

    /**
     * Routes R5 and R6: the customer asked from the SIM menu or by SMS. The request proves nothing, so the bank uses only an account it
     * has verified for this number, and gives the setup code in its own way. With several accounts it takes the first; the bank's own
     * channel can ask which.
     */
    private void onRequested(Platform.Event e) {
        List<String> accts = accountsOf(e.msisdn());
        CodeChannel channel = codeChannel;
        if (accts.isEmpty() || channel == null) {
            log.add("setup.request_not_served " + e.msisdn());
            return;
        }
        String acct = accts.get(0);
        Keys k = current.get(acct);
        if (k != null && Arrays.equals(k.simId(), e.simId())) {
            log.add("setup.request_already_on " + acct);
            return;
        }
        try {
            channel.give(acct, enableSecureOtp(acct, 8, LONG_SETUP_CODE_TTL_S), k != null);
        } catch (IllegalStateException tooMany) {
            log.add("setup.request_not_served " + acct + ": " + tooMany.getMessage());
        }
    }

    /** The accounts the bank has verified for this number, in order. */
    public List<String> accountsOf(String msisdn) {
        return accounts.entrySet().stream().filter(a -> a.getValue().equals(msisdn)).map(Map.Entry::getKey).sorted().toList();
    }

    /** Another bank let this SIM take a new PIN. The PIN guards this bank's codes too, so payments are limited for a while. */
    private void onPinReset(Platform.Event e) {
        if (!current.containsKey(e.accountRef())) return;
        limitUntil(e.accountRef(), now() + Platform.COOLING_OFF_S);
        log.add("account.pin_reset_elsewhere " + e.accountRef());
    }

    private History historyOf(String accountNo) {
        return history.computeIfAbsent(accountNo, k -> new History());
    }

    /** Extends the payment limit; never shortens it. */
    private void limitUntil(String accountNo, long until) {
        limitedUntil.merge(accountNo, until, Math::max);
    }

    private long now() {
        return clock.millis() / 1000;
    }

    /**
     * The old SIM answered the move. The bank does not take the platform's word: it checks the old SIM's signature itself, over
     * the question the bank asked, which names the new SIM and its new keys. Only then it confirms the move, or stops it.
     */
    private void onHandoverAnswer(Platform.Event e) {
        String acct = e.accountRef();
        Keys old = current.get(acct), neu = pending.get(acct);
        Platform.HandoverProof p = e.handover();
        boolean valid = old != null && neu != null && p != null
                && Arrays.equals(p.oldSimId(), old.simId()) && p.keyVersion() == old.keyVersion()
                && Arrays.equals(p.newSimId(), neu.simId())
                && SotpCrypto.verify(old.signPub(), SotpCrypto.handoverSigningMessage(old.simId(), serviceId, old.keyVersion(),
                        p.counter(), question(neu), p.decision()), p.signature());
        if (!valid) {
            log.add("move.proof_invalid " + acct);
            return;
        }
        pending.remove(acct);
        if (p.decision() == Sop.DECISION_APPROVE) {
            platform.confirmEndpointChange(senderId, neu.simId(), serviceId, notice(old, Sop.ST_MOVED));
            current.put(acct, neu);
            log.add("move.approved " + acct);
        } else {
            platform.rejectSlot(senderId, neu.simId(), serviceId, notice(neu, Sop.ST_BLOCKED));
            log.add("fraud.endpoint_change_rejected " + acct);
        }
    }

    /** The old SIM is lost or never answered: branch staff re-verified the customer in person. */
    public void approveReplacementAfterCheck(String accountNo) {
        approveReplacementAfterCheck(accountNo, InPersonCheck.branchFor(idDocument(accountNo)));
    }

    /** As above, naming the check. A check that cannot verify this customer's document is refused. */
    public void approveReplacementAfterCheck(String accountNo, InPersonCheck check) {
        requireFits(accountNo, check);
        Keys neu = pending.get(accountNo);
        Keys cur = current.get(accountNo);
        Keys target = neu != null ? neu : cur;
        if (target == null) throw new IllegalStateException("no change of SIM for this account");
        platform.confirmEndpointChange(senderId, target.simId(), serviceId, neu == null || cur == null ? null : notice(cur, Sop.ST_MOVED));
        pending.remove(accountNo);
        current.put(accountNo, target);
        limitedUntil.remove(accountNo);                       // the customer stood in front of us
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

    /** True while payments on this account are limited (SIM change, turned off online, PIN reset by another bank, fraud report). */
    public boolean limited(String accountNo) {
        return now() < limitedUntil.getOrDefault(accountNo, 0L);
    }

    // ------------------------------------------------------------------ OTP
    /**
     * Issues a 6-digit OTP and sends it end to end, sealed for this SIM alone, under the header the platform reserved.
     * Refuses (IllegalStateException) above the payment limit and above the number of codes per account.
     */
    public synchronized void sendOtp(String accountNo, long reference, long amountPoisha, String payee) {
        CountDownLatch setup = confirming.get(accountNo);
        try {
            if (setup != null) setup.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        Keys k = current.get(accountNo);
        if (k == null) throw new IllegalStateException("SecureOTP not set up for this customer");
        if (limited(accountNo) && amountPoisha > COOLING_LIMIT_POISHA) {
            log.add("otp.refused_cooling " + accountNo + " ref " + reference);
            throw new IllegalStateException("payment above the limit during the 48-hour cooling-off");
        }
        long now = now();
        issued.values().removeIf(i -> now > i.issuedAt() + DAY);
        if (issued.containsKey(reference)) throw new IllegalArgumentException("reference " + reference + " was already used");
        History h = historyOf(accountNo);
        h.codes.removeIf(t -> t <= now - HOUR);
        h.wrong.removeIf(t -> t <= now - DAY);
        if (h.codes.stream().filter(t -> t > now - 600).count() >= MAX_CODES_PER_10_MIN || h.wrong.size() >= MAX_WRONG_PER_DAY) {
            log.add("otp.refused_too_many " + accountNo + " ref " + reference);
            throw new IllegalStateException("too many codes or wrong codes on this account; try again later");
        }
        Platform.Ticket t = platform.prepareOtp(senderId, k.msisdn(), serviceId);
        if (!Arrays.equals(t.keyHash(), k.keyHash())) throw new SecurityException("the platform names a SIM key the bank did not confirm");
        String otp = String.format("%06d", rng.nextInt(1_000_000));
        int ttl = 180;
        issued.put(reference, new Issued(accountNo, k.msisdn(), otp, now, ttl, amountPoisha, payee, new int[1], new boolean[1]));
        h.codes.addLast(now);
        byte[] body = Sop.otpPlaintext(new Sop.OtpBody(otp, ttl, amountPoisha, payee, reference), wording);
        platform.deliverPrepared(senderId, t.id(), k.seal(serviceId, t, body));
        log.add("otp.sent " + accountNo + " ref " + reference);
    }

    /** The customer types the code on the bank's own screen. TTL, single use, 3 attempts. */
    public synchronized boolean verifyEnteredOtp(long reference, String entered) {
        Issued i = issued.get(reference);
        if (i == null || i.used()[0] || i.attempts()[0] >= 3) return false;
        long now = now();
        if (now > i.issuedAt() + i.ttl()) return false;
        History h = historyOf(i.accountNo());
        if (entered == null || !SotpCrypto.equal(i.otp().getBytes(java.nio.charset.StandardCharsets.UTF_8), entered.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            i.attempts()[0]++;
            h.wrong.addLast(now);
            return false;
        }
        i.used()[0] = true;
        if (i.amount() > 0) {
            receipt(i);
        }
        return true;
    }

    /** Optional plain receipt to the inbox: never contains the code. */
    private void receipt(Issued i) {
        long taka = i.amount() / 100, poisha = i.amount() % 100;
        platform.sendInboxText(senderId, i.msisdn(),
                String.format("%s: code used for Tk %,d.%02d to %s. Not you? Call your bank.", name, taka, poisha, i.payee()));
    }

    /** Branch staff re-verified the customer in person: let the locked SIM take a new PIN. */
    public void unlockPinAfterCheck(String accountNo) {
        unlockPinAfterCheck(accountNo, InPersonCheck.branchFor(idDocument(accountNo)));
    }

    /** As above, naming the check. A check that cannot verify this customer's document is refused. */
    public void unlockPinAfterCheck(String accountNo, InPersonCheck check) {
        requireFits(accountNo, check);
        CountDownLatch setup = confirming.get(accountNo);
        try {
            if (setup != null) setup.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        Keys k = current.get(accountNo);
        if (k == null) throw new IllegalStateException("SecureOTP not set up for this customer");
        Platform.Ticket t = platform.prepareUnlock(senderId, k.msisdn(), serviceId);
        platform.deliverPrepared(senderId, t.id(), k.seal(serviceId, t, new byte[] {1}));
    }

    private void requireFits(String accountNo, InPersonCheck check) {
        if (check.document != idDocument(accountNo)) {
            log.add("check.refused " + accountNo + " " + check);
            throw new IllegalArgumentException(check + " cannot verify a customer who holds a " + idDocument(accountNo));
        }
    }

    // ------------------------------------------------------------------ self-service (no USSD needed)
    /** SecureOTP's state on this account, for the bank's own app, internet banking or USSD screens. */
    public Status status(String accountNo) {
        if (!accounts.containsKey(accountNo)) throw new IllegalArgumentException("unknown account");
        if (pending.containsKey(accountNo)) return Status.WAITING_FOR_OLD_SIM;
        if (current.containsKey(accountNo)) return limited(accountNo) ? Status.LIMITED_AFTER_SIM_CHANGE : Status.ACTIVE;
        long now = clock.millis() / 1000;
        boolean waiting = setups.values().stream().anyMatch(s -> s.accountNo().equals(accountNo) && now <= s.expiresAt());
        return waiting ? Status.WAITING_FOR_SIM : Status.OFF;
    }

    /**
     * The customer turns SecureOTP off, or reports the phone lost, from the bank's own signed-in channel. The bank
     * removes itself from the SIM (the SIM says so if it is still reachable), forgets the keys and goes back to its
     * own method. That method is weaker, so a thief with a stolen online login would do this first: payments stay limited
     * for 48 hours, and the bank tells the registered number by plain SMS so the customer notices.
     */
    public void turnOff(String accountNo, String reason) {
        if (!accounts.containsKey(accountNo)) throw new IllegalArgumentException("unknown account");
        boolean hadSetup = setups.values().removeIf(s -> s.accountNo().equals(accountNo));
        pending.remove(accountNo);
        Keys k = current.remove(accountNo);
        if (k == null) {
            if (!hadSetup) throw new IllegalStateException("SecureOTP not set up for this customer");
            log.add("setup.cancelled " + accountNo);             // a SIM that answers now is rejected: no code on file
            return;
        }
        limitUntil(accountNo, now() + Platform.COOLING_OFF_S);
        try {
            platform.revoke(senderId, k.msisdn(), serviceId, notice(k, Sop.REVOKE_SLOT));
        } catch (IllegalArgumentException | IllegalStateException unreachable) {
            log.add("revoke.sim_unreachable " + accountNo);   // e.g. the number now has another SIM
        }
        platform.sendInboxText(senderId, accounts.get(accountNo),
                name + ": SecureOTP was turned off for account ending " + accountNo.substring(accountNo.length() - 4)
                        + ". Not you? Call " + name + " now.");
        log.add("secureotp.turned_off " + accountNo + " " + reason);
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
        return name + " (" + senderId + ", key " + Hex.encode(SotpCrypto.bankKeyHash(key.pub())).substring(0, 16) + ")";
    }
}
