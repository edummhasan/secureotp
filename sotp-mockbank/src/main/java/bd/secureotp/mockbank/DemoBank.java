package bd.secureotp.mockbank;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CopyOnWriteArrayList;

import bd.secureotp.guard.Assessment;
import bd.secureotp.guard.FraudGuard;
import bd.secureotp.guard.Payment;
import bd.secureotp.guard.SlowTheftWatch;
import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformApi;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * A fictional bank, as SecureOTP sees one (protocol 3.1, SIM only).
 *
 * Registration: the bank verifies its own customer, issues a setup code through its own channel and keeps it, signs the
 * activation (ML-DSA-65), opens the SIM's ML-KEM-768 ciphertext and checks that the setup code was typed on that SIM.
 * From then on the bank and the SIM share an AES-256 key nobody else has, the platform included.
 * OTP: the bank seals each code itself, checks entered codes against its own issue time and TTL, accepts each once,
 * burns it after 3 wrong attempts, and limits how many it sends. Before each one the guard (sotp-guard) looks at the
 * payment; it can only make the bank stricter.
 * Limits: payments above Tk 5,000 are refused for 48 hours after a SIM change, after SecureOTP was turned off online,
 * and after another bank reset the PIN on the SIM. Turning SecureOTP off and on again does not shorten that.
 */
public final class DemoBank implements Platform.Webhook {
    /** Largest payment allowed during SIM-change cooling-off: Tk 5,000.00. */
    public static final long COOLING_LIMIT_POISHA = 500_000;

    public final String senderId;
    public final String name;
    public final long serviceId;
    private volatile SotpCrypto.BankKeys key = SotpCrypto.BankKeys.generate();   // in production: kept by the bank
    private volatile SotpCrypto.KemKeyPair oldKem;                     // for setups on their way when the key changed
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

    /** The key the bank shares with one SIM for an account. keyHash is its public name. */
    private record Keys(byte[] simId, String msisdn, byte[] keyHash, byte[] bankKey, int keyVersion) {
        Sop.Address address(long serviceId) {
            return new Sop.Address(simId, serviceId, keyVersion);
        }
    }

    /** What the guard and the rate limits need to remember about an account. Production: a table with expiry. */
    private static final class History {
        final java.util.ArrayDeque<Long> codes = new java.util.ArrayDeque<>(), wrong = new java.util.ArrayDeque<>(), setups = new java.util.ArrayDeque<>();
        final Map<String, Long> payees = new java.util.HashMap<>();       // payee -> last paid
        final java.util.ArrayDeque<Long> amounts = new java.util.ArrayDeque<>();  // the latest confirmed payments
        final Map<String, Long> firstPaid = new java.util.HashMap<>();    // payee -> first paid
        final java.util.ArrayDeque<SlowTheftWatch.Paid> paid = new java.util.ArrayDeque<>();   // confirmed payments of 120 days
        long paidSince = NEVER;                                             // the first confirmed payment
        long watchFrom = NEVER;                                             // the bank last went through the payments with the customer
        long reportedAt = NEVER, changedAt = NEVER;
        long approvedReference = -1;                                        // confirmed with the customer another way
    }

    private static final long NEVER = Long.MIN_VALUE / 2, HOUR = 3600, DAY = 24 * HOUR;
    /** Codes per account: enough for a busy customer, too few to guess or to pester someone with. */
    public static final int MAX_CODES_PER_10_MIN = 5, MAX_WRONG_PER_DAY = 9, MAX_SETUPS_PER_DAY = 5;

    /** The guard wants the bank to confirm with the customer another way first ({@link #confirmedWithCustomer}). */
    public static final class StepUpRequired extends IllegalStateException {
        private static final long serialVersionUID = 1;
        public final transient Assessment assessment;

        StepUpRequired(Assessment a) {
            super("confirm with the customer first: " + String.join("; ", a.reasons()));
            assessment = a;
        }
    }

    private final Map<String, String> accounts = new ConcurrentHashMap<>();       // account -> registered number
    private final Map<String, IdDocument> documents = new ConcurrentHashMap<>();  // account -> verified document
    private final Map<String, PendingSetup> setups = new ConcurrentHashMap<>();   // by sim id (hex)
    private final Map<String, Keys> current = new ConcurrentHashMap<>();          // account -> keys in use
    private final Map<String, Keys> pending = new ConcurrentHashMap<>();          // account -> new SIM awaiting the move
    private final Map<Long, Issued> issued = new ConcurrentHashMap<>();
    private final Map<String, Long> limitedUntil = new ConcurrentHashMap<>();     // account -> end of the payment limit
    private final Map<String, CountDownLatch> confirming = new ConcurrentHashMap<>();
    private final Map<String, History> history = new ConcurrentHashMap<>();
    private final FraudGuard guard = FraudGuard.lab();
    private final SlowTheftWatch watch = SlowTheftWatch.lab();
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

    /** ML-KEM-768 key (for the SIMs) and ML-DSA-65 key (for the platform), one after the other. */
    public byte[] publicKey() {
        return key.pub();
    }

    /** Signs the bank up with the platform (adds it to the catalog). */
    public void join(PlatformApi p) {
        this.platform = p;
        p.registerSender(senderId, name, key.pub(), entrySignature(), List.of(serviceId), this);
    }

    /** The bank vouches for its own name and ML-KEM key in the SIMs' catalog. */
    public byte[] entrySignature() {
        return key.dsa().sign(Sop.entrySigningMessage(catalogEntry()));
    }

    public Sop.CatalogEntry catalogEntry() {
        return new Sop.CatalogEntry(name, SotpCrypto.kemKeyHash(key.kem().pub()));
    }

    /** The ML-DSA-65 key the bank gives the card issuer itself, not through the platform. */
    public byte[] signingPublicKey() {
        return key.dsa().pub();
    }

    /**
     * A new setup key for setups from now on (a yearly change, or the old one may have leaked). SIMs already set up keep
     * working: their key does not depend on it any more. SIMs learn the new key from the card issuer.
     */
    public void changeKemKey() {
        SotpCrypto.BankKeys old = key;
        oldKem = old.kem();
        key = new SotpCrypto.BankKeys(SotpCrypto.KemKeyPair.generate(), old.dsa());
        platform.rekeySender(senderId, key.pub(), entrySignature());
        log.add("bank.new_key");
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
        byte[] sig = key.dsa().sign(platform.activationToSign(senderId, reg, hint, pol));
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
     * Opens the SIM's key message and checks that the setup code was typed on that SIM, under the account ending and policy the bank signed. Returns the key the bank now
     * shares with it, or null. Nobody but the holder of the bank's setup key can compute it.
     */
    public byte[] openSetup(byte[] simId, int keyVersion, byte[] kemCt, byte[] tag, String code, String hint, int policy) {
        for (byte[] k : possibleKeys(simId, keyVersion, kemCt)) {
            if (SotpCrypto.equal(SotpCrypto.slotProof(k, code, simId, serviceId, keyVersion, kemCt, hint, policy), tag)) return k;
        }
        return null;
    }

    /** The key a SIM made with this message: one, or two while SIMs may still use the bank's previous setup key. */
    private List<byte[]> possibleKeys(byte[] simId, int keyVersion, byte[] kemCt) {
        List<byte[]> out = new ArrayList<>();
        if (kemCt == null || kemCt.length != SotpCrypto.KEM_CT_LEN) return out;
        for (SotpCrypto.KemKeyPair kem : oldKem == null ? List.of(key.kem()) : List.of(key.kem(), oldKem)) {
            try {
                out.add(SotpCrypto.bankKey(kem.decapsulate(kemCt), simId, serviceId, keyVersion, kem.pub(), kemCt));
            } catch (IllegalArgumentException notFromASim) {
                return List.of();
            }
        }
        return out;
    }

    /** The bank's word that a setup has ended (Sop.ST_BLOCKED, ST_FAILED, ST_MOVED or REVOKE_SLOT). The SIM believes no one else. */
    private byte[] notice(Keys k, int status) {
        return SotpCrypto.noticeTag(k.bankKey(), k.simId(), serviceId, k.keyVersion(), status);
    }

    private void onSlotActivated(Platform.Event e) {
        PendingSetup s = setups.remove(Hex.encode(e.simId()));      // one try per code, only for a SIM we signed for
        byte[] bankKey = s == null || !s.accountNo().equals(e.accountRef()) || now() > s.expiresAt() ? null
                : openSetup(e.simId(), e.keyVersion(), e.kemCt(), e.tag(), s.code(), s.hint(), s.policy());
        if (bankKey == null) {
            log.add("setup.rejected " + (s == null ? e.msisdn() : s.accountNo()));
            byte[] tags = {};
            for (byte[] k : possibleKeys(e.simId(), e.keyVersion(), e.kemCt())) {
                tags = Hex.concat(tags, SotpCrypto.noticeTag(k, e.simId(), serviceId, e.keyVersion(), Sop.ST_FAILED));
            }
            platform.rejectSlot(senderId, e.simId(), serviceId, tags);
            return;
        }
        String acct = s.accountNo();
        Keys k = new Keys(e.simId(), e.msisdn(), SotpCrypto.slotKeyHash(e.kemCt()), bankKey, e.keyVersion());
        Keys old = current.get(acct);
        boolean move = old != null && !Arrays.equals(old.simId(), e.simId());
        if (move) pending.put(acct, k);
        historyOf(acct).changedAt = now();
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

    /** "Move to a new SIM?" on the old SIM, sealed with the key only that SIM and the bank have. */
    private void askOldSim(String acct, Keys neu) {
        Keys old = current.get(acct);
        if (old == null) return;                                    // nobody to ask: the customer comes to the bank
        try {
            Platform.Ticket t = platform.prepareHandover(senderId, neu.simId(), serviceId);
            platform.deliverPrepared(senderId, t.id(), Sop.seal(old.bankKey(), old.address(serviceId), Sop.Header.decode(t.header()), question(neu)));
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

    /** Only the SIM can write a report: its tag needs the key the bank shares with that SIM. */
    private void onFraudReported(Platform.Event e) {
        String acct = e.accountRef();
        Keys k = current.get(acct);
        if (k == null || !SotpCrypto.equal(e.tag(), SotpCrypto.moTag(k.bankKey(), k.simId(), serviceId, k.keyVersion(), e.report()))) {
            log.add("fraud.report_invalid " + e.msisdn());
            return;
        }
        historyOf(acct).reportedAt = now();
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
        historyOf(e.accountRef()).changedAt = now();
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
     * The old SIM answered the move. The bank does not take the platform's word: it checks the old SIM's tag itself, over
     * the question the bank asked, which names the new SIM and its new key. Only then it confirms the move, or stops it.
     */
    private void onHandoverAnswer(Platform.Event e) {
        String acct = e.accountRef();
        Keys old = current.get(acct), neu = pending.get(acct);
        Platform.HandoverProof p = e.handover();
        boolean valid = old != null && neu != null && p != null
                && Arrays.equals(p.oldSimId(), old.simId()) && p.keyVersion() == old.keyVersion()
                && Arrays.equals(p.newSimId(), neu.simId())
                && SotpCrypto.equal(p.bankTag(), SotpCrypto.handoverTag(old.bankKey(), old.simId(), serviceId, old.keyVersion(),
                        p.counter(), question(neu), p.decision()));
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

    /** True while payments on this account are limited (SIM change, turned off online, PIN reset by another bank). */
    public boolean limited(String accountNo) {
        return now() < limitedUntil.getOrDefault(accountNo, 0L);
    }

    // ------------------------------------------------------------------ OTP
    /**
     * Issues a 6-digit OTP and sends it end to end, sealed with the key only this bank and the SIM have, under the
     * header the platform reserved. Refuses (IllegalStateException) above the payment limit, above the number of codes
     * per account, or when the guard says stop; {@link StepUpRequired} when the guard wants a check with the customer.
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
            throw new IllegalStateException("payment above the limit during the SIM-change cooling-off");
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
        if (h.approvedReference != reference) {
            Assessment a = guard.assess(describe(h, amountPoisha, payee, now));
            if (a.decision() == Assessment.Decision.ALLOW && amountPoisha > 0
                    && watch.asks(List.copyOf(h.paid), new SlowTheftWatch.Paid(now, amountPoisha, isNew(h, payee, now)), h.watchFrom)) {
                a = new Assessment(Assessment.Decision.STEP_UP, a.score(),
                        List.of("more payments to new payees over the last weeks than this customer usually makes: go through them together"));
            }
            if (a.decision() != Assessment.Decision.ALLOW) {
                log.add("guard." + a.decision().name().toLowerCase() + " " + accountNo + " ref " + reference + ": " + String.join("; ", a.reasons()));
                if (a.decision() == Assessment.Decision.STEP_UP) throw new StepUpRequired(a);
                throw new IllegalStateException("held for review: " + String.join("; ", a.reasons()));
            }
        }
        h.approvedReference = -1;
        Platform.Ticket t = platform.prepareOtp(senderId, k.msisdn(), serviceId);
        if (!Arrays.equals(t.keyHash(), k.keyHash())) throw new SecurityException("the platform names a SIM key the bank did not confirm");
        String otp = String.format("%06d", rng.nextInt(1_000_000));
        int ttl = 180;
        issued.put(reference, new Issued(accountNo, k.msisdn(), otp, now, ttl, amountPoisha, payee, new int[1], new boolean[1]));
        h.codes.addLast(now);
        byte[] body = Sop.otpPlaintext(new Sop.OtpBody(otp, ttl, amountPoisha, payee, reference), wording);
        platform.deliverPrepared(senderId, t.id(), Sop.seal(k.bankKey(), k.address(serviceId), Sop.Header.decode(t.header()), body));
        log.add("otp.sent " + accountNo + " ref " + reference);
    }

    /** In a customer's first 30 days every payee is new, which says nothing: the watch starts after that. */
    private static boolean isNew(History h, String payee, long now) {
        if (h.paidSince == NEVER || now - h.paidSince < SlowTheftWatch.WINDOW_S) return false;
        return now - h.firstPaid.getOrDefault(payee, now) < SlowTheftWatch.WINDOW_S;
    }

    /** What the guard gets to see: numbers about the payment, no names. */
    private Payment describe(History h, long amountPoisha, String payee, long now) {
        long[] past = h.amounts.stream().mapToLong(Long::longValue).sorted().toArray();
        long usual = past.length < 3 ? 0 : past[past.length / 2];
        int hour = clock.instant().atZone(java.time.ZoneId.of("Asia/Dhaka")).getHour();
        int payeesToday = (int) h.payees.values().stream().filter(t -> t > now - DAY).count();
        return new Payment(amountPoisha, usual, hour, amountPoisha > 0 && !h.payees.containsKey(payee),
                h.changedAt == NEVER ? 24 * 365 : (now - h.changedAt) / 3600.0, h.codes.size(), h.wrong.size(),
                amountPoisha > 0 ? payeesToday + 1 : payeesToday, h.reportedAt > now - DAY);
    }

    /**
     * The bank confirmed this one request with the customer another way (a call to a number it already had, or a
     * branch), and went through the recent payments to new payees. The guard lets it through once; the payment limit and the number of codes still apply.
     */
    public synchronized void confirmedWithCustomer(String accountNo, long reference) {
        History h = historyOf(accountNo);
        h.approvedReference = reference;
        h.watchFrom = now();
        log.add("guard.confirmed_with_customer " + accountNo + " ref " + reference);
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
            h.paid.addLast(new SlowTheftWatch.Paid(now, i.amount(), isNew(h, i.payee(), now)));
            h.paid.removeIf(p -> p.at() < now - SlowTheftWatch.HISTORY_S);
            if (h.paidSince == NEVER) h.paidSince = now;
            h.firstPaid.putIfAbsent(i.payee(), now);
            h.payees.put(i.payee(), now);
            h.amounts.addLast(i.amount());
            if (h.amounts.size() > 50) h.amounts.removeFirst();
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
        platform.deliverPrepared(senderId, t.id(), Sop.seal(k.bankKey(), k.address(serviceId), Sop.Header.decode(t.header()), new byte[] {1}));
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
        return name + " (" + senderId + ", key " + Hex.encode(SotpCrypto.kemKeyHash(key.kem().pub())).substring(0, 16) + ")";
    }
}
