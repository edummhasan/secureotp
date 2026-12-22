package bd.secureotp.platform;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Ota;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.protocol.Tpdu;

/**
 * The SecureOTP platform (KGES in the design documents), protocol 3.1, SIM only.
 *
 * What it does: keeps the signed catalog of banks and a directory of SIMs and their slots, sends a bank's setup key and
 * ACTIVATE_SLOT to a SIM, relays the SIM's SLOT_PROOF to the bank (it cannot check it: that needs the bank's private
 * key and the setup code), forwards what the bank sealed or confirmed, and relays the SIM's reports.
 *
 * Moving a bank to another SIM (PROTOCOL section 6):
 *   The bank registers the same account on the new SIM. Once the bank accepts the new SIM's setup proof:
 *   - the old SIM still answers (a second SIM, a new number): the old SIM is asked to approve (HANDOVER_REQUEST,
 *     sealed by the bank). The bank checks the answer and confirms the move (confirmEndpointChange) or stops it (rejectSlot);
 *   - the old SIM is gone (SIM swap on the same number): the new SIM works, but in cooling-off for 48 hours and the
 *     bank is told (account.endpoint_changed) so it can limit payments;
 *   - the bank can always confirm a move itself after its own in-person check (confirmEndpointChange).
 *
 * Any setup within 48 hours of a SIM swap is in cooling-off, whatever happened on the account in between (turned off and
 * on, set up twice, never set up before). Only the bank's own confirmation ends it early.
 *
 * What it never has: a setup code, a PIN, an OTP, or any key of a SIM or a bank. It cannot read a code, and it cannot tell a SIM
 * that a bank is ready, removed or moved: the SIM wants to see the bank's own tag for that. A reply from a phone number is
 * therefore not proof of anything here either; the bank checks each one.
 */
public final class Platform implements PlatformApi {
    /** SIM-swap cooling-off. */
    public static final long COOLING_OFF_S = 48 * 3600;

    /** Bank-side events ("webhooks"). */
    public interface Webhook {
        void onEvent(Event e);

        /**
         * With an event id, as the high-availability cluster delivers events: at least once, so after a fail-over
         * the same event (same id) may come again. A bank must handle each id once. Default: no de-duplication.
         */
        default void onEvent(String eventId, Event e) {
            onEvent(e);
        }
    }

    /** Everything a bank needs to check the OLD SIM's answer to a move with the key it shares with that SIM. */
    public record HandoverProof(byte[] oldSimId, int keyVersion, long counter, int decision,
                                byte[] bankTag, byte[] newSimId, byte[] newKeyHash) {}

    /**
     * @param type     slot.activated | fraud.reported | account.endpoint_change_requested | account.endpoint_changed |
     *                 account.handover_approved | fraud.endpoint_change_rejected | sim.pin_reset | registration.requested
     * @param simId    the SIM the event is about (the new SIM for a move)
     * @param kemCt    slot.activated: the SIM's half of the key agreement (ML-KEM-768 and P-256), for the bank to open
     * @param report   fraud.reported: header and body of the report as the SIM sent it
     * @param tag      the SIM's proof for the bank to check (slot.activated, fraud.reported)
     * @param reference fraud.reported: of the code; registration.requested: where from (Sop.CH_SIM_MENU, CH_SMS_KEYWORD)
     * @param replaces slot.activated: the SIM this account was on before, or null for a first setup
     */
    public record Event(String type, String msisdn, long serviceId, int keyVersion, byte[] simId,
                        byte[] kemCt, byte[] report, byte[] tag, long reference,
                        String accountRef, byte[] replaces, long coolingUntil, HandoverProof handover) {
        Event(String type, String msisdn, long serviceId, int keyVersion, byte[] simId, String accountRef) {
            this(type, msisdn, serviceId, keyVersion, simId, null, null, null, 0, accountRef, null, 0, null);
        }
    }

    /**
     * How a bank's codes are worded on the SIM, chosen per bank.
     * BUILT_IN (recommended default): the SIM's own approved wording; one SMS per code.
     * BANK_WORDING: the bank's own wording, up to 160 characters, sealed with each code (2 SMS).
     */
    public enum WordingMode { BUILT_IN, BANK_WORDING }

    public enum SlotState { WAITING_PROOF, AWAITING_BANK, ACTIVE, COOLING, PENDING_HANDOVER, MOVED, BLOCKED, FAILED, REVOKED }

    public static final class Slot {
        final String simId;             // hex
        final int index;
        final long serviceId;
        final String senderId;
        String accountRef;
        int keyVersion;
        long counter;
        byte[] keyHash;                 // names the key the SIM and the bank agreed (SHA-384 of the ciphertext)
        byte[] confirmTag;              // the bank's acceptance; the SIM wants to see it before it says "ready"
        long activateCounter;           // SLOT_PROOF must answer exactly this ACTIVATE_SLOT
        int nextVersion;                // a new setup on a slot in use, until its SLOT_PROOF arrives (0 = none)
        String nextAccountRef;
        Previous previous;              // the key in use until the bank accepts the new one; null if there was none
        final List<Long> reported = new ArrayList<>();   // the latest fraud reports passed on (start of their tag), to drop repeats
        long reportsSince;              // reports passed on in this period: a phone can send any number of false ones
        int reports;
        SlotState state = SlotState.WAITING_PROOF;
        String replaces;                // hex sim id of the SIM this account was on before
        long coolingUntil;
        long activatedAt;

        Slot(String simId, int index, long serviceId, int keyVersion, String senderId, String accountRef) {
            this.simId = simId;
            this.index = index;
            this.serviceId = serviceId;
            this.keyVersion = keyVersion;
            this.senderId = senderId;
            this.accountRef = accountRef;
        }

        public SlotState state() {
            return state;
        }

    }

    /** What a slot in use goes back to if the bank does not accept a new setup on it. The SIM does the same. */
    private record Previous(int keyVersion, String accountRef, byte[] keyHash, byte[] confirmTag, SlotState state, String replaces, long coolingUntil) {}

    private record Sender(String id, String name, byte[] keys, byte[] entrySig, int nameIdx, Webhook webhook) {}

    private final Map<String, WordingMode> wordingModes = new ConcurrentHashMap<>();

    /** A SIM (endpoint). Only the operator's current SIM for a number is reachable. */
    private record Sim(String msisdn, byte[] simId, Map<Integer, Slot> slots) {
        String key() {
            return Hex.encode(simId);
        }
    }

    private record Registration(long id, String senderId, String simId, long serviceId, int slot, int keyVersion,
                                String accountRef, long at) {}

    private record Reserved(Slot slot, byte[] header, long at) {}

    /** Parts of one concatenated MO message. */
    private record Partial(byte[][] parts, long at) {}

    private static final class Handover {
        final Slot old, neu;
        final long counter;
        final List<Long> answers = new ArrayList<>();    // passed on to the bank (start of their tag)

        Handover(Slot old, Slot neu, long counter) {
            this.old = old;
            this.neu = neu;
            this.counter = counter;
        }
    }

    /**
     * A reserved header (OTP_DELIVER, UNLOCK or HANDOVER_REQUEST): the bank seals its message under its own key with exactly this header.
     * keyHash names the key the SIM holds, so the bank notices if the platform is out of step.
     */
    public record Ticket(long id, byte[] header, byte[] keyHash) {}

    /** Limits on what strangers and banks can make the platform keep. */
    static final long REGISTRATION_TTL_S = 3600, TICKET_TTL_S = 600, MO_PART_TTL_S = 600;
    static final int MAX_PARTIALS_PER_NUMBER = 4, MAX_AUDIT = 10_000, MAX_REPORTS = 30, MAX_ANSWERS = 8, MAX_REQUESTS = 3;
    static final long REPORT_PERIOD_S = 600, REQUEST_PERIOD_S = 3600;

    private final PlatformKeys keys;
    private final SmsGateway sms;
    private final Clock clock;
    private final String shortCode;
    private final Map<String, Sender> senders = new LinkedHashMap<>();
    private final Map<Long, String> serviceOwner = new HashMap<>();
    private final Map<String, Sim> sims = new ConcurrentHashMap<>();             // by sim id (hex)
    private final Map<String, String> current = new ConcurrentHashMap<>();       // msisdn -> sim id of its SIM now
    private final Map<String, String> accountBindings = new ConcurrentHashMap<>(); // sid/accountRef -> sim id
    private final List<Handover> handovers = new CopyOnWriteArrayList<>();
    private final Map<Long, Registration> registrations = new ConcurrentHashMap<>();
    private final Map<Long, Reserved> tickets = new ConcurrentHashMap<>();
    private final Map<String, Map<Integer, Partial>> moParts = new ConcurrentHashMap<>();
    private final AtomicLong ids = new AtomicLong(1);
    private final AtomicLong otaCounter = new AtomicLong(1);
    private final java.util.ArrayDeque<String> audit = new java.util.ArrayDeque<>();       // the latest MAX_AUDIT lines
    private final Map<String, Long> swappedAt = new ConcurrentHashMap<>();                // msisdn -> its last SIM swap
    private final Map<String, List<Long>> requests = new ConcurrentHashMap<>();            // msisdn -> when it asked to add a bank
    private final java.util.Set<String> verified = ConcurrentHashMap.newKeySet();         // account@SIM the bank itself confirmed
    private byte[] catalog;
    private byte[] catalogSig;

    public Platform(PlatformKeys keys, SmsGateway sms, Clock clock, String shortCode) {
        this.keys = keys;
        this.sms = sms;
        this.clock = clock;
        this.shortCode = shortCode;
        sms.onMo(this::onMoSegment);
    }

    // ------------------------------------------------------------------ banks and catalog
    @Override
    public synchronized void registerSender(String senderId, String displayName, byte[] institutionPub,
                                            byte[] entrySignature, List<Long> serviceIds, Webhook webhook) {
        checkEntry(displayName, institutionPub, entrySignature);
        if (senders.containsKey(senderId)) throw new IllegalArgumentException("bank already registered");
        for (long s : serviceIds) if (serviceOwner.containsKey(s)) throw new IllegalArgumentException("service " + s + " belongs to another bank");
        for (Sender s : senders.values()) {
            if (smsName(s.name(), s.id()).equals(smsName(displayName, senderId))) throw new IllegalArgumentException("the name is too close to " + s.name());
        }
        if (senders.size() >= MAX_BANKS) throw new IllegalStateException("the catalog is full");
        senders.put(senderId, new Sender(senderId, displayName, institutionPub, entrySignature, senders.size(), webhook));
        for (long s : serviceIds) serviceOwner.put(s, senderId);
        catalog = null;                              // SIMs in use keep their list, unless their issuer can add to it (sendCatalogEntry)
        log("bank.added", senderId, 0);
    }

    /** The bank signed its own entry: name and setup key are what the bank wants on the SIMs. */
    private static void checkEntry(String name, byte[] institutionPub, byte[] entrySignature) {
        if (!SotpCrypto.verify(SotpCrypto.dsaPubOf(institutionPub), Sop.entrySigningMessage(name, SotpCrypto.kemPubOf(institutionPub)), entrySignature)) {
            throw new IllegalArgumentException("the catalog entry is not signed by the bank");
        }
    }

    @Override
    public synchronized void rekeySender(String senderId, byte[] institutionPub, byte[] entrySignature) {
        Sender s = senders.get(senderId);
        if (s == null) throw new IllegalArgumentException("unknown sender");
        if (!Arrays.equals(SotpCrypto.dsaPubOf(s.keys()), SotpCrypto.dsaPubOf(institutionPub))) {
            throw new IllegalArgumentException("a bank's signing key is changed by the card issuer and the operator, not here");
        }
        checkEntry(s.name(), institutionPub, entrySignature);
        senders.replace(senderId, new Sender(s.id(), s.name(), institutionPub, entrySignature, s.nameIdx(), s.webhook()));
        catalog = null;
        log("bank.rekeyed", senderId, 0);
    }

    /** What a SIM has room for. */
    private static final int MAX_BANKS = 256;

    /** The bank's choice of code wording (a setting in the bank's account with the platform). */
    @Override
    public void setWordingMode(String senderId, WordingMode mode) {
        if (!senders.containsKey(senderId)) throw new IllegalArgumentException("unknown sender");
        wordingModes.put(senderId, mode);
        log("wording." + mode.name().toLowerCase(), senderId, 0);
    }

    @Override
    public WordingMode wordingMode(String senderId) {
        return wordingModes.getOrDefault(senderId, WordingMode.BUILT_IN);
    }

    /**
     * The catalog the applet is personalised with, and the platform's ML-DSA-65 signature over it. The personalisation
     * system (CardIssuer) checks it and every bank's own signature before it writes the catalog into a SIM.
     */
    @Override
    public synchronized byte[][] signedCatalog() {
        if (catalog == null) {
            List<Sop.CatalogEntry> entries = new ArrayList<>();
            for (Sender s : senders.values()) entries.add(new Sop.CatalogEntry(s.name(), SotpCrypto.kemKeyHash(SotpCrypto.kemPubOf(s.keys()))));
            catalog = Sop.encodeCatalog(entries);
            catalogSig = keys.signCatalog(catalog);
        }
        return new byte[][] {catalog.clone(), catalogSig.clone()};
    }

    @Override
    public byte[] rootPublicKey() {
        return keys.rootPublicKey();
    }

    @Override
    public synchronized List<byte[]> entrySignatures() {
        List<byte[]> out = new ArrayList<>();
        for (Sender s : senders.values()) out.add(s.entrySig().clone());
        return out;
    }

    @Override
    public synchronized void sendCatalogEntry(String msisdn, byte[] message) {
        if (message.length > Sop.MAX_ENTRY_LEN || Sop.Header.decode(message).type() != Sop.CATALOG_ENTRY) {
            throw new IllegalArgumentException("not a catalog entry");
        }
        send(currentSimOf(msisdn), message);                         // only the SIM can tell if the issuer wrote it
        log("catalog.entry_sent", msisdn, 0);
    }

    /**
     * The operator tells the platform which SIM serves a number (personalisation record). A new SIM for a number
     * that already had one is a SIM swap: the old SIM can no longer be reached, exactly as the operator disables it.
     */
    @Override
    public synchronized void provisionSim(String msisdn, byte[] simId) {
        String k = Hex.encode(simId);
        Sim sim = sims.computeIfAbsent(k, x -> new Sim(msisdn, simId.clone(), new ConcurrentHashMap<>()));
        if (!sim.msisdn().equals(msisdn)) throw new IllegalArgumentException("SIM already serves another number");
        String before = current.put(msisdn, k);
        if (before != null && !before.equals(k)) {
            swappedAt.put(msisdn, now());
            log("sim.swapped", msisdn, 0);
        }
    }

    /** The SIM serving a number now (sim id), or null. */
    @Override
    public byte[] currentSim(String msisdn) {
        String k = current.get(msisdn);
        return k == null ? null : sims.get(k).simId().clone();
    }

    // ------------------------------------------------------------------ setup (PROTOCOL section 4)
    /** First setup or move by number: the account is the number itself. */
    @Override
    public long startRegistration(String senderId, String msisdn, long serviceId) {
        return startRegistration(senderId, msisdn, serviceId, msisdn);
    }

    /**
     * The bank has verified its customer in its own channel. accountRef is the bank's own reference for the
     * account (never shown to anyone): setting the same account up on another SIM is a move. Returns a registration id.
     */
    @Override
    public synchronized long startRegistration(String senderId, String msisdn, long serviceId, String accountRef) {
        authorise(senderId, serviceId);
        expire();
        Sim sim = currentSimOf(msisdn);
        Slot existing = findSlot(sim, serviceId);
        int index;
        int ver = 1;
        if (existing != null) {
            index = existing.index;
            boolean used = existing.keyHash != null || existing.nextVersion != 0;
            ver = used ? Math.max(existing.keyVersion, existing.nextVersion) % 255 + 1 : existing.keyVersion;
        } else {
            index = -1;
            java.util.Set<Integer> taken = new java.util.HashSet<>(sim.slots().keySet());
            for (Registration r : registrations.values()) {          // slots promised to banks that have not confirmed yet
                if (!r.simId().equals(sim.key())) continue;
                if (r.serviceId() == serviceId) index = r.slot();
                taken.add(r.slot());
            }
            if (index < 0) {
                index = 0;
                while (taken.contains(index)) index++;
            }
            if (index > 255) throw new IllegalStateException("SIM full");
        }
        registrations.values().removeIf(r -> r.simId().equals(sim.key()) && r.serviceId() == serviceId);   // the newest wins
        long id = ids.getAndIncrement();
        registrations.put(id, new Registration(id, senderId, sim.key(), serviceId, index, ver, accountRef, now()));
        log("registration.started", msisdn, serviceId);
        return id;
    }

    private Registration registrationOf(String senderId, long regId) {
        Registration r = registrations.get(regId);
        if (r == null || !r.senderId().equals(senderId)) throw new IllegalArgumentException("unknown registration");
        return r;
    }

    /** The exact bytes the bank must sign with its ML-DSA-65 key (Sop.activationSigningMessage). */
    @Override
    public byte[] activationToSign(String senderId, long regId, String hint, int policy) {
        return activationToSignFor(registrationOf(senderId, regId), hint, policy);
    }

    /** The SIM a registration is for (the bank records which SIM it signed an activation for). */
    @Override
    public byte[] registrationSim(String senderId, long regId) {
        return sims.get(registrationOf(senderId, regId).simId()).simId().clone();
    }

    /**
     * The bank sends its signature. The platform never sees the setup code. Sends the bank's setup key and
     * ACTIVATE_SLOT, both in the clear: the SIM believes the key only if it is the one in its own list, so a false message can at most
     * show a question. A slot in use keeps its key until the bank has accepted the new one.
     */
    @Override
    public synchronized void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy) {
        Registration r = registrationOf(senderId, regId);
        Sender s = senders.get(senderId);
        if (!SotpCrypto.verify(SotpCrypto.dsaPubOf(s.keys()), activationToSignFor(r, hint, policy), signature)) {
            throw new IllegalArgumentException("bad institution signature");
        }
        registrations.remove(regId);
        Sim sim = sims.get(r.simId());
        Slot slot = sim.slots().computeIfAbsent(r.slot(),
                k -> new Slot(r.simId(), r.slot(), r.serviceId(), r.keyVersion(), senderId, r.accountRef()));
        if (slot.serviceId != r.serviceId()) throw new IllegalStateException("slot taken by another bank");
        byte[] kemPub = SotpCrypto.kemPubOf(s.keys());
        synchronized (slot) {
            if (slot.previous != null) goBack(slot);
            if (slot.state == SlotState.ACTIVE || slot.state == SlotState.COOLING) {
                slot.nextVersion = r.keyVersion();
                slot.nextAccountRef = r.accountRef();
            } else {
                handovers.removeIf(h -> h.old == slot || h.neu == slot);        // questions about the previous setup
                slot.keyVersion = r.keyVersion();
                slot.accountRef = r.accountRef();
                slot.nextVersion = 0;
                slot.state = SlotState.WAITING_PROOF;
                slot.keyHash = null;
                slot.replaces = null;
            }
            for (int part = 0; part < Sop.BANK_KEY_PARTS; part++) {
                send(sim, Sop.plain(new Sop.Header(Sop.BANK_KEY, r.slot(), slot.counter, now()),
                        Sop.bankKeyBody(r.serviceId(), r.keyVersion(), s.nameIdx(), part, kemPub)));
            }
            slot.activateCounter = ++slot.counter;
            Sop.Header h = new Sop.Header(Sop.ACTIVATE_SLOT, r.slot(), slot.activateCounter, now(), r.serviceId(), r.keyVersion());
            send(sim, Sop.plain(h, Sop.activateBody(s.nameIdx(), hint, policy)));
        }
        log("activate.sent", sim.msisdn(), r.serviceId());
    }

    private byte[] activationToSignFor(Registration r, String hint, int policy) {
        return Sop.activationSigningMessage(sims.get(r.simId()).simId(), r.serviceId(), r.keyVersion(),
                senders.get(r.senderId()).nameIdx(), r.slot(), hint, policy, SotpCrypto.kemPubOf(senders.get(r.senderId()).keys()));
    }

    /** confirmSlot for the setup waiting on the number's current SIM. */
    @Override
    public SlotState confirmSlot(String senderId, String msisdn, long serviceId, byte[] confirmTag) {
        return confirmSlot(senderId, currentSimOf(msisdn).simId(), serviceId, confirmTag);
    }

    /**
     * The bank checked the setup proof and accepts the SIM. First setup: ready. Same account on another SIM: the
     * old SIM approves the move if it still answers (PENDING_HANDOVER; the bank asks it: prepareHandover), otherwise cooling-off (COOLING), as for every
     * setup within 48 hours of a SIM swap. confirmTag (SotpCrypto.confirmTag) lets the SIM see that the bank agreed.
     */
    @Override
    public synchronized SlotState confirmSlot(String senderId, byte[] simId, long serviceId, byte[] confirmTag) {
        authorise(senderId, serviceId);
        if (confirmTag == null || confirmTag.length != Sop.TAG_LEN) throw new IllegalArgumentException("confirmation tag missing");
        Sim sim = simById(simId);
        Slot slot = findSlot(sim, serviceId);
        if (slot == null || slot.state != SlotState.AWAITING_BANK) throw new IllegalStateException("no setup waiting for the bank on this SIM");
        slot.activatedAt = now();
        Slot old = slot.replaces == null ? null : findSlot(sims.get(slot.replaces), serviceId);
        slot.confirmTag = confirmTag.clone();
        boolean usable = old != null && (old.state == SlotState.ACTIVE || old.state == SlotState.COOLING);
        long swapEnds = verified.contains(verifiedKey(slot)) ? 0 : swappedAt.getOrDefault(sim.msisdn(), -COOLING_OFF_S) + COOLING_OFF_S;
        if (usable && reachable(sims.get(old.simId))) {
            slot.state = SlotState.PENDING_HANDOVER;          // not used for delivery until the move is approved
            sendStatus(slot, Sop.ST_WAITING_OLD, slot.confirmTag);
            notify(senderId, new Event("account.endpoint_change_requested", sim.msisdn(), serviceId, slot.keyVersion,
                    sim.simId().clone(), slot.accountRef));
        } else {
            long until = Math.max(slot.coolingUntil, Math.max(swapEnds, usable ? now() + COOLING_OFF_S : 0));
            accountBindings.put(binding(slot), sim.key());
            if (usable) old.state = SlotState.MOVED;          // SIM swap: the old SIM can no longer answer
            if (until > now()) {
                slot.state = SlotState.COOLING;
                slot.coolingUntil = until;
                slot.previous = null;
                sendStatus(slot, Sop.ST_COOLING, slot.confirmTag);
                notify(senderId, new Event("account.endpoint_changed", sim.msisdn(), serviceId, slot.keyVersion,
                        sim.simId().clone(), null, null, null, 0, slot.accountRef, old == null ? null : Hex.decode(old.simId),
                        slot.coolingUntil, null));
            } else {
                slot.state = SlotState.ACTIVE;
                slot.coolingUntil = 0;
                slot.previous = null;
                sendStatus(slot, Sop.ST_READY, slot.confirmTag);
            }
        }
        log("slot." + slot.state.name().toLowerCase(), sim.msisdn(), serviceId);
        return slot.state;
    }

    /** rejectSlot for the setup waiting on the number's current SIM. */
    @Override
    public void rejectSlot(String senderId, String msisdn, long serviceId, byte[] tags) {
        rejectSlot(senderId, currentSimOf(msisdn).simId(), serviceId, tags);
    }

    /**
     * The bank does not accept the SIM: its check failed (wrong setup code, or keys that are not the SIM's), or the customer said "not
     * me" on the old SIM. A slot that was in use before goes back to the key it had.
     *
     * @param tags the bank's word for the SIM, 16 bytes: SotpCrypto.noticeTag for ST_FAILED (or ST_BLOCKED while a move is waiting).
     *             Two of them if the bank has just changed its setup key and cannot tell which one the SIM used, none if it
     *             could not read the SIM's message
     */
    @Override
    public synchronized void rejectSlot(String senderId, byte[] simId, long serviceId, byte[] tags) {
        authorise(senderId, serviceId);
        if (tags == null || tags.length % Sop.TAG_LEN != 0 || tags.length > 2 * Sop.TAG_LEN) throw new IllegalArgumentException("notice tag expected");
        Sim sim = simById(simId);
        Slot slot = findSlot(sim, serviceId);
        boolean move = slot != null && slot.state == SlotState.PENDING_HANDOVER;
        if (slot == null || (slot.state != SlotState.AWAITING_BANK && !move)) throw new IllegalStateException("no setup waiting for the bank on this SIM");
        for (int at = 0; at < tags.length; at += Sop.TAG_LEN) {
            sendStatus(slot, move ? Sop.ST_BLOCKED : Sop.ST_FAILED, Hex.slice(tags, at, at + Sop.TAG_LEN));
        }
        handovers.removeIf(h -> h.neu == slot);
        slot.state = move ? SlotState.BLOCKED : SlotState.FAILED;
        if (slot.previous != null) goBack(slot);
        log(move ? "slot.blocked" : "slot.rejected", sim.msisdn(), serviceId);
    }

    private static void goBack(Slot slot) {
        Previous p = slot.previous;
        slot.previous = null;
        slot.keyVersion = p.keyVersion();
        slot.accountRef = p.accountRef();
        slot.keyHash = p.keyHash();
        slot.confirmTag = p.confirmTag();
        slot.state = p.state();
        slot.replaces = p.replaces();
        slot.coolingUntil = p.coolingUntil();
    }

    /**
     * The bank confirms a change of SIM: it checked the old SIM's approval itself, or the old SIM is lost or never answered, and the bank re-verified the customer itself
     * (branch, agent with NID biometric, call-back). The new SIM becomes active; the old one stops getting codes.
     *
     * @param movedTag for the old SIM: SotpCrypto.noticeTag for ST_MOVED under the key the bank shares with it, or null if the bank
     *                 has none (nothing is sent to the old SIM then)
     */
    @Override
    public synchronized void confirmEndpointChange(String senderId, byte[] simId, long serviceId, byte[] movedTag) {
        authorise(senderId, serviceId);
        if (movedTag != null && movedTag.length != Sop.TAG_LEN) throw new IllegalArgumentException("notice tag expected");
        Sim sim = simById(simId);
        Slot neu = findSlot(sim, serviceId);
        if (neu == null || (neu.state != SlotState.PENDING_HANDOVER && neu.state != SlotState.COOLING)) {
            throw new IllegalStateException("no change of SIM waiting for this SIM");
        }
        handovers.removeIf(h -> h.neu == neu);
        verified.add(verifiedKey(neu));
        if (neu.replaces != null) {
            Slot old = findSlot(sims.get(neu.replaces), serviceId);
            if (old != null && (old.state == SlotState.ACTIVE || old.state == SlotState.COOLING)) {
                old.state = SlotState.MOVED;
                if (movedTag != null && reachable(sims.get(old.simId))) sendStatus(old, Sop.ST_MOVED, movedTag);
            }
        }
        neu.state = SlotState.ACTIVE;
        neu.coolingUntil = 0;
        neu.previous = null;
        accountBindings.put(binding(neu), sim.key());
        sendStatus(neu, Sop.ST_READY, neu.confirmTag);
        log("move.bank_confirmed", sim.msisdn(), serviceId);
    }

    // ------------------------------------------------------------------ OTP (PROTOCOL section 7)
    /** Step 1: reserve the next header. The bank seals the code under the key it shares with the SIM. */
    @Override
    public Ticket prepareOtp(String senderId, String msisdn, long serviceId) {
        return reserve(senderId, msisdn, serviceId, Sop.OTP_DELIVER);
    }

    /** PIN unlock after the bank re-verified its customer in person: like a code, with body {1}. */
    @Override
    public Ticket prepareUnlock(String senderId, String msisdn, long serviceId) {
        return reserve(senderId, msisdn, serviceId, Sop.UNLOCK);
    }

    /**
     * The new SIM's setup waits for the old SIM (confirmSlot returned PENDING_HANDOVER): the header for the bank's question to the old
     * SIM, HANDOVER_REQUEST with Sop.handoverRequestBody, sealed with the key the bank shares with the old SIM.
     *
     * @param simId the new SIM
     */
    @Override
    public synchronized Ticket prepareHandover(String senderId, byte[] simId, long serviceId) {
        authorise(senderId, serviceId);
        expire();
        Slot neu = findSlot(simById(simId), serviceId);
        if (neu == null || neu.state != SlotState.PENDING_HANDOVER) throw new IllegalStateException("no change of SIM waiting for this SIM");
        Slot old = findSlot(sims.get(neu.replaces), serviceId);
        if (old == null || !reachable(sims.get(old.simId)) || (old.state != SlotState.ACTIVE && old.state != SlotState.COOLING)) {
            throw new IllegalStateException("the old SIM cannot be asked");
        }
        Ticket t = reserve(old, Sop.HANDOVER_REQUEST);
        handovers.removeIf(h -> h.old == old || h.neu == neu);
        handovers.add(new Handover(old, neu, Sop.Header.decode(t.header()).counter()));
        return t;
    }

    private synchronized Ticket reserve(String senderId, String msisdn, long serviceId, int type) {
        authorise(senderId, serviceId);
        expire();
        return reserve(activeSlot(msisdn, serviceId), type);
    }

    private Ticket reserve(Slot slot, int type) {
        byte[] header;
        synchronized (slot) {
            header = new Sop.Header(type, slot.index, ++slot.counter, now()).encode();
        }
        long id = ids.getAndIncrement();
        tickets.put(id, new Reserved(slot, header, now()));
        return new Ticket(id, header.clone(), slot.keyHash.clone());
    }

    /** Step 2: forward the bank's sealed message. The OTP never exists on the platform. */
    @Override
    public synchronized void deliverPrepared(String senderId, long ticketId, byte[] message) {
        Reserved t = tickets.get(ticketId);
        if (t == null || !t.slot().senderId.equals(senderId)) throw new IllegalArgumentException("unknown or used ticket");
        byte[] header = t.header();
        if (message.length < header.length || !Arrays.equals(header, Hex.slice(message, 0, header.length))) {
            throw new IllegalArgumentException("message does not carry the reserved header");
        }
        boolean unlock = header[1] == Sop.UNLOCK, move = header[1] == Sop.HANDOVER_REQUEST;
        if (unlock && message.length != Sop.HEADER_LEN + Sop.SALT_LEN + 1 + Sop.TAG_LEN) {
            throw new IllegalArgumentException("not a PIN unlock message");
        }
        if (move && (message.length < Sop.HANDOVER_REQUEST_MIN || message.length > Sop.HANDOVER_REQUEST_MAX)) {
            throw new IllegalArgumentException("not a question about a move");
        }
        if (!unlock && !move) checkSize(senderId, message.length);
        tickets.remove(ticketId);
        Slot slot = t.slot();
        Sim sim = sims.get(slot.simId);
        send(sim, message);
        log(unlock ? "unlock.sent" : move ? "handover.requested" : "otp.forwarded", sim.msisdn(), slot.serviceId);
        if (unlock) {
            // One PIN guards every bank on the SIM: the others hear that it was reset and can limit payments for a while.
            for (Slot other : sim.slots().values()) {
                if (other.senderId.equals(senderId) || (other.state != SlotState.ACTIVE && other.state != SlotState.COOLING)) continue;
                notify(other.senderId, new Event("sim.pin_reset", sim.msisdn(), other.serviceId, other.keyVersion, sim.simId().clone(),
                        null, null, null, 0, other.accountRef, null, now() + COOLING_OFF_S, null));
            }
        }
    }

    /** Exactly one of the two lengths a code message can have. */
    private void checkSize(String senderId, int length) {
        if (length == Sop.OTP_LEN_BUILT_IN) return;
        if (length == Sop.OTP_LEN_BANK_WORDING && wordingMode(senderId) == WordingMode.BANK_WORDING) return;
        throw new IllegalArgumentException("code message has the wrong length for this bank's wording setting (" + length + " bytes)");
    }

    /** Remove a bank from the SIM. tag: the bank's own word for it, SotpCrypto.noticeTag for REVOKE_SLOT. */
    @Override
    public synchronized void revoke(String senderId, String msisdn, long serviceId, byte[] tag) {
        authorise(senderId, serviceId);
        if (tag == null || tag.length != Sop.TAG_LEN) throw new IllegalArgumentException("notice tag expected");
        Slot slot = activeSlot(msisdn, serviceId);
        sendNotice(slot, Sop.REVOKE_SLOT, Sop.REVOKE_SLOT, tag);
        slot.state = SlotState.REVOKED;
        accountBindings.remove(binding(slot));
        log("slot.revoked", msisdn, serviceId);
    }

    /**
     * Plain SMS from a bank to its customer (a receipt, never a code). The sender name is the bank's own catalog name,
     * so one bank cannot write as another.
     */
    @Override
    public void sendInboxText(String senderId, String msisdn, String text) {
        Sender s = senders.get(senderId);
        if (s == null) throw new IllegalArgumentException("unknown sender");
        sms.sendText(smsName(s.name(), s.id()), msisdn, text);
    }

    /** The sender name a phone shows: letters and digits of the bank's name, at most 11. */
    private static String smsName(String name, String id) {
        String from = name.replaceAll("[^A-Za-z0-9]", "").toUpperCase(java.util.Locale.ROOT);
        if (from.isEmpty()) from = id.toUpperCase(java.util.Locale.ROOT);
        return from.length() > 11 ? from.substring(0, 11) : from;
    }

    /** True if this bank may ask about this service: which SIMs use it is that bank's customers' business only. */
    @Override
    public synchronized boolean ownsService(String senderId, long serviceId) {
        return senderId.equals(serviceOwner.get(serviceId));
    }

    /** State of the bank's slot on the number's current SIM, or null. */
    @Override
    public SlotState slotState(String msisdn, long serviceId) {
        String k = current.get(msisdn);
        return k == null ? null : slotState(sims.get(k).simId(), serviceId);
    }

    /** State of the bank's slot on a given SIM, or null. Cooling-off that has run out reads as ACTIVE. */
    @Override
    public SlotState slotState(byte[] simId, long serviceId) {
        Sim sim = sims.get(Hex.encode(simId));
        Slot s = sim == null ? null : findSlot(sim, serviceId);
        if (s == null) return null;
        // Read-only: report a finished cooling-off as ACTIVE without changing the slot (safe for replicated reads).
        return s.state == SlotState.COOLING && now() >= s.coolingUntil ? SlotState.ACTIVE : s.state;
    }

    @Override
    public List<String> audit() {
        synchronized (audit) {
            return new ArrayList<>(audit);
        }
    }

    // ------------------------------------------------------------------ MO
    /** Anyone who can send an SMS to the short code reaches this: check everything, keep little, and not for long. */
    private synchronized void onMoSegment(String msisdn, Tpdu.Segment seg) {
        if (!current.containsKey(msisdn)) return;
        byte[] payload = seg.payload();
        int[] c = concat(seg.udh());
        if (c == null) {
            if (seg.udh().length != 0 || payload.length == 0) return;
            if (payload[0] == Sop.VERSION) onMo(msisdn, payload);
            else onKeyword(msisdn, payload);
            return;
        }
        int total = c[1], seq = c[2];
        if (total < 2 || total > MAX_MO_PARTS || seq < 1 || seq > total || payload.length == 0 || payload.length > Tpdu.MAX_UD) return;
        long now = now();
        Map<Integer, Partial> m = moParts.computeIfAbsent(msisdn, k -> new LinkedHashMap<>());
        m.values().removeIf(p -> now - p.at() > MO_PART_TTL_S);
        int key = c[0] << 8 | total;                                // a wrong total cannot disturb the real message
        Partial p = m.get(key);
        if (p == null) {
            if (m.size() >= MAX_PARTIALS_PER_NUMBER) m.remove(m.keySet().iterator().next());
            p = new Partial(new byte[total][], now);
            m.put(key, p);
        }
        p.parts()[seq - 1] = payload;
        for (byte[] part : p.parts()) if (part == null) return;
        m.remove(key);
        if (m.isEmpty()) moParts.remove(msisdn);
        onMo(msisdn, Hex.concat(p.parts()));
    }

    private static final int MAX_MO_PARTS = 9;

    /** {ref, total, seq} of an 8-bit concatenation element, or null if there is none or the header is malformed. */
    private static int[] concat(byte[] udh) {
        for (int i = 0; i + 1 < udh.length; i += 2 + (udh[i + 1] & 0xFF)) {
            if (udh[i] == 0) return udh[i + 1] == 3 && i + 4 < udh.length ? new int[] {udh[i + 2] & 0xFF, udh[i + 3] & 0xFF, udh[i + 4] & 0xFF} : null;
        }
        return null;
    }

    /**
     * An MO from a number comes from the phone the operator serves it with now: from its SIM, or from any program on that phone. Only
     * the bank can tell which (its tag), so nothing here is decided on the word of an MO, and repeats are told apart by the tag.
     */
    private synchronized void onMo(String msisdn, byte[] m) {
        String k = current.get(msisdn);
        if (k == null) return;
        Sim sim = sims.get(k);
        if (m.length == Sop.REGISTER_REQUEST_LEN && m[1] == Sop.REGISTER_REQUEST) {               // route R5
            int name = Hex.readU16(m, 2);
            for (Sender s : senders.values()) if (s.nameIdx() == name && m[4] == Sop.CH_SIM_MENU) requestSetup(sim, s, Sop.CH_SIM_MENU);
            return;
        }
        if (m.length < Sop.HEADER_LEN) return;
        Sop.Header h;
        try {
            h = Sop.Header.decode(m);
        } catch (IllegalArgumentException e) {
            return;
        }
        Slot slot = sim.slots().get(h.slot());
        if (slot == null) return;
        if (h.type() == Sop.SLOT_PROOF) {
            if (m.length == Sop.SLOT_PROOF_LEN && h.counter() == slot.activateCounter
                    && (slot.state == SlotState.WAITING_PROOF || slot.nextVersion != 0)) onSlotProof(sim, slot, m);
        } else if (h.type() == Sop.FRAUD_REPORT && m.length == Sop.FRAUD_REPORT_LEN && slot.keyHash != null) {
            long tag = java.nio.ByteBuffer.wrap(m, 16, 8).getLong();
            if (h.counter() > slot.counter || slot.reported.contains(tag)) return;           // of no code, or the same report again
            if (now() - slot.reportsSince >= REPORT_PERIOD_S) {
                slot.reportsSince = now();
                slot.reports = 0;
            }
            if (++slot.reports > MAX_REPORTS) return;
            slot.reported.add(tag);
            if (slot.reported.size() > 16) slot.reported.remove(0);
            log("fraud.reported", msisdn, slot.serviceId);
            notify(slot.senderId, new Event("fraud.reported", msisdn, slot.serviceId, slot.keyVersion, sim.simId().clone(),
                    null, Hex.slice(m, 0, 16), Hex.slice(m, 16, 48), Hex.readU32(m, 12), slot.accountRef, null, 0, null));
        } else if (h.type() == Sop.HANDOVER_RESPONSE && m.length == Sop.HANDOVER_RESPONSE_LEN && slot.keyHash != null) {
            onHandoverResponse(slot, h.counter(), m[11] & 0xFF, Hex.slice(m, 12, 44));
        }
    }

    /** Route R6: "SECUREOTP DEMOBANK" (or "REG DEMOBANK"), an ordinary SMS to the short code. */
    private void onKeyword(String msisdn, byte[] payload) {
        boolean ucs2 = payload.length % 2 == 0 && payload[0] == 0;
        String[] words = new String(payload, ucs2 ? java.nio.charset.StandardCharsets.UTF_16BE : java.nio.charset.StandardCharsets.ISO_8859_1)
                .strip().toUpperCase(java.util.Locale.ROOT).split("\\s+", 2);
        if (words.length != 2 || !(words[0].equals("SECUREOTP") || words[0].equals("REG"))) return;
        String wanted = keyword(words[1]);
        for (Sender s : senders.values()) {
            if (!wanted.isEmpty() && keyword(s.name()).equals(wanted)) {
                requestSetup(sims.get(current.get(msisdn)), s, Sop.CH_SMS_KEYWORD);
                return;
            }
        }
    }

    private static String keyword(String name) {
        return name.toUpperCase(java.util.Locale.ROOT).replaceAll("[^\\p{L}\\p{M}\\p{N}]", "");
    }

    /**
     * The customer asks a bank to turn SecureOTP on. Anyone can send such a request, so it proves nothing and changes nothing: the
     * bank turns to the customer it has on file for this number, in its own way. A few in an hour are passed on, no more.
     */
    private void requestSetup(Sim sim, Sender s, int channel) {
        long now = now();
        List<Long> asked = requests.computeIfAbsent(sim.msisdn(), k -> new ArrayList<>());
        asked.removeIf(t -> now - t >= REQUEST_PERIOD_S);
        if (asked.size() >= MAX_REQUESTS) return;
        asked.add(now);
        long sid = serviceOwner.entrySet().stream().filter(e -> e.getValue().equals(s.id())).mapToLong(Map.Entry::getKey).min().orElse(0);
        log("registration.requested", sim.msisdn(), sid);
        notify(s.id(), new Event("registration.requested", sim.msisdn(), sid, 0, sim.simId().clone(), null, null, null, channel, null, null, 0, null));
    }

    private void onSlotProof(Sim sim, Slot slot, byte[] m) {
        handovers.removeIf(h -> h.old == slot || h.neu == slot);
        slot.previous = null;
        if (slot.nextVersion != 0) {                                    // both sides keep the old key until the bank has decided
            slot.previous = new Previous(slot.keyVersion, slot.accountRef, slot.keyHash, slot.confirmTag, slot.state, slot.replaces, slot.coolingUntil);
            slot.keyVersion = slot.nextVersion;
            slot.accountRef = slot.nextAccountRef;
            slot.nextVersion = 0;
            slot.nextAccountRef = null;
        }
        byte[] ct = Hex.slice(m, 11, 11 + SotpCrypto.KEM_CT_LEN);
        slot.keyHash = SotpCrypto.slotKeyHash(ct);
        slot.confirmTag = null;
        slot.reported.clear();
        slot.state = SlotState.AWAITING_BANK;
        String previous = accountBindings.get(binding(slot));
        slot.replaces = previous != null && !previous.equals(sim.key()) ? previous : null;
        log("slot.proof_received", sim.msisdn(), slot.serviceId);
        // The bank opens the ciphertext, checks the setup code and decides; the SIM says "ready" only after confirmSlot.
        notify(slot.senderId, new Event("slot.activated", sim.msisdn(), slot.serviceId, slot.keyVersion, sim.simId().clone(),
                ct, null, Hex.slice(m, 11 + SotpCrypto.KEM_CT_LEN, m.length), 0, slot.accountRef,
                slot.replaces == null ? null : Hex.decode(slot.replaces), 0, null));
    }

    // ------------------------------------------------------------------ HANDOVER (move a bank to another SIM)
    /**
     * The old SIM answered. Only the bank can check the answer (it carries a tag under the key the bank shares with
     * that SIM), so nothing changes here until the bank confirms the move or stops it. The new SIM gets no code before that.
     */
    private void onHandoverResponse(Slot old, long counter, int decision, byte[] bankTag) {
        Handover h = null;
        for (Handover x : handovers) if (x.old == old && x.counter == counter) h = x;
        if (h == null || h.neu.state != SlotState.PENDING_HANDOVER || (decision != Sop.DECISION_APPROVE && decision != Sop.DECISION_NOT_ME)) return;
        long tag = java.nio.ByteBuffer.wrap(bankTag).getLong();
        if (h.answers.contains(tag) || h.answers.size() >= MAX_ANSWERS) return;
        h.answers.add(tag);
        Sim oldSim = sims.get(old.simId), newSim = sims.get(h.neu.simId);
        Slot neu = h.neu;
        HandoverProof proof = new HandoverProof(oldSim.simId().clone(), old.keyVersion, counter, decision,
                bankTag, newSim.simId().clone(), neu.keyHash.clone());
        boolean approved = decision == Sop.DECISION_APPROVE;
        log(approved ? "handover.approved" : "handover.not_me", newSim.msisdn(), old.serviceId);
        notify(neu.senderId, new Event(approved ? "account.handover_approved" : "fraud.endpoint_change_rejected", newSim.msisdn(),
                neu.serviceId, neu.keyVersion, newSim.simId().clone(), null, null, null, 0, neu.accountRef, oldSim.simId().clone(), 0, proof));
    }

    // ------------------------------------------------------------------ internals
    private void sendStatus(Slot slot, int status, byte[] tag) {
        sendNotice(slot, Sop.SLOT_STATUS, status, tag);
    }

    /** Passes on the bank's word about a setup. The SIM checks the bank's tag; without it the message does nothing. */
    private void sendNotice(Slot slot, int type, int status, byte[] tag) {
        Sop.Header h;
        synchronized (slot) {
            h = new Sop.Header(type, slot.index, ++slot.counter, now());
        }
        send(sims.get(slot.simId), Sop.plain(h, Sop.statusBody(status, tag)));
    }

    /** Sends to a SIM only while the operator still serves its number with it: never to the SIM that replaced it. */
    private void send(Sim sim, byte[] sop) {
        if (!reachable(sim)) {
            log("send.skipped_unreachable", sim.msisdn(), 0);
            return;
        }
        byte[] cp = Ota.commandPacket(Ota.SECUREOTP_TAR, otaCounter.getAndIncrement(), sop);
        sms.sendDataDownload(shortCode, sim.msisdn(), Tpdu.commandPacketSegments(cp));
    }

    private boolean reachable(Sim sim) {
        return sim != null && sim.key().equals(current.get(sim.msisdn()));
    }

    /** The bank's usable slot for this number: on the number's current SIM, ACTIVE or in cooling-off. */
    private Slot activeSlot(String msisdn, long serviceId) {
        Slot s = findSlot(currentSimOf(msisdn), serviceId);
        if (s == null) throw new IllegalArgumentException("service not set up on this number");
        expireCooling(s);
        if (s.state != SlotState.ACTIVE && s.state != SlotState.COOLING) throw new IllegalStateException("service not active on this number");
        return s;
    }

    private void expireCooling(Slot s) {
        if (s.state == SlotState.COOLING && now() >= s.coolingUntil) {
            s.state = SlotState.ACTIVE;
            s.coolingUntil = 0;
        }
    }

    private long now() {
        return clock.millis() / 1000;
    }

    private Sim currentSimOf(String msisdn) {
        String k = current.get(msisdn);
        if (k == null) throw new IllegalArgumentException("number not provisioned for SecureOTP");
        return sims.get(k);
    }

    private Sim simById(byte[] simId) {
        Sim s = sims.get(Hex.encode(simId));
        if (s == null) throw new IllegalArgumentException("unknown SIM");
        return s;
    }

    private static Slot findSlot(Sim sim, long serviceId) {
        if (sim == null) return null;
        for (Slot s : sim.slots().values()) if (s.serviceId == serviceId) return s;
        return null;
    }

    private static String binding(Slot s) {
        return s.serviceId + "/" + s.accountRef;
    }

    private static String verifiedKey(Slot s) {
        return binding(s) + "@" + s.simId;
    }

    /** Forgets reservations nobody used. */
    private void expire() {
        long now = now();
        registrations.values().removeIf(r -> now - r.at() > REGISTRATION_TTL_S);
        tickets.values().removeIf(t -> now - t.at() > TICKET_TTL_S);
        requests.values().removeIf(l -> l.stream().allMatch(t -> now - t >= REQUEST_PERIOD_S));
    }

    private void authorise(String senderId, long serviceId) {
        if (!senderId.equals(serviceOwner.get(serviceId))) throw new SecurityException("service does not belong to sender");
    }

    private void notify(String senderId, Event e) {
        senders.get(senderId).webhook().onEvent(e);
    }

    private void log(String event, String msisdn, long serviceId) {
        synchronized (audit) {
            if (audit.size() >= MAX_AUDIT) audit.removeFirst();
            audit.addLast(event + " " + msisdn + " " + serviceId);
        }
    }

    // ------------------------------------------------------------------ whole-state snapshot (high-availability cluster)

    /**
     * Writes the platform's whole state (banks, catalog, SIMs and slots, registrations, tickets, moves in progress,
     * partial MO messages, counters, audit). With {@link #readState} it lets a replicated platform take snapshots and
     * compact its log. Holds no secret of a SIM or a bank.
     */
    public synchronized void writeState(java.io.DataOutputStream out) throws java.io.IOException {
        out.writeInt(STATE_VERSION);
        out.writeInt(senders.size());
        for (Sender sd : senders.values()) {
            str(out, sd.id());
            str(out, sd.name());
            bytes(out, sd.keys());
            bytes(out, sd.entrySig());
            out.writeInt(sd.nameIdx());
            WordingMode w = wordingModes.get(sd.id());
            str(out, w == null ? null : w.name());
        }
        out.writeInt(serviceOwner.size());
        for (Map.Entry<Long, String> e : serviceOwner.entrySet()) {
            out.writeLong(e.getKey());
            str(out, e.getValue());
        }
        bytes(out, catalog);
        bytes(out, catalogSig);
        out.writeInt(sims.size());
        for (Sim sim : sims.values()) {
            str(out, sim.msisdn());
            bytes(out, sim.simId());
            out.writeInt(sim.slots().size());
            for (Slot sl : sim.slots().values()) {
                out.writeInt(sl.index);
                out.writeLong(sl.serviceId);
                str(out, sl.senderId);
                str(out, sl.accountRef);
                out.writeInt(sl.keyVersion);
                out.writeLong(sl.counter);
                bytes(out, sl.keyHash);
                bytes(out, sl.confirmTag);
                out.writeLong(sl.activateCounter);
                out.writeInt(sl.nextVersion);
                str(out, sl.nextAccountRef);
                out.writeInt(sl.reported.size());
                for (long c : sl.reported) out.writeLong(c);
                out.writeLong(sl.reportsSince);
                out.writeInt(sl.reports);
                Previous pr = sl.previous;
                out.writeBoolean(pr != null);
                if (pr != null) {
                    out.writeInt(pr.keyVersion());
                    str(out, pr.accountRef());
                    bytes(out, pr.keyHash());
                    bytes(out, pr.confirmTag());
                    out.writeByte(pr.state().ordinal());
                    str(out, pr.replaces());
                    out.writeLong(pr.coolingUntil());
                }
                out.writeByte(sl.state.ordinal());
                str(out, sl.replaces);
                out.writeLong(sl.coolingUntil);
                out.writeLong(sl.activatedAt);
            }
        }
        strMap(out, current);
        strMap(out, accountBindings);
        out.writeInt(swappedAt.size());
        for (Map.Entry<String, Long> e : swappedAt.entrySet()) {
            str(out, e.getKey());
            out.writeLong(e.getValue());
        }
        out.writeInt(verified.size());
        for (String v : verified) str(out, v);
        out.writeInt(requests.size());
        for (Map.Entry<String, List<Long>> e : requests.entrySet()) {
            str(out, e.getKey());
            out.writeInt(e.getValue().size());
            for (long t : e.getValue()) out.writeLong(t);
        }
        out.writeInt(handovers.size());
        for (Handover h : handovers) {
            str(out, h.old.simId);
            out.writeInt(h.old.index);
            str(out, h.neu.simId);
            out.writeInt(h.neu.index);
            out.writeLong(h.counter);
            out.writeInt(h.answers.size());
            for (long t : h.answers) out.writeLong(t);
        }
        out.writeInt(registrations.size());
        for (Registration r : registrations.values()) {
            out.writeLong(r.id());
            str(out, r.senderId());
            str(out, r.simId());
            out.writeLong(r.serviceId());
            out.writeInt(r.slot());
            out.writeInt(r.keyVersion());
            str(out, r.accountRef());
            out.writeLong(r.at());
        }
        out.writeInt(tickets.size());
        for (Map.Entry<Long, Reserved> e : tickets.entrySet()) {
            Slot sl = e.getValue().slot();
            out.writeLong(e.getKey());
            str(out, sl.simId);
            out.writeInt(sl.index);
            bytes(out, e.getValue().header());
            out.writeLong(e.getValue().at());
        }
        out.writeInt(moParts.size());
        for (Map.Entry<String, Map<Integer, Partial>> e : moParts.entrySet()) {
            str(out, e.getKey());
            out.writeInt(e.getValue().size());
            for (Map.Entry<Integer, Partial> m : e.getValue().entrySet()) {
                out.writeInt(m.getKey());
                out.writeLong(m.getValue().at());
                out.writeInt(m.getValue().parts().length);
                for (byte[] part : m.getValue().parts()) bytes(out, part);
            }
        }
        out.writeLong(ids.get());
        out.writeLong(otaCounter.get());
        List<String> lines = audit();
        out.writeInt(lines.size());
        for (String a : lines) str(out, a);
    }

    /**
     * Replaces the whole state with one written by {@link #writeState}. Bank webhooks are not part of the state:
     * the caller supplies them by bank id.
     */
    public synchronized void readState(java.io.DataInputStream in, java.util.function.Function<String, Webhook> webhooks)
            throws java.io.IOException {
        int version = in.readInt();
        if (version != STATE_VERSION) throw new java.io.IOException("unsupported platform state version " + version);
        senders.clear();
        wordingModes.clear();
        serviceOwner.clear();
        sims.clear();
        current.clear();
        accountBindings.clear();
        handovers.clear();
        registrations.clear();
        tickets.clear();
        moParts.clear();
        swappedAt.clear();
        verified.clear();
        requests.clear();
        int n = in.readInt();
        for (int i = 0; i < n; i++) {
            String id = str(in), name = str(in);
            byte[] pub = bytes(in), entrySig = bytes(in);
            int idx = in.readInt();
            String w = str(in);
            senders.put(id, new Sender(id, name, pub, entrySig, idx, webhooks.apply(id)));
            if (w != null) wordingModes.put(id, WordingMode.valueOf(w));
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            long service = in.readLong();
            Sender owner = senders.get(str(in));
            serviceOwner.put(service, owner.id());
        }
        catalog = bytes(in);
        catalogSig = bytes(in);
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            String msisdn = str(in);
            byte[] simId = bytes(in);
            Sim sim = new Sim(msisdn, simId, new ConcurrentHashMap<>());
            int slots = in.readInt();
            for (int j = 0; j < slots; j++) {
                int index = in.readInt();
                long sid = in.readLong();
                String sender = str(in), account = str(in);
                int ver = in.readInt();
                Slot sl = new Slot(sim.key(), index, sid, ver, sender, account);
                sl.counter = in.readLong();
                sl.keyHash = bytes(in);
                sl.confirmTag = bytes(in);
                sl.activateCounter = in.readLong();
                sl.nextVersion = in.readInt();
                sl.nextAccountRef = str(in);
                for (int c = in.readInt(); c > 0; c--) sl.reported.add(in.readLong());
                sl.reportsSince = in.readLong();
                sl.reports = in.readInt();
                if (in.readBoolean()) {
                    sl.previous = new Previous(in.readInt(), str(in), bytes(in), bytes(in), SlotState.values()[in.readUnsignedByte()], str(in), in.readLong());
                }
                sl.state = SlotState.values()[in.readUnsignedByte()];
                sl.replaces = str(in);
                sl.coolingUntil = in.readLong();
                sl.activatedAt = in.readLong();
                sim.slots().put(index, sl);
            }
            sims.put(sim.key(), sim);
        }
        strMapInto(in, current);
        strMapInto(in, accountBindings);
        n = in.readInt();
        for (int i = 0; i < n; i++) swappedAt.put(str(in), in.readLong());
        n = in.readInt();
        for (int i = 0; i < n; i++) verified.add(str(in));
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            List<Long> at = new ArrayList<>();
            requests.put(str(in), at);
            for (int c = in.readInt(); c > 0; c--) at.add(in.readLong());
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            Slot old = sims.get(str(in)).slots().get(in.readInt());
            Slot neu = sims.get(str(in)).slots().get(in.readInt());
            Handover h = new Handover(old, neu, in.readLong());
            for (int c = in.readInt(); c > 0; c--) h.answers.add(in.readLong());
            handovers.add(h);
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            Registration r = new Registration(in.readLong(), str(in), str(in), in.readLong(), in.readInt(), in.readInt(), str(in), in.readLong());
            registrations.put(r.id(), r);
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            long id = in.readLong();
            Slot sl = sims.get(str(in)).slots().get(in.readInt());
            tickets.put(id, new Reserved(sl, bytes(in), in.readLong()));
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            String msisdn = str(in);
            Map<Integer, Partial> m = new LinkedHashMap<>();
            int refs = in.readInt();
            for (int j = 0; j < refs; j++) {
                int ref = in.readInt();
                long at = in.readLong();
                byte[][] parts = new byte[in.readInt()][];
                for (int k = 0; k < parts.length; k++) parts[k] = bytes(in);
                m.put(ref, new Partial(parts, at));
            }
            moParts.put(msisdn, m);
        }
        ids.set(in.readLong());
        otaCounter.set(in.readLong());
        n = in.readInt();
        List<String> a = new ArrayList<>(n);
        for (int i = 0; i < n; i++) a.add(str(in));
        synchronized (audit) {
            audit.clear();
            audit.addAll(a);
        }
    }

    private static final int STATE_VERSION = 5;

    private static void str(java.io.DataOutputStream out, String s) throws java.io.IOException {
        bytes(out, s == null ? null : s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static String str(java.io.DataInputStream in) throws java.io.IOException {
        byte[] b = bytes(in);
        return b == null ? null : new String(b, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static void bytes(java.io.DataOutputStream out, byte[] b) throws java.io.IOException {
        if (b == null) {
            out.writeInt(-1);
            return;
        }
        out.writeInt(b.length);
        out.write(b);
    }

    private static byte[] bytes(java.io.DataInputStream in) throws java.io.IOException {
        int n = in.readInt();
        if (n == -1) return null;
        if (n < 0 || n > (64 << 20)) throw new java.io.IOException("bad length " + n);
        byte[] b = new byte[n];
        in.readFully(b);
        return b;
    }

    private static void strMap(java.io.DataOutputStream out, Map<String, String> m) throws java.io.IOException {
        out.writeInt(m.size());
        for (Map.Entry<String, String> e : m.entrySet()) {
            str(out, e.getKey());
            str(out, e.getValue());
        }
    }

    private static void strMapInto(java.io.DataInputStream in, Map<String, String> m) throws java.io.IOException {
        int n = in.readInt();
        for (int i = 0; i < n; i++) m.put(str(in), str(in));
    }
}
