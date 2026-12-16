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
 * The SecureOTP platform (KGES in the design documents), protocol 2.0, SIM only.
 *
 * What it does: keeps the signed catalog of banks, a directory of SIMs and their slots (public keys only),
 * sends ACTIVATE_SLOT for a bank, relays the SIM's SLOT_PROOF to the bank (it cannot check it: that needs the
 * setup code and the bank's private key), seals OTPs to a slot's public receiving key (simple mode) or forwards
 * OTPs the bank sealed itself (end-to-end mode), and relays signed reports.
 *
 * Moving a bank to another SIM (PROTOCOL section 6, ported from reference-python/secureotp/kges.py):
 *   The bank registers the same account on the new SIM. Once the bank accepts the new SIM's setup proof:
 *   - the old SIM still answers (a second SIM, a new number): the old SIM is asked to approve (HANDOVER_REQUEST);
 *     the old key's signed answer moves the bank, or blocks the new SIM if the customer says "not me";
 *   - the old SIM is gone (SIM swap on the same number): the new SIM works, but in cooling-off for 48 hours and the
 *     bank is told (account.endpoint_changed) so it can limit payments;
 *   - the bank can always confirm a move itself after its own in-person check (confirmEndpointChange).
 *
 * What it never has: a setup code, a PIN, an OTP in end-to-end mode, or any key that opens a sealed message.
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

    /** Everything a bank needs to check the OLD SIM's handover answer with the old key itself. */
    public record HandoverProof(byte[] oldSimId, int keyVersion, long counter, byte[] requestBody, int decision,
                                byte[] signature, byte[] newSimId, byte[] newSignPub) {}

    /**
     * @param type     slot.activated | fraud.reported | account.endpoint_change_requested | account.endpoint_changed |
     *                 account.handover_approved | fraud.endpoint_change_rejected
     * @param simId    the SIM the event is about (the new SIM for a move)
     * @param tag      setup proof tag (slot.activated) for the bank to check
     * @param replaces slot.activated: the SIM this account was on before, or null for a first setup
     * @param slotKey  slot.activated: the slot's share of the SIM's pre-shared key (hybrid 2.1). The bank needs it
     *                 to check the setup proof and to seal codes. Production: only over the PQ-TLS bank link.
     */
    public record Event(String type, String msisdn, long serviceId, int keyVersion, byte[] simId,
                        byte[] signPub, byte[] boxPub, byte[] tag, long reference,
                        String accountRef, byte[] replaces, long coolingUntil, HandoverProof handover, byte[] slotKey) {
        Event(String type, String msisdn, long serviceId, int keyVersion, byte[] simId, String accountRef) {
            this(type, msisdn, serviceId, keyVersion, simId, null, null, null, 0, accountRef, null, 0, null, null);
        }
    }

    /**
     * How a bank's codes are worded on the SIM, chosen per bank.
     * BUILT_IN (recommended default): the SIM's own approved wording; one SMS per code.
     * BANK_WORDING: the bank's own wording, up to 160 characters, signed by the bank, in each code (up to 3 SMS).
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
        byte[] signPub;
        byte[] boxPub;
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

        public byte[] boxPub() {
            return boxPub == null ? null : boxPub.clone();
        }
    }

    private record Sender(String id, String name, byte[] instPub, int nameIdx, Webhook webhook) {}

    private final Map<String, WordingMode> wordingModes = new ConcurrentHashMap<>();

    /** A SIM (endpoint). Only the operator's current SIM for a number is reachable. */
    private record Sim(String msisdn, byte[] simId, Map<Integer, Slot> slots) {
        String key() {
            return Hex.encode(simId);
        }
    }

    private record Registration(long id, String senderId, String simId, long serviceId, int slot, int keyVersion,
                                String accountRef) {}

    private static final class Handover {
        final Slot old, neu;
        final long counter;
        final byte[] body;
        String result = "pending";

        Handover(Slot old, Slot neu, long counter, byte[] body) {
            this.old = old;
            this.neu = neu;
            this.counter = counter;
            this.body = body;
        }
    }

    /** A reserved OTP_DELIVER header for end-to-end mode: the bank seals to boxPub with exactly this header. */
    public record Ticket(long id, byte[] header, byte[] boxPub) {}

    private final Hsm hsm;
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
    private final Map<Long, Object[]> tickets = new ConcurrentHashMap<>();
    private final Map<String, Map<Integer, byte[][]>> moParts = new ConcurrentHashMap<>();
    private final AtomicLong ids = new AtomicLong(1);
    private final AtomicLong otaCounter = new AtomicLong(1);
    private final List<String> audit = new CopyOnWriteArrayList<>();
    private byte[] catalog;
    private byte[] catalogSig;

    public Platform(Hsm hsm, SmsGateway sms, Clock clock, String shortCode) {
        this.hsm = hsm;
        this.sms = sms;
        this.clock = clock;
        this.shortCode = shortCode;
        sms.onMo(this::onMoSegment);
    }

    // ------------------------------------------------------------------ banks and catalog
    @Override
    public synchronized void registerSender(String senderId, String displayName, byte[] institutionPub,
                                            List<Long> serviceIds, Webhook webhook) {
        if (catalog != null) throw new IllegalStateException("catalog already issued; add banks before personalising SIMs");
        senders.put(senderId, new Sender(senderId, displayName, institutionPub, senders.size(), webhook));
        for (long s : serviceIds) serviceOwner.put(s, senderId);
    }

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

    /** The catalog the applet is personalised with, and the root signature over it. */
    @Override
    public synchronized byte[][] signedCatalog() {
        if (catalog == null) {
            List<Sop.CatalogEntry> entries = new ArrayList<>();
            for (Sender s : senders.values()) entries.add(new Sop.CatalogEntry(s.name(), SotpCrypto.h16(s.instPub())));
            catalog = Sop.encodeCatalog(entries);
            catalogSig = hsm.signWithRoot(Sop.catalogSigningMessage(catalog));
        }
        return new byte[][] {catalog.clone(), catalogSig.clone()};
    }

    @Override
    public byte[] rootPublicKey() {
        return hsm.rootPublicKey();
    }

    /**
     * The operator tells the platform which SIM serves a number (personalisation record). A new SIM for a number
     * that already had one is a SIM swap: the old SIM can no longer be reached, exactly as the operator disables it.
     */
    @Override
    public void provisionSim(String msisdn, byte[] simId) {
        String k = Hex.encode(simId);
        Sim sim = sims.computeIfAbsent(k, x -> new Sim(msisdn, simId.clone(), new ConcurrentHashMap<>()));
        if (!sim.msisdn().equals(msisdn)) throw new IllegalArgumentException("SIM already serves another number");
        String before = current.put(msisdn, k);
        if (before != null && !before.equals(k)) log("sim.swapped", msisdn, 0);
    }

    /**
     * LAB: the SIM's pre-shared key for personalisation. Production: the HSM exports it wrapped for the
     * personalisation bureau (or loads it over SCP03); it never exists in clear outside an HSM or the SIM.
     */
    @Override
    public byte[] personalisationPsk(byte[] simId) {
        return hsm.simPsk(simId);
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
    public long startRegistration(String senderId, String msisdn, long serviceId, String accountRef) {
        authorise(senderId, serviceId);
        Sim sim = currentSimOf(msisdn);
        Slot existing = findSlot(sim, serviceId);
        int index;
        int ver = 1;
        if (existing != null) {
            index = existing.index;
            ver = existing.keyVersion + (existing.signPub != null ? 1 : 0);   // rotation = fresh setup, fresh keys
        } else {
            index = 0;
            while (sim.slots().containsKey(index)) index++;
            if (index > 255) throw new IllegalStateException("SIM full");
        }
        long id = ids.getAndIncrement();
        registrations.put(id, new Registration(id, senderId, sim.key(), serviceId, index, ver, accountRef));
        log("registration.started", msisdn, serviceId);
        return id;
    }

    /** The exact bytes the bank must sign (its HSM): "SOTP-ACTIVATE-2" || sim_id || sid || ver || name_idx || slot || hint || policy. */
    @Override
    public byte[] activationToSign(long regId, String hint, int policy) {
        Registration r = registrations.get(regId);
        if (r == null) throw new IllegalArgumentException("unknown registration");
        return activationToSignFor(r, hint, policy);
    }

    /** The SIM a registration is for (the bank records which SIM it signed an activation for). */
    @Override
    public byte[] registrationSim(long regId) {
        Registration r = registrations.get(regId);
        if (r == null) throw new IllegalArgumentException("unknown registration");
        return sims.get(r.simId()).simId().clone();
    }

    /** The bank sends its signature. The platform never sees the setup code. Sends ACTIVATE_SLOT. */
    @Override
    public void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy) {
        Registration r = registrations.remove(regId);
        if (r == null || !r.senderId().equals(senderId)) throw new IllegalArgumentException("unknown registration");
        Sender s = senders.get(senderId);
        if (!SotpCrypto.verify(s.instPub(), activationToSignFor(r, hint, policy), signature)) {
            throw new IllegalArgumentException("bad institution signature");
        }
        Sim sim = sims.get(r.simId());
        Slot slot = sim.slots().computeIfAbsent(r.slot(),
                k -> new Slot(r.simId(), r.slot(), r.serviceId(), r.keyVersion(), senderId, r.accountRef()));
        synchronized (slot) {
            slot.keyVersion = r.keyVersion();
            slot.accountRef = r.accountRef();
            slot.state = SlotState.WAITING_PROOF;
            slot.signPub = null;
            slot.boxPub = null;
            slot.replaces = null;
            long ctr = ++slot.counter;
            Sop.Header h = new Sop.Header(Sop.ACTIVATE_SLOT, r.slot(), ctr, now(), r.serviceId(), r.keyVersion());
            send(sim, Sop.withMac(slotPsk(slot), sim.simId(), Sop.plain(h, Sop.activateBody(s.nameIdx(), s.instPub(), signature, hint, policy))));
        }
        log("activate.sent", sim.msisdn(), r.serviceId());
    }

    private byte[] activationToSignFor(Registration r, String hint, int policy) {
        return Sop.activationSigningMessage(sims.get(r.simId()).simId(), r.serviceId(), r.keyVersion(),
                senders.get(r.senderId()).nameIdx(), r.slot(), hint, policy);
    }

    /** confirmSlot for the setup waiting on the number's current SIM. */
    @Override
    public SlotState confirmSlot(String senderId, String msisdn, long serviceId) {
        return confirmSlot(senderId, currentSimOf(msisdn).simId(), serviceId);
    }

    /**
     * The bank checked the setup proof and accepts the SIM. First setup: ready. Same account on another SIM: the
     * old SIM approves the move if it still answers (PENDING_HANDOVER), otherwise cooling-off (COOLING).
     */
    @Override
    public synchronized SlotState confirmSlot(String senderId, byte[] simId, long serviceId) {
        authorise(senderId, serviceId);
        Sim sim = simById(simId);
        Slot slot = findSlot(sim, serviceId);
        if (slot == null || slot.state != SlotState.AWAITING_BANK) throw new IllegalStateException("no setup waiting for the bank on this SIM");
        slot.activatedAt = now();
        Slot old = slot.replaces == null ? null : findSlot(sims.get(slot.replaces), serviceId);
        if (old == null || (old.state != SlotState.ACTIVE && old.state != SlotState.COOLING)) {
            slot.state = SlotState.ACTIVE;
            accountBindings.put(binding(slot), sim.key());
            sendStatus(slot, Sop.ST_READY);
        } else if (reachable(sims.get(old.simId))) {
            slot.state = SlotState.PENDING_HANDOVER;          // not used for delivery until the move is approved
            sendStatus(slot, Sop.ST_WAITING_OLD);
            notify(senderId, new Event("account.endpoint_change_requested", sim.msisdn(), serviceId, slot.keyVersion,
                    sim.simId().clone(), slot.accountRef));
            sendHandoverRequest(old, slot);
        } else {                                              // SIM swap: the old SIM can no longer answer
            slot.state = SlotState.COOLING;
            slot.coolingUntil = now() + COOLING_OFF_S;
            accountBindings.put(binding(slot), sim.key());
            old.state = SlotState.MOVED;
            sendStatus(slot, Sop.ST_COOLING);
            notify(senderId, new Event("account.endpoint_changed", sim.msisdn(), serviceId, slot.keyVersion,
                    sim.simId().clone(), null, null, null, 0, slot.accountRef, Hex.decode(old.simId), slot.coolingUntil, null, null));
        }
        log("slot." + slot.state.name().toLowerCase(), sim.msisdn(), serviceId);
        return slot.state;
    }

    /** rejectSlot for the setup waiting on the number's current SIM. */
    @Override
    public void rejectSlot(String senderId, String msisdn, long serviceId) {
        rejectSlot(senderId, currentSimOf(msisdn).simId(), serviceId);
    }

    /** The bank's check failed (wrong setup code, or keys that are not the SIM's). */
    @Override
    public synchronized void rejectSlot(String senderId, byte[] simId, long serviceId) {
        authorise(senderId, serviceId);
        Sim sim = simById(simId);
        Slot slot = findSlot(sim, serviceId);
        if (slot == null || slot.state != SlotState.AWAITING_BANK) throw new IllegalStateException("no setup waiting for the bank on this SIM");
        sendStatus(slot, Sop.ST_FAILED);
        slot.state = SlotState.FAILED;
        slot.signPub = null;
        slot.boxPub = null;
        log("slot.rejected", sim.msisdn(), serviceId);
    }

    /**
     * Bank-assisted recovery: the old SIM is lost or never answered, and the bank re-verified the customer itself
     * (branch, agent with NID biometric, call-back). The new SIM becomes active; the old one stops getting codes.
     */
    @Override
    public synchronized void confirmEndpointChange(String senderId, byte[] simId, long serviceId) {
        authorise(senderId, serviceId);
        Sim sim = simById(simId);
        Slot neu = findSlot(sim, serviceId);
        if (neu == null || (neu.state != SlotState.PENDING_HANDOVER && neu.state != SlotState.COOLING)) {
            throw new IllegalStateException("no change of SIM waiting for this SIM");
        }
        for (Handover h : handovers) if (h.neu == neu && h.result.equals("pending")) h.result = "bank_confirmed";
        if (neu.replaces != null) {
            Slot old = findSlot(sims.get(neu.replaces), serviceId);
            if (old != null && (old.state == SlotState.ACTIVE || old.state == SlotState.COOLING)) {
                old.state = SlotState.MOVED;
                if (reachable(sims.get(old.simId))) sendStatus(old, Sop.ST_MOVED);
            }
        }
        neu.state = SlotState.ACTIVE;
        neu.coolingUntil = 0;
        accountBindings.put(binding(neu), sim.key());
        sendStatus(neu, Sop.ST_READY);
        log("move.bank_confirmed", sim.msisdn(), serviceId);
    }

    // ------------------------------------------------------------------ OTP (PROTOCOL section 7)
    /** End-to-end mode, step 1: reserve the next header; the bank seals to boxPub itself. */
    @Override
    public Ticket prepareOtp(String senderId, String msisdn, long serviceId) {
        authorise(senderId, serviceId);
        Slot slot = activeSlot(msisdn, serviceId);
        byte[] header;
        synchronized (slot) {
            header = new Sop.Header(Sop.OTP_DELIVER, slot.index, ++slot.counter, now()).encode();
        }
        long id = ids.getAndIncrement();
        tickets.put(id, new Object[] {slot, header});
        return new Ticket(id, header, slot.boxPub.clone());
    }

    /** End-to-end mode, step 2: forward the bank's sealed message. The OTP never exists on the platform. */
    @Override
    public void deliverPrepared(String senderId, long ticketId, byte[] message) {
        Object[] t = tickets.remove(ticketId);
        if (t == null) throw new IllegalArgumentException("unknown or used ticket");
        Slot slot = (Slot) t[0];
        if (!slot.senderId.equals(senderId)) throw new IllegalArgumentException("not your ticket");
        byte[] header = (byte[]) t[1];
        if (message.length < header.length + Sop.EPH_LEN + 8 || !Arrays.equals(header, Hex.slice(message, 0, header.length))) {
            throw new IllegalArgumentException("message does not carry the reserved header");
        }
        checkSize(senderId, message.length);
        Sim sim = sims.get(slot.simId);
        send(sim, message);
        log("otp.forwarded", sim.msisdn(), slot.serviceId);
    }

    /**
     * Simple mode with the bank's own wording: the bank reserved a header with prepareOtp, signed its wording over
     * it (Sop.wordingSigningMessage) and sends body || wording || signature; the platform seals it and forgets it.
     */
    @Override
    public void sealPrepared(String senderId, long ticketId, byte[] body) {
        Object[] t = tickets.remove(ticketId);
        if (t == null) throw new IllegalArgumentException("unknown or used ticket");
        Slot slot = (Slot) t[0];
        if (!slot.senderId.equals(senderId)) throw new IllegalArgumentException("not your ticket");
        byte[] msg = Sop.boxSeal(slot.boxPub, slotPsk(slot), Sop.Header.decode((byte[]) t[1]), body, null);
        checkSize(senderId, msg.length);
        Sim sim = sims.get(slot.simId);
        send(sim, msg);
        log("otp.sealed_and_sent", sim.msisdn(), slot.serviceId);
    }

    /** Built-in wording fits one SMS; the bank's own wording may take up to three. */
    private void checkSize(String senderId, int length) {
        int max = wordingMode(senderId) == WordingMode.BANK_WORDING ? Sop.OTP_MAX_BANK_WORDING : Sop.OTP_MAX_BUILT_IN;
        if (length > max) throw new IllegalArgumentException("code message too long for this bank's wording setting ("
                + length + " > " + max + " bytes)");
    }

    /** Simple mode (small senders over mutual TLS): the platform seals and forgets the OTP. */
    @Override
    public void sendOtp(String senderId, String msisdn, long serviceId, Sop.OtpBody otp) {
        authorise(senderId, serviceId);
        Slot slot = activeSlot(msisdn, serviceId);
        sendSealed(slot, Sop.OTP_DELIVER, otp.encode());
        log("otp.sealed_and_sent", msisdn, serviceId);
    }

    /** Remove a bank from the SIM. */
    @Override
    public void revoke(String senderId, String msisdn, long serviceId) {
        authorise(senderId, serviceId);
        Slot slot = activeSlot(msisdn, serviceId);
        sendSealed(slot, Sop.REVOKE_SLOT, new byte[] {1});
        slot.state = SlotState.REVOKED;
        accountBindings.remove(binding(slot));
        log("slot.revoked", msisdn, serviceId);
    }

    /** PIN unlock, step 1: the bank re-verified its customer in person; it signs these bytes. Returns {counter, bytes}. */
    @Override
    public Object[] unlockToSign(String senderId, String msisdn, long serviceId) {
        authorise(senderId, serviceId);
        Slot slot = activeSlot(msisdn, serviceId);
        long ctr;
        synchronized (slot) {
            ctr = ++slot.counter;
        }
        return new Object[] {ctr, Sop.unlockSigningMessage(sims.get(slot.simId).simId(), slot.index, ctr)};
    }

    /** PIN unlock, step 2: send UNLOCK with the bank's signature. */
    @Override
    public void sendUnlock(String senderId, String msisdn, long serviceId, long counter, byte[] signature) {
        authorise(senderId, serviceId);
        Slot slot = activeSlot(msisdn, serviceId);
        Sender s = senders.get(senderId);
        Sim sim = sims.get(slot.simId);
        send(sim, Sop.withMac(slotPsk(slot), sim.simId(),
                Sop.plain(new Sop.Header(Sop.UNLOCK, slot.index, counter, now()), Hex.concat(s.instPub(), signature))));
        log("unlock.sent", msisdn, serviceId);
    }

    /** Lab helper for a bank's plain receipt SMS (banks normally use their own SMS route). Never contains a code. */
    @Override
    public void sendInboxText(String from, String msisdn, String text) {
        sms.sendText(from, msisdn, text);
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
        return new ArrayList<>(audit);
    }

    // ------------------------------------------------------------------ MO
    private void onMoSegment(String msisdn, Tpdu.Segment seg) {
        byte[] payload = seg.payload();
        int[] c = concat(seg.udh());
        if (c != null) {
            Map<Integer, byte[][]> m = moParts.computeIfAbsent(msisdn, k -> new ConcurrentHashMap<>());
            byte[][] parts = m.computeIfAbsent(c[0], k -> new byte[c[1]][]);
            parts[c[2] - 1] = payload;
            for (byte[] p : parts) if (p == null) return;
            m.remove(c[0]);
            payload = Hex.concat(parts);
        }
        onMo(msisdn, payload);
    }

    private static int[] concat(byte[] udh) {
        for (int i = 0; i + 1 < udh.length; i += 2 + (udh[i + 1] & 0xFF)) {
            if (udh[i] == 0) return new int[] {udh[i + 2] & 0xFF, udh[i + 3] & 0xFF, udh[i + 4] & 0xFF};
        }
        return null;
    }

    /** An MO from a number comes from the SIM the operator serves it with now. */
    private synchronized void onMo(String msisdn, byte[] m) {
        String k = current.get(msisdn);
        if (k == null || m.length < Sop.HEADER_LEN) return;
        Sim sim = sims.get(k);
        Sop.Header h;
        try {
            h = Sop.Header.decode(m);
        } catch (IllegalArgumentException e) {
            return;
        }
        Slot slot = sim.slots().get(h.slot());
        if (slot == null) return;
        byte[] withMac = m;
        m = Sop.checkMac(slotPsk(slot), sim.simId(), withMac);   // hybrid 2.1: only the SIM holding the key
        if (m == null) {
            log("mo.bad_mac", msisdn, slot.serviceId);
            return;
        }
        if (h.type() == Sop.SLOT_PROOF && m.length == 157 && slot.state == SlotState.WAITING_PROOF) {
            onSlotProof(sim, slot, m);
        } else if (h.type() == Sop.FRAUD_REPORT && m.length == 80 && slot.signPub != null) {
            byte[] hdr = Hex.slice(m, 0, 11), body = Hex.slice(m, 11, 16), sig = Hex.slice(m, 16, 80);
            if (!SotpCrypto.verify(slot.signPub, Sop.moSigningMessage(sim.simId(), slot.serviceId, slot.keyVersion, hdr, body), sig)) {
                log("fraud.bad_signature", msisdn, slot.serviceId);
                return;
            }
            log("fraud.reported", msisdn, slot.serviceId);
            notify(slot.senderId, new Event("fraud.reported", msisdn, slot.serviceId, slot.keyVersion, sim.simId().clone(),
                    null, null, null, Hex.readU32(body, 1), slot.accountRef, null, 0, null, null));
        } else if (h.type() == Sop.HANDOVER_RESPONSE && m.length == 76 && slot.signPub != null) {
            onHandoverResponse(slot, h.counter(), m[11] & 0xFF, Hex.slice(m, 12, 76));
        }
    }

    private void onSlotProof(Sim sim, Slot slot, byte[] m) {
        slot.signPub = Hex.slice(m, 11, 76);
        slot.boxPub = Hex.slice(m, 76, 141);
        slot.state = SlotState.AWAITING_BANK;
        String previous = accountBindings.get(binding(slot));
        slot.replaces = previous != null && !previous.equals(sim.key()) ? previous : null;
        log("slot.proof_received", sim.msisdn(), slot.serviceId);
        // The bank gets the new keys and decides; the SIM says "ready" only after confirmSlot.
        notify(slot.senderId, new Event("slot.activated", sim.msisdn(), slot.serviceId, slot.keyVersion, sim.simId().clone(),
                slot.signPub.clone(), slot.boxPub.clone(), Hex.slice(m, 141, 157), 0, slot.accountRef,
                slot.replaces == null ? null : Hex.decode(slot.replaces), 0, null, slotPsk(slot)));
    }

    // ------------------------------------------------------------------ HANDOVER (move a bank to another SIM)
    private void sendHandoverRequest(Slot old, Slot neu) {
        byte[] body = Sop.handoverRequestBody(sims.get(neu.simId).simId(), neu.signPub, "a new SIM");
        byte[] msg;
        long ctr;
        synchronized (old) {
            ctr = ++old.counter;
            msg = Sop.boxSeal(old.boxPub, slotPsk(old), new Sop.Header(Sop.HANDOVER_REQUEST, old.index, ctr, now()), body, null);
        }
        handovers.add(new Handover(old, neu, ctr, body));
        send(sims.get(old.simId), msg);
        log("handover.requested", sims.get(old.simId).msisdn(), old.serviceId);
    }

    private void onHandoverResponse(Slot old, long counter, int decision, byte[] sig) {
        Handover h = null;
        for (Handover x : handovers) if (x.old == old && x.counter == counter && x.result.equals("pending")) h = x;
        if (h == null) return;
        Sim oldSim = sims.get(old.simId), newSim = sims.get(h.neu.simId);
        byte[] signed = Sop.handoverSigningMessage(oldSim.simId(), old.serviceId, old.keyVersion, counter, h.body, decision);
        if (!SotpCrypto.verify(old.signPub, signed, sig)) {
            h.result = "invalid_signature";
            log("handover.bad_signature", oldSim.msisdn(), old.serviceId);
            return;
        }
        HandoverProof proof = new HandoverProof(oldSim.simId().clone(), old.keyVersion, counter, h.body.clone(), decision,
                sig.clone(), newSim.simId().clone(), h.neu.signPub.clone());
        Slot neu = h.neu;
        if (decision == Sop.DECISION_APPROVE) {
            h.result = "approved";
            neu.state = SlotState.ACTIVE;
            neu.coolingUntil = 0;
            old.state = SlotState.MOVED;
            accountBindings.put(binding(neu), newSim.key());
            sendStatus(neu, Sop.ST_READY);
            sendStatus(old, Sop.ST_MOVED);
            notify(neu.senderId, new Event("account.handover_approved", newSim.msisdn(), neu.serviceId, neu.keyVersion,
                    newSim.simId().clone(), null, null, null, 0, neu.accountRef, oldSim.simId().clone(), 0, proof, null));
        } else {
            h.result = "not_me";
            neu.state = SlotState.BLOCKED;
            sendStatus(neu, Sop.ST_BLOCKED);
            notify(neu.senderId, new Event("fraud.endpoint_change_rejected", newSim.msisdn(), neu.serviceId, neu.keyVersion,
                    newSim.simId().clone(), null, null, null, 0, neu.accountRef, oldSim.simId().clone(), 0, proof, null));
        }
        log("handover." + h.result, newSim.msisdn(), old.serviceId);
    }

    // ------------------------------------------------------------------ internals
    private void sendStatus(Slot slot, int status) {
        sendSealed(slot, Sop.SLOT_STATUS, new byte[] {(byte) status});
    }

    private void sendSealed(Slot slot, int type, byte[] body) {
        byte[] msg;
        synchronized (slot) {
            msg = Sop.boxSeal(slot.boxPub, slotPsk(slot), new Sop.Header(type, slot.index, ++slot.counter, now()), body, null);
        }
        send(sims.get(slot.simId), msg);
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

    /** The slot's share of the SIM's pre-shared key: HKDF-SHA-384(sim psk from the HSM, sid, ver). */
    private byte[] slotPsk(Slot slot) {
        return SotpCrypto.slotPsk(hsm.simPsk(sims.get(slot.simId).simId()), slot.serviceId, slot.keyVersion);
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

    private void authorise(String senderId, long serviceId) {
        if (!senderId.equals(serviceOwner.get(serviceId))) throw new SecurityException("service does not belong to sender");
    }

    private void notify(String senderId, Event e) {
        senders.get(senderId).webhook().onEvent(e);
    }

    private void log(String event, String msisdn, long serviceId) {
        audit.add(event + " " + msisdn + " " + serviceId);
    }

    // ------------------------------------------------------------------ whole-state snapshot (high-availability cluster)

    /**
     * Writes the platform's whole state (banks, catalog, SIMs and slots, registrations, tickets, moves in progress,
     * partial MO messages, counters, audit). With {@link #readState} it lets a replicated platform take snapshots and
     * compact its log. Holds public keys and counters only: no secret of any SIM or bank.
     */
    public synchronized void writeState(java.io.DataOutputStream out) throws java.io.IOException {
        out.writeInt(STATE_VERSION);
        out.writeInt(senders.size());
        for (Sender sd : senders.values()) {
            str(out, sd.id());
            str(out, sd.name());
            bytes(out, sd.instPub());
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
                bytes(out, sl.signPub);
                bytes(out, sl.boxPub);
                out.writeByte(sl.state.ordinal());
                str(out, sl.replaces);
                out.writeLong(sl.coolingUntil);
                out.writeLong(sl.activatedAt);
            }
        }
        strMap(out, current);
        strMap(out, accountBindings);
        out.writeInt(handovers.size());
        for (Handover h : handovers) {
            str(out, h.old.simId);
            out.writeInt(h.old.index);
            str(out, h.neu.simId);
            out.writeInt(h.neu.index);
            out.writeLong(h.counter);
            bytes(out, h.body);
            str(out, h.result);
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
        }
        out.writeInt(tickets.size());
        for (Map.Entry<Long, Object[]> e : tickets.entrySet()) {
            Slot sl = (Slot) e.getValue()[0];
            out.writeLong(e.getKey());
            str(out, sl.simId);
            out.writeInt(sl.index);
            bytes(out, (byte[]) e.getValue()[1]);
        }
        out.writeInt(moParts.size());
        for (Map.Entry<String, Map<Integer, byte[][]>> e : moParts.entrySet()) {
            str(out, e.getKey());
            out.writeInt(e.getValue().size());
            for (Map.Entry<Integer, byte[][]> m : e.getValue().entrySet()) {
                out.writeInt(m.getKey());
                out.writeInt(m.getValue().length);
                for (byte[] part : m.getValue()) bytes(out, part);
            }
        }
        out.writeLong(ids.get());
        out.writeLong(otaCounter.get());
        out.writeInt(audit.size());
        for (String a : audit) str(out, a);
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
        audit.clear();
        int n = in.readInt();
        for (int i = 0; i < n; i++) {
            String id = str(in), name = str(in);
            byte[] pub = bytes(in);
            int idx = in.readInt();
            String w = str(in);
            senders.put(id, new Sender(id, name, pub, idx, webhooks.apply(id)));
            if (w != null) wordingModes.put(id, WordingMode.valueOf(w));
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) serviceOwner.put(in.readLong(), str(in));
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
                sl.signPub = bytes(in);
                sl.boxPub = bytes(in);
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
        for (int i = 0; i < n; i++) {
            Slot old = sims.get(str(in)).slots().get(in.readInt());
            Slot neu = sims.get(str(in)).slots().get(in.readInt());
            Handover h = new Handover(old, neu, in.readLong(), bytes(in));
            h.result = str(in);
            handovers.add(h);
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            Registration r = new Registration(in.readLong(), str(in), str(in), in.readLong(), in.readInt(), in.readInt(), str(in));
            registrations.put(r.id(), r);
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            long id = in.readLong();
            Slot sl = sims.get(str(in)).slots().get(in.readInt());
            tickets.put(id, new Object[] {sl, bytes(in)});
        }
        n = in.readInt();
        for (int i = 0; i < n; i++) {
            String msisdn = str(in);
            Map<Integer, byte[][]> m = new ConcurrentHashMap<>();
            int refs = in.readInt();
            for (int j = 0; j < refs; j++) {
                int ref = in.readInt();
                byte[][] parts = new byte[in.readInt()][];
                for (int k = 0; k < parts.length; k++) parts[k] = bytes(in);
                m.put(ref, parts);
            }
            moParts.put(msisdn, m);
        }
        ids.set(in.readLong());
        otaCounter.set(in.readLong());
        n = in.readInt();
        List<String> a = new ArrayList<>(n);
        for (int i = 0; i < n; i++) a.add(str(in));
        audit.addAll(a);
    }

    private static final int STATE_VERSION = 1;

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
