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
 * What it never has: a setup code, a PIN, an OTP in end-to-end mode, or any key that opens a sealed message.
 *
 * Not yet ported from reference-python/secureotp/kges.py: HANDOVER between two SIMs, SIM-swap cooling-off,
 * REGISTER_REQUEST from the SIM menu and the SMS keyword route. See docs/ROADMAP.md.
 */
public final class Platform {
    /** Bank-side events ("webhooks"). */
    public interface Webhook {
        void onEvent(Event e);
    }

    /**
     * @param type slot.activated | fraud.reported
     * @param tag  setup proof tag (slot.activated) for the bank to check
     */
    public record Event(String type, String msisdn, long serviceId, int keyVersion, byte[] simId,
                        byte[] signPub, byte[] boxPub, byte[] tag, long reference) {}

    public enum SlotState { WAITING_PROOF, PROOF_RECEIVED, ACTIVE, FAILED, REVOKED }

    public static final class Slot {
        final String msisdn;
        final int index;
        final long serviceId;
        int keyVersion;
        long counter;
        byte[] signPub;
        byte[] boxPub;
        SlotState state = SlotState.WAITING_PROOF;
        final String senderId;

        Slot(String msisdn, int index, long serviceId, int keyVersion, String senderId) {
            this.msisdn = msisdn;
            this.index = index;
            this.serviceId = serviceId;
            this.keyVersion = keyVersion;
            this.senderId = senderId;
        }

        public SlotState state() {
            return state;
        }

        public byte[] boxPub() {
            return boxPub == null ? null : boxPub.clone();
        }
    }

    private record Sender(String id, String name, byte[] instPub, int nameIdx, Webhook webhook) {}

    private record Sim(String msisdn, byte[] simId, Map<Integer, Slot> slots) {}

    private record Registration(long id, String senderId, String msisdn, long serviceId, int slot, int keyVersion) {}

    /** A reserved OTP_DELIVER header for end-to-end mode: the bank seals to boxPub with exactly this header. */
    public record Ticket(long id, byte[] header, byte[] boxPub) {}

    private final Hsm hsm;
    private final SmsGateway sms;
    private final Clock clock;
    private final String shortCode;
    private final Map<String, Sender> senders = new LinkedHashMap<>();
    private final Map<Long, String> serviceOwner = new HashMap<>();
    private final Map<String, Sim> sims = new ConcurrentHashMap<>();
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
    public synchronized void registerSender(String senderId, String displayName, byte[] institutionPub,
                                            List<Long> serviceIds, Webhook webhook) {
        if (catalog != null) throw new IllegalStateException("catalog already issued; add banks before personalising SIMs");
        senders.put(senderId, new Sender(senderId, displayName, institutionPub, senders.size(), webhook));
        for (long s : serviceIds) serviceOwner.put(s, senderId);
    }

    /** The catalog the applet is personalised with, and the root signature over it. */
    public synchronized byte[][] signedCatalog() {
        if (catalog == null) {
            List<Sop.CatalogEntry> entries = new ArrayList<>();
            for (Sender s : senders.values()) entries.add(new Sop.CatalogEntry(s.name(), SotpCrypto.h16(s.instPub())));
            catalog = Sop.encodeCatalog(entries);
            catalogSig = hsm.signWithRoot(Sop.catalogSigningMessage(catalog));
        }
        return new byte[][] {catalog.clone(), catalogSig.clone()};
    }

    public byte[] rootPublicKey() {
        return hsm.rootPublicKey();
    }

    /** The operator tells the platform which SIM serves a number (personalisation record). */
    public void provisionSim(String msisdn, byte[] simId) {
        sims.put(msisdn, new Sim(msisdn, simId.clone(), new ConcurrentHashMap<>()));
    }

    // ------------------------------------------------------------------ setup (PROTOCOL section 4)
    /** The bank has verified its customer in its own channel. Returns a registration id. */
    public long startRegistration(String senderId, String msisdn, long serviceId) {
        authorise(senderId, serviceId);
        Sim sim = sim(msisdn);
        Slot existing = findSlot(sim, serviceId);
        int index;
        int ver = 1;
        if (existing != null) {
            index = existing.index;
            ver = existing.keyVersion + (existing.state == SlotState.ACTIVE ? 1 : 0);   // rotation = fresh setup
        } else {
            index = 0;
            while (sim.slots().containsKey(index)) index++;
            if (index > 255) throw new IllegalStateException("SIM full");
        }
        long id = ids.getAndIncrement();
        registrations.put(id, new Registration(id, senderId, msisdn, serviceId, index, ver));
        log("registration.started", msisdn, serviceId);
        return id;
    }

    /** The exact bytes the bank must sign (its HSM): "SOTP-ACTIVATE-2" || sim_id || sid || ver || name_idx || slot || hint || policy. */
    public byte[] activationToSign(long regId, String hint, int policy) {
        Registration r = registrations.get(regId);
        return Sop.activationSigningMessage(sim(r.msisdn()).simId(), r.serviceId(), r.keyVersion(),
                senders.get(r.senderId()).nameIdx(), r.slot(), hint, policy);
    }

    /** The bank sends its signature. The platform never sees the setup code. Sends ACTIVATE_SLOT. */
    public void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy) {
        Registration r = registrations.remove(regId);
        if (r == null || !r.senderId().equals(senderId)) throw new IllegalArgumentException("unknown registration");
        Sender s = senders.get(senderId);
        if (!SotpCrypto.verify(s.instPub(), activationToSignFor(r, hint, policy), signature)) {
            throw new IllegalArgumentException("bad institution signature");
        }
        Sim sim = sim(r.msisdn());
        Slot slot = sim.slots().computeIfAbsent(r.slot(), k -> new Slot(r.msisdn(), r.slot(), r.serviceId(), r.keyVersion(), senderId));
        synchronized (slot) {
            slot.keyVersion = r.keyVersion();
            slot.state = SlotState.WAITING_PROOF;
            long ctr = ++slot.counter;
            Sop.Header h = new Sop.Header(Sop.ACTIVATE_SLOT, r.slot(), ctr, now(), r.serviceId(), r.keyVersion());
            send(r.msisdn(), Sop.plain(h, Sop.activateBody(s.nameIdx(), s.instPub(), signature, hint, policy)));
        }
        log("activate.sent", r.msisdn(), r.serviceId());
    }

    private byte[] activationToSignFor(Registration r, String hint, int policy) {
        return Sop.activationSigningMessage(sim(r.msisdn()).simId(), r.serviceId(), r.keyVersion(),
                senders.get(r.senderId()).nameIdx(), r.slot(), hint, policy);
    }

    /** The bank checked the setup proof: the slot is ready. */
    public void confirmSlot(String senderId, String msisdn, long serviceId) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        if (slot.state != SlotState.PROOF_RECEIVED) throw new IllegalStateException("no proof received");
        slot.state = SlotState.ACTIVE;
        sendSealed(slot, Sop.SLOT_STATUS, new byte[] {Sop.ST_READY});
        log("slot.ready", msisdn, serviceId);
    }

    /** The bank's check failed (wrong setup code, or keys that are not the SIM's). */
    public void rejectSlot(String senderId, String msisdn, long serviceId) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        if (slot.boxPub != null) sendSealed(slot, Sop.SLOT_STATUS, new byte[] {Sop.ST_FAILED});
        slot.state = SlotState.FAILED;
        slot.signPub = null;
        slot.boxPub = null;
        log("slot.rejected", msisdn, serviceId);
    }

    // ------------------------------------------------------------------ OTP (PROTOCOL section 7)
    /** End-to-end mode, step 1: reserve the next header; the bank seals to boxPub itself. */
    public Ticket prepareOtp(String senderId, String msisdn, long serviceId) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        if (slot.state != SlotState.ACTIVE) throw new IllegalStateException("service not active on this number");
        byte[] header;
        synchronized (slot) {
            header = new Sop.Header(Sop.OTP_DELIVER, slot.index, ++slot.counter, now()).encode();
        }
        long id = ids.getAndIncrement();
        tickets.put(id, new Object[] {slot, header});
        return new Ticket(id, header, slot.boxPub.clone());
    }

    /** End-to-end mode, step 2: forward the bank's sealed message. The OTP never exists on the platform. */
    public void deliverPrepared(String senderId, long ticketId, byte[] message) {
        Object[] t = tickets.remove(ticketId);
        if (t == null) throw new IllegalArgumentException("unknown or used ticket");
        Slot slot = (Slot) t[0];
        if (!slot.senderId.equals(senderId)) throw new IllegalArgumentException("not your ticket");
        byte[] header = (byte[]) t[1];
        if (message.length < header.length + Sop.EPH_LEN + 8 || !Arrays.equals(header, Hex.slice(message, 0, header.length))) {
            throw new IllegalArgumentException("message does not carry the reserved header");
        }
        send(slot.msisdn, message);
        log("otp.forwarded", slot.msisdn, slot.serviceId);
    }

    /** Simple mode (small senders over mutual TLS): the platform seals and forgets the OTP. */
    public void sendOtp(String senderId, String msisdn, long serviceId, Sop.OtpBody otp) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        if (slot.state != SlotState.ACTIVE) throw new IllegalStateException("service not active on this number");
        sendSealed(slot, Sop.OTP_DELIVER, otp.encode());
        log("otp.sealed_and_sent", msisdn, serviceId);
    }

    /** Remove a bank from the SIM. */
    public void revoke(String senderId, String msisdn, long serviceId) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        sendSealed(slot, Sop.REVOKE_SLOT, new byte[] {1});
        slot.state = SlotState.REVOKED;
        log("slot.revoked", msisdn, serviceId);
    }

    /** PIN unlock, step 1: the bank re-verified its customer in person; it signs these bytes. Returns {counter, bytes}. */
    public Object[] unlockToSign(String senderId, String msisdn, long serviceId) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        long ctr;
        synchronized (slot) {
            ctr = ++slot.counter;
        }
        return new Object[] {ctr, Sop.unlockSigningMessage(sim(msisdn).simId(), slot.index, ctr)};
    }

    /** PIN unlock, step 2: send UNLOCK with the bank's signature. */
    public void sendUnlock(String senderId, String msisdn, long serviceId, long counter, byte[] signature) {
        Slot slot = ownedSlot(senderId, msisdn, serviceId);
        Sender s = senders.get(senderId);
        send(msisdn, Sop.plain(new Sop.Header(Sop.UNLOCK, slot.index, counter, now()), Hex.concat(s.instPub(), signature)));
        log("unlock.sent", msisdn, serviceId);
    }

    /** Lab helper for a bank's plain receipt SMS (banks normally use their own SMS route). Never contains a code. */
    public void sendInboxText(String from, String msisdn, String text) {
        sms.sendText(from, msisdn, text);
    }

    public SlotState slotState(String msisdn, long serviceId) {
        Slot s = findSlot(sim(msisdn), serviceId);
        return s == null ? null : s.state;
    }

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

    private void onMo(String msisdn, byte[] m) {
        Sim sim = sims.get(msisdn);
        if (sim == null || m.length < Sop.HEADER_LEN) return;
        Sop.Header h;
        try {
            h = Sop.Header.decode(m);
        } catch (IllegalArgumentException e) {
            return;
        }
        Slot slot = sim.slots().get(h.slot());
        if (slot == null) return;
        Sender s = senders.get(slot.senderId);
        if (h.type() == Sop.SLOT_PROOF && m.length == 157 && slot.state == SlotState.WAITING_PROOF) {
            slot.signPub = Hex.slice(m, 11, 76);
            slot.boxPub = Hex.slice(m, 76, 141);
            slot.state = SlotState.PROOF_RECEIVED;
            log("slot.proof_received", msisdn, slot.serviceId);
            s.webhook().onEvent(new Event("slot.activated", msisdn, slot.serviceId, slot.keyVersion, sim.simId().clone(),
                    slot.signPub.clone(), slot.boxPub.clone(), Hex.slice(m, 141, 157), 0));
        } else if (h.type() == Sop.FRAUD_REPORT && m.length == 80 && slot.signPub != null) {
            byte[] hdr = Hex.slice(m, 0, 11), body = Hex.slice(m, 11, 16), sig = Hex.slice(m, 16, 80);
            if (!SotpCrypto.verify(slot.signPub, Sop.moSigningMessage(sim.simId(), slot.serviceId, slot.keyVersion, hdr, body), sig)) {
                log("fraud.bad_signature", msisdn, slot.serviceId);
                return;
            }
            log("fraud.reported", msisdn, slot.serviceId);
            s.webhook().onEvent(new Event("fraud.reported", msisdn, slot.serviceId, slot.keyVersion, sim.simId().clone(),
                    null, null, null, Hex.readU32(body, 1)));
        }
    }

    // ------------------------------------------------------------------ internals
    private void sendSealed(Slot slot, int type, byte[] body) {
        byte[] msg;
        synchronized (slot) {
            msg = Sop.boxSeal(slot.boxPub, new Sop.Header(type, slot.index, ++slot.counter, now()), body, null);
        }
        send(slot.msisdn, msg);
    }

    private void send(String msisdn, byte[] sop) {
        byte[] cp = Ota.commandPacket(Ota.SECUREOTP_TAR, otaCounter.getAndIncrement(), sop);
        sms.sendDataDownload(shortCode, msisdn, Tpdu.commandPacketSegments(cp));
    }

    private long now() {
        return clock.millis() / 1000;
    }

    private Sim sim(String msisdn) {
        Sim s = sims.get(msisdn);
        if (s == null) throw new IllegalArgumentException("number not provisioned for SecureOTP");
        return s;
    }

    private static Slot findSlot(Sim sim, long serviceId) {
        for (Slot s : sim.slots().values()) if (s.serviceId == serviceId) return s;
        return null;
    }

    private Slot ownedSlot(String senderId, String msisdn, long serviceId) {
        authorise(senderId, serviceId);
        Slot s = findSlot(sim(msisdn), serviceId);
        if (s == null) throw new IllegalArgumentException("service not set up on this number");
        return s;
    }

    private void authorise(String senderId, long serviceId) {
        if (!senderId.equals(serviceOwner.get(serviceId))) throw new SecurityException("service does not belong to sender");
    }

    private void log(String event, String msisdn, long serviceId) {
        audit.add(event + " " + msisdn + " " + serviceId);
    }
}
