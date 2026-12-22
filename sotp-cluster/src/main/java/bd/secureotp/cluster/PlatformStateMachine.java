package bd.secureotp.cluster;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.function.BiConsumer;

import bd.secureotp.cluster.raft.StateMachine;
import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformKeys;
import bd.secureotp.platform.SmsGateway;
import bd.secureotp.protocol.Tpdu;

/**
 * The SecureOTP {@link Platform} as a replicated state machine.
 *
 * <p>Every node runs its own Platform object and applies the same committed commands to it in the same order, with
 * the same time (the leader's clock, stamped on each entry: {@link ReplicatedClock}) and the same master key. So every
 * node holds the same SIM directory, slots, counters and registrations, and any node can take over at once.
 *
 * <p>Side effects are captured, not performed: while a command is applied, the platform's SMS and webhooks go into
 * this node's outbox. The leader sends them ({@link Dispatcher}); followers keep them until the leader confirms they
 * were sent ({@link Op#OUTBOX_ACK}), so a new leader can finish what the old one could not.
 *
 * <p>Exactly-once calls: each command carries (client id, sequence number). A client that retries after a timeout
 * or a fail-over gets the result of the first execution; the command does not run twice.
 *
 * <p>Command layout in the log: leader time (8) | client id | sequence (8) | operation (1) | arguments.
 */
final class PlatformStateMachine implements StateMachine {
    private static final int PER_CLIENT = 512;
    private static final int MAX_CLIENTS = 50_000;

    private final ReplicatedClock clock = new ReplicatedClock();
    private final Clock wallClock;
    private final Platform platform;
    private final RateLimiter limiter;
    private final Dispatcher dispatcher;
    private final ConcurrentSkipListMap<Long, List<Outbound>> outbox = new ConcurrentSkipListMap<>();
    private BiConsumer<String, Tpdu.Segment> moHandler = (a, b) -> {};
    private List<Outbound> capturing;
    private long applyingIndex;
    private int eventSeq;
    private volatile long lastIndex;
    private volatile boolean leaderReady;

    /** Results already returned, by client and sequence number (applier thread only; same on every node). */
    private final Map<String, Map<Long, Object>> seen = new LinkedHashMap<>(1024, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Map<Long, Object>> e) {
            return size() > MAX_CLIENTS;
        }
    };

    PlatformStateMachine(PlatformKeys keys, String shortCode, Clock wallClock, RateLimiter limiter, Dispatcher dispatcher) {
        this.wallClock = wallClock;
        this.limiter = limiter;
        this.dispatcher = dispatcher;
        this.platform = new Platform(keys, new CaptureGateway(), clock, shortCode);
    }

    // ------------------------------------------------------------------ StateMachine

    @Override
    public String admit(byte[] command) {
        Codec.In in = new Codec.In(command);
        in.str();
        in.i64();
        Op op = Op.of(in.u8());
        if (!op.rateLimited()) return null;
        String sender = in.str();
        return limiter.tryAcquire(sender) ? null : "rate limit for " + sender;
    }

    @Override
    public byte[] beforeAppend(byte[] command) {
        return java.nio.ByteBuffer.allocate(8 + command.length).putLong(wallClock.millis()).put(command).array();
    }

    @Override
    public byte[] apply(long index, byte[] command) {
        Codec.In in = new Codec.In(command);
        clock.advanceTo(in.i64());
        String client = in.str();
        long seq = in.i64();
        Op op = Op.of(in.u8());
        lastIndex = index;
        if (seq > 0) {
            Map<Long, Object> mine = seen.get(client);
            Object earlier = mine == null ? null : mine.get(seq);
            if (earlier != null) {
                dispatcher.noteApplied(index);
                if (earlier instanceof RuntimeException e) throw e;
                return (byte[]) earlier;
            }
        }
        capturing = new ArrayList<>();
        applyingIndex = index;
        eventSeq = 0;
        byte[] result = null;
        RuntimeException failure = null;
        try {
            result = execute(op, in);
        } catch (RuntimeException e) {
            failure = e;
        } finally {
            List<Outbound> items = capturing;
            capturing = null;
            if (!items.isEmpty()) outbox.put(index, items);
            if (leaderReady) dispatcher.dispatch(index, items);
        }
        if (seq > 0) {
            seen.computeIfAbsent(client, k -> newClientMap()).put(seq, failure != null ? failure : result);
        }
        if (failure != null) throw failure;
        return result;
    }

    // ------------------------------------------------------------------ reads and snapshots

    /** Read-only call (no log entry): layout client id | sequence | operation | arguments. */
    @Override
    public byte[] query(byte[] q) {
        Codec.In in = new Codec.In(q);
        in.str();
        in.i64();
        Op op = Op.of(in.u8());
        if (!op.readOnly()) throw new IllegalArgumentException(op + " is not a read-only call");
        clock.queryAt(wallClock.millis());
        try {
            return execute(op, in);
        } finally {
            clock.queryAt(0);
        }
    }

    @Override
    public byte[] snapshot() {
        Codec.Out out = new Codec.Out();
        try {
            out.i32(3).i64(clock.replicatedMillis());
            platform.writeState(out.stream());
            out.i32(seen.size());
            for (Map.Entry<String, Map<Long, Object>> c : seen.entrySet()) {
                out.str(c.getKey()).i32(c.getValue().size());
                for (Map.Entry<Long, Object> e : c.getValue().entrySet()) {
                    out.i64(e.getKey());
                    if (e.getValue() instanceof RuntimeException ex) out.u8(1).str(ex.getClass().getName()).str(ex.getMessage());
                    else out.u8(0).bytes((byte[]) e.getValue());
                }
            }
            out.i32(outbox.size());
            for (Map.Entry<Long, List<Outbound>> e : outbox.entrySet()) {
                out.i64(e.getKey()).i32(e.getValue().size());
                for (Outbound o : e.getValue()) OutboundCodec.write(out, o);
            }
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        return out.done();
    }

    @Override
    public void restore(long index, byte[] data) {
        Codec.In in = new Codec.In(data);
        if (in.i32() != 3) throw new IllegalArgumentException("unsupported snapshot version");
        clock.set(in.i64());
        try {
            platform.readState(in.stream(), this::captureFor);
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("bad platform snapshot", e);
        }
        seen.clear();
        int clients = in.i32();
        for (int i = 0; i < clients; i++) {
            String client = in.str();
            Map<Long, Object> mine = newClientMap();
            int n = in.i32();
            for (int j = 0; j < n; j++) {
                long seq = in.i64();
                mine.put(seq, in.u8() == 1 ? Codec.rebuild(in.str(), in.str()) : in.bytes());
            }
            seen.put(client, mine);
        }
        outbox.clear();
        int n = in.i32();
        for (int i = 0; i < n; i++) {
            long idx = in.i64();
            int items = in.i32();
            List<Outbound> list = new ArrayList<>(items);
            for (int j = 0; j < items; j++) list.add(OutboundCodec.read(in));
            outbox.put(idx, list);
        }
        lastIndex = index;
    }

    private static Map<Long, Object> newClientMap() {
        return new LinkedHashMap<>(16, 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Long, Object> e) {
                return size() > PER_CLIENT;
            }
        };
    }

    @Override
    public void onLeaderReady(long term) {
        dispatcher.activate();
        for (Map.Entry<Long, List<Outbound>> e : outbox.entrySet()) dispatcher.dispatch(e.getKey(), e.getValue());
        dispatcher.noteApplied(lastIndex);
        leaderReady = true;
    }

    @Override
    public void onFollower() {
        leaderReady = false;
        dispatcher.deactivate();
    }

    boolean leaderReady() {
        return leaderReady;
    }

    /** Oldest entry still waiting in the outbox, or -1. */
    long oldestUnacked() {
        return outbox.isEmpty() ? -1 : outbox.firstKey();
    }

    int outboxSize() {
        return outbox.size();
    }

    List<String> localAudit() {
        return platform.audit();
    }

    long lastAppliedIndex() {
        return lastIndex;
    }

    // ------------------------------------------------------------------ the platform calls

    private byte[] execute(Op op, Codec.In in) {
        Codec.Out out = new Codec.Out();
        switch (op) {
            case REGISTER_SENDER -> {
                String sender = in.str(), name = in.str();
                byte[] pub = in.bytes(), entrySignature = in.bytes();
                List<Long> services = in.longs();
                platform.registerSender(sender, name, pub, entrySignature, services, captureFor(sender));
            }
            case SET_WORDING -> platform.setWordingMode(in.str(), Platform.WordingMode.valueOf(in.str()));
            case WORDING_MODE -> out.str(platform.wordingMode(in.str()).name());
            case SIGNED_CATALOG -> {
                byte[][] c = platform.signedCatalog();
                out.bytes(c[0]).bytes(c[1]);
            }
            case REKEY_SENDER -> platform.rekeySender(in.str(), in.bytes(), in.bytes());
            case ENTRY_SIGNATURES -> {
                List<byte[]> all = platform.entrySignatures();
                out.i32(all.size());
                for (byte[] s : all) out.bytes(s);
            }
            case SEND_CATALOG_ENTRY -> platform.sendCatalogEntry(in.str(), in.bytes());
            case ROOT_PUB -> out.bytes(platform.rootPublicKey());
            case PROVISION_SIM -> platform.provisionSim(in.str(), in.bytes());
            case OWNS_SERVICE -> out.bool(platform.ownsService(in.str(), in.i64()));
            case CURRENT_SIM -> out.bytes(platform.currentSim(in.str()));
            case START_REGISTRATION -> out.i64(platform.startRegistration(in.str(), in.str(), in.i64(), in.str()));
            case ACTIVATION_TO_SIGN -> out.bytes(platform.activationToSign(in.str(), in.i64(), in.str(), in.i32()));
            case REGISTRATION_SIM -> out.bytes(platform.registrationSim(in.str(), in.i64()));
            case INSTITUTION_CONFIRM -> platform.institutionConfirm(in.str(), in.i64(), in.bytes(), in.str(), in.i32());
            case CONFIRM_SLOT_MSISDN -> out.str(platform.confirmSlot(in.str(), in.str(), in.i64(), in.bytes()).name());
            case CONFIRM_SLOT_SIM -> out.str(platform.confirmSlot(in.str(), in.bytes(), in.i64(), in.bytes()).name());
            case REJECT_SLOT_MSISDN -> platform.rejectSlot(in.str(), in.str(), in.i64(), in.bytes());
            case REJECT_SLOT_SIM -> platform.rejectSlot(in.str(), in.bytes(), in.i64(), in.bytes());
            case CONFIRM_ENDPOINT_CHANGE -> platform.confirmEndpointChange(in.str(), in.bytes(), in.i64(), in.bytes());
            case PREPARE_OTP -> ticket(out, platform.prepareOtp(in.str(), in.str(), in.i64()));
            case PREPARE_UNLOCK -> ticket(out, platform.prepareUnlock(in.str(), in.str(), in.i64()));
            case PREPARE_HANDOVER -> ticket(out, platform.prepareHandover(in.str(), in.bytes(), in.i64()));
            case DELIVER_PREPARED -> platform.deliverPrepared(in.str(), in.i64(), in.bytes());
            case REVOKE -> platform.revoke(in.str(), in.str(), in.i64(), in.bytes());
            case SEND_INBOX_TEXT -> platform.sendInboxText(in.str(), in.str(), in.str());
            case SLOT_STATE_MSISDN -> {
                Platform.SlotState s = platform.slotState(in.str(), in.i64());
                out.str(s == null ? null : s.name());
            }
            case SLOT_STATE_SIM -> {
                Platform.SlotState s = platform.slotState(in.bytes(), in.i64());
                out.str(s == null ? null : s.name());
            }
            case AUDIT -> out.strs(platform.audit());
            case MO -> moHandler.accept(in.str(), new Tpdu.Segment(in.bytes(), in.bytes()));
            case OUTBOX_ACK -> outbox.headMap(in.i64(), true).clear();
            default -> throw new IllegalArgumentException("unsupported operation " + op);
        }
        return out.done();
    }

    private static void ticket(Codec.Out out, Platform.Ticket t) {
        out.i64(t.id()).bytes(t.header()).bytes(t.keyHash());
    }

    private Platform.Webhook captureFor(String sender) {
        return e -> capture(new Outbound.Webhook(sender, applyingIndex + "." + (eventSeq++), e));
    }

    private void capture(Outbound o) {
        if (capturing == null) throw new IllegalStateException("platform output outside a command");
        capturing.add(o);
    }

    /** The platform's SMS connection inside the cluster: records instead of sending. */
    private final class CaptureGateway implements SmsGateway {
        @Override
        public void sendDataDownload(String from, String msisdn, List<Tpdu.Segment> segments) {
            capture(new Outbound.DataDownload(from, msisdn, List.copyOf(segments)));
        }

        @Override
        public void sendText(String from, String msisdn, String text) {
            capture(new Outbound.Text(from, msisdn, text));
        }

        @Override
        public void onMo(BiConsumer<String, Tpdu.Segment> handler) {
            moHandler = handler;
        }
    }
}
