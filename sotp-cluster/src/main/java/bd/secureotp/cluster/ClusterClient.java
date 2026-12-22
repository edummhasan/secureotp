package bd.secureotp.cluster;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import bd.secureotp.cluster.raft.RaftMessage;
import bd.secureotp.cluster.raft.Transport;
import bd.secureotp.platform.Platform;
import bd.secureotp.platform.PlatformApi;

/**
 * The platform API, served by a cluster. Drop-in for {@link Platform}: a bank written against {@link PlatformApi}
 * does not know whether it talks to one process or to five nodes.
 *
 * <p>Fail-over is automatic: the client remembers the leader, follows "not leader" hints, tries the other nodes when
 * one does not answer, and backs off (with jitter) when the cluster is electing or busy. Every call has a unique
 * (client id, sequence number); a retried call returns the first execution's result instead of running again,
 * so retrying is always safe, even for calls that send an SMS. Thread-safe: many threads may share one client.
 */
public final class ClusterClient implements PlatformApi, AutoCloseable {
    private final Transport transport;
    private final java.util.concurrent.CopyOnWriteArrayList<String> nodes;
    private final WebhookResolver.Directory webhooks;
    private final Duration attemptTimeout;
    private final Duration callTimeout;
    private final String clientId = "client@" + UUID.randomUUID();
    private final AtomicLong seq = new AtomicLong();
    private final AtomicInteger roundRobin = new AtomicInteger();
    private volatile String leader;

    /**
     * @param webhooks where registerSender puts the bank's webhook object (lab cluster in one JVM), or null when
     *                 the nodes are configured with the banks' webhook URLs instead
     */
    public ClusterClient(Transport transport, List<String> nodes, WebhookResolver.Directory webhooks) {
        this(transport, nodes, webhooks, Duration.ofSeconds(3), Duration.ofSeconds(20));
    }

    public ClusterClient(Transport transport, List<String> nodes, WebhookResolver.Directory webhooks,
                         Duration attemptTimeout, Duration callTimeout) {
        this.transport = transport;
        this.nodes = new java.util.concurrent.CopyOnWriteArrayList<>(nodes);
        this.webhooks = webhooks;
        this.attemptTimeout = attemptTimeout;
        this.callTimeout = callTimeout;
    }

    /** The node this client currently believes is the leader (null before the first call). */
    public String knownLeader() {
        return leader;
    }

    // ------------------------------------------------------------------ the call loop

    private Codec.In call(Op op, Consumer<Codec.Out> args) {
        Codec.Out out = new Codec.Out().str(clientId).i64(seq.incrementAndGet()).u8(op.code);
        args.accept(out);
        byte[] body = out.done();
        return new Codec.In(send(op.readOnly() ? new RaftMessage.ClientQuery(body) : new RaftMessage.ClientCommand(body)));
    }

    /**
     * Adds a node to the running cluster: it joins as a learner, catches up, then becomes a voter.
     * Start the new node first (with an empty bootstrap config: ClusterNodeMain --join).
     */
    public void addNode(String nodeId, String hostPort) {
        send(new RaftMessage.AdminRequest("add", nodeId, hostPort));
        transport.updateAddresses(java.util.Map.of(nodeId, hostPort)); // the client can now reach (and follow) it
        nodes.addIfAbsent(nodeId);
    }

    /** Removes a node from the cluster (it may be the leader: a new one is elected). Then stop that node. */
    public void removeNode(String nodeId) {
        send(new RaftMessage.AdminRequest("remove", nodeId, null));
        if (nodes.size() > 1) nodes.remove(nodeId);
        if (nodeId.equals(leader)) leader = null;
    }

    private byte[] send(RaftMessage cmd) {
        long end = System.nanoTime() + callTimeout.toNanos();
        long backoff = 10;
        String lastProblem = "no node answered";
        while (System.nanoTime() < end) {
            String node = leader != null ? leader : nodes.get(Math.floorMod(roundRobin.getAndIncrement(), nodes.size()));
            RaftMessage r;
            try {
                r = transport.send(node, cmd, attemptTimeout).get(attemptTimeout.toMillis() + 500, TimeUnit.MILLISECONDS);
            } catch (ExecutionException | TimeoutException e) {
                lastProblem = node + ": " + (e.getCause() != null ? e.getCause() : e);
                leader = null;
                backoff = sleep(backoff);
                continue;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("interrupted", e);
            }
            if (!(r instanceof RaftMessage.ClientReply reply)) {
                lastProblem = node + " sent " + r;
                leader = null;
                continue;
            }
            switch (reply.status()) {
                case OK -> {
                    leader = node;
                    return reply.result() == null ? new byte[0] : reply.result();
                }
                case ERROR -> {
                    leader = node;
                    throw Codec.rebuild(reply.errorType(), reply.errorMessage());
                }
                case NOT_LEADER -> {
                    String hint = reply.leaderHint();
                    leader = hint != null && nodes.contains(hint) && !hint.equals(node) ? hint : null;
                    lastProblem = node + " is not the leader";
                    if (leader == null) backoff = sleep(backoff);
                }
                case BUSY -> {
                    lastProblem = node + " busy: " + reply.errorMessage();
                    backoff = sleep(backoff * 2);
                }
            }
        }
        throw new ClusterUnavailableException("platform cluster unavailable (" + lastProblem + ")");
    }

    private static long sleep(long ms) {
        try {
            Thread.sleep(ms + ThreadLocalRandom.current().nextLong(ms + 1));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
        return Math.min(ms * 2, 400);
    }

    private static Platform.SlotState state(String s) {
        return s == null ? null : Platform.SlotState.valueOf(s);
    }

    // ------------------------------------------------------------------ PlatformApi

    @Override
    public void registerSender(String senderId, String displayName, byte[] institutionPub, byte[] entrySignature, List<Long> serviceIds,
                               Platform.Webhook webhook) {
        if (webhooks != null && webhook != null) webhooks.put(senderId, webhook);
        call(Op.REGISTER_SENDER, o -> o.str(senderId).str(displayName).bytes(institutionPub).bytes(entrySignature).longs(serviceIds));
    }

    @Override
    public void rekeySender(String senderId, byte[] institutionPub, byte[] entrySignature) {
        call(Op.REKEY_SENDER, o -> o.str(senderId).bytes(institutionPub).bytes(entrySignature));
    }

    @Override
    public List<byte[]> entrySignatures() {
        Codec.In in = call(Op.ENTRY_SIGNATURES, o -> {});
        List<byte[]> all = new java.util.ArrayList<>();
        for (int n = in.i32(); n > 0; n--) all.add(in.bytes());
        return all;
    }

    @Override
    public void sendCatalogEntry(String msisdn, byte[] message) {
        call(Op.SEND_CATALOG_ENTRY, o -> o.str(msisdn).bytes(message));
    }

    @Override
    public void setWordingMode(String senderId, Platform.WordingMode mode) {
        call(Op.SET_WORDING, o -> o.str(senderId).str(mode.name()));
    }

    @Override
    public Platform.WordingMode wordingMode(String senderId) {
        return Platform.WordingMode.valueOf(call(Op.WORDING_MODE, o -> o.str(senderId)).str());
    }

    @Override
    public byte[][] signedCatalog() {
        Codec.In in = call(Op.SIGNED_CATALOG, o -> {});
        return new byte[][] {in.bytes(), in.bytes()};
    }

    @Override
    public byte[] rootPublicKey() {
        return call(Op.ROOT_PUB, o -> {}).bytes();
    }

    @Override
    public void provisionSim(String msisdn, byte[] simId) {
        call(Op.PROVISION_SIM, o -> o.str(msisdn).bytes(simId));
    }

    @Override
    public byte[] currentSim(String msisdn) {
        return call(Op.CURRENT_SIM, o -> o.str(msisdn)).bytes();
    }

    @Override
    public long startRegistration(String senderId, String msisdn, long serviceId) {
        return startRegistration(senderId, msisdn, serviceId, msisdn);
    }

    @Override
    public long startRegistration(String senderId, String msisdn, long serviceId, String accountRef) {
        return call(Op.START_REGISTRATION, o -> o.str(senderId).str(msisdn).i64(serviceId).str(accountRef)).i64();
    }

    @Override
    public byte[] activationToSign(String senderId, long regId, String hint, int policy) {
        return call(Op.ACTIVATION_TO_SIGN, o -> o.str(senderId).i64(regId).str(hint).i32(policy)).bytes();
    }

    @Override
    public byte[] registrationSim(String senderId, long regId) {
        return call(Op.REGISTRATION_SIM, o -> o.str(senderId).i64(regId)).bytes();
    }

    @Override
    public void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy) {
        call(Op.INSTITUTION_CONFIRM, o -> o.str(senderId).i64(regId).bytes(signature).str(hint).i32(policy));
    }

    @Override
    public Platform.SlotState confirmSlot(String senderId, String msisdn, long serviceId, byte[] confirmTag) {
        return state(call(Op.CONFIRM_SLOT_MSISDN, o -> o.str(senderId).str(msisdn).i64(serviceId).bytes(confirmTag)).str());
    }

    @Override
    public Platform.SlotState confirmSlot(String senderId, byte[] simId, long serviceId, byte[] confirmTag) {
        return state(call(Op.CONFIRM_SLOT_SIM, o -> o.str(senderId).bytes(simId).i64(serviceId).bytes(confirmTag)).str());
    }

    @Override
    public void rejectSlot(String senderId, String msisdn, long serviceId, byte[] tags) {
        call(Op.REJECT_SLOT_MSISDN, o -> o.str(senderId).str(msisdn).i64(serviceId).bytes(tags));
    }

    @Override
    public void rejectSlot(String senderId, byte[] simId, long serviceId, byte[] tags) {
        call(Op.REJECT_SLOT_SIM, o -> o.str(senderId).bytes(simId).i64(serviceId).bytes(tags));
    }

    @Override
    public Platform.Ticket prepareHandover(String senderId, byte[] simId, long serviceId) {
        return ticket(call(Op.PREPARE_HANDOVER, o -> o.str(senderId).bytes(simId).i64(serviceId)));
    }

    @Override
    public void confirmEndpointChange(String senderId, byte[] simId, long serviceId, byte[] movedTag) {
        call(Op.CONFIRM_ENDPOINT_CHANGE, o -> o.str(senderId).bytes(simId).i64(serviceId).bytes(movedTag));
    }

    @Override
    public Platform.Ticket prepareOtp(String senderId, String msisdn, long serviceId) {
        return ticket(call(Op.PREPARE_OTP, o -> o.str(senderId).str(msisdn).i64(serviceId)));
    }

    @Override
    public Platform.Ticket prepareUnlock(String senderId, String msisdn, long serviceId) {
        return ticket(call(Op.PREPARE_UNLOCK, o -> o.str(senderId).str(msisdn).i64(serviceId)));
    }

    private static Platform.Ticket ticket(Codec.In in) {
        return new Platform.Ticket(in.i64(), in.bytes(), in.bytes());
    }

    @Override
    public boolean ownsService(String senderId, long serviceId) {
        return call(Op.OWNS_SERVICE, o -> o.str(senderId).i64(serviceId)).bool();
    }

    @Override
    public void deliverPrepared(String senderId, long ticketId, byte[] message) {
        call(Op.DELIVER_PREPARED, o -> o.str(senderId).i64(ticketId).bytes(message));
    }

    @Override
    public void revoke(String senderId, String msisdn, long serviceId, byte[] tag) {
        call(Op.REVOKE, o -> o.str(senderId).str(msisdn).i64(serviceId).bytes(tag));
    }

    @Override
    public void sendInboxText(String senderId, String msisdn, String text) {
        call(Op.SEND_INBOX_TEXT, o -> o.str(senderId).str(msisdn).str(text));
    }

    @Override
    public Platform.SlotState slotState(String msisdn, long serviceId) {
        return state(call(Op.SLOT_STATE_MSISDN, o -> o.str(msisdn).i64(serviceId)).str());
    }

    @Override
    public Platform.SlotState slotState(byte[] simId, long serviceId) {
        return state(call(Op.SLOT_STATE_SIM, o -> o.bytes(simId).i64(serviceId)).str());
    }

    @Override
    public List<String> audit() {
        return call(Op.AUDIT, o -> {}).strs();
    }

    @Override
    public void close() {
        transport.close();
    }
}
