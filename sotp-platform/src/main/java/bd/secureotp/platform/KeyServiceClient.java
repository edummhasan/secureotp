package bd.secureotp.platform;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.ConcurrentLinkedDeque;

import bd.secureotp.protocol.Sop;

/**
 * {@link PlatformKeys} answered by the {@link KeyService} process on this machine.
 *
 * <p>If the service does not answer, the call waits and tries again. After the time limit it runs {@code onLost}, which in a
 * node ends the process: a node that went on without its keys would apply the same command differently from the others,
 * while one that stops simply hands over to them.
 */
public final class KeyServiceClient implements PlatformKeys, AutoCloseable {
    private interface Args {
        void write(DataOutputStream out) throws IOException;
    }

    private record Link(SocketChannel channel, DataInputStream in, DataOutputStream out) {}

    private final Path socket;
    private final Duration patience;
    private final Runnable onLost;
    private final ConcurrentLinkedDeque<Link> idle = new ConcurrentLinkedDeque<>();
    private volatile byte[] rootPub;
    private volatile boolean closed;

    public KeyServiceClient(Path socket, Duration patience, Runnable onLost) {
        this.socket = socket;
        this.patience = patience;
        this.onLost = onLost;
    }

    private byte[] ask(int op, Args args) {
        ByteArrayOutputStream question = new ByteArrayOutputStream();
        try {
            DataOutputStream q = new DataOutputStream(question);
            q.writeByte(op);
            args.write(q);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        long end = System.nanoTime() + patience.toNanos();
        while (true) {
            Link l = null;
            try {
                l = idle.poll();
                if (l == null) l = connect();
                l.out().writeInt(question.size());
                question.writeTo(l.out());
                l.out().flush();
                byte[] answer = KeyService.frame(l.in());
                idle.push(l);
                byte[] rest = java.util.Arrays.copyOfRange(answer, 1, answer.length);
                return switch (answer[0]) {
                    case 0 -> rest;
                    case 2 -> null;
                    default -> throw new IllegalArgumentException(new String(rest, StandardCharsets.UTF_8));
                };
            } catch (IOException e) {
                close(l);
                if (closed || System.nanoTime() > end) {
                    if (!closed) onLost.run();
                    throw new IllegalStateException("the key service at " + socket + " does not answer: " + e.getMessage(), e);
                }
                java.util.concurrent.locks.LockSupport.parkNanos(20_000_000);
            }
        }
    }

    private Link connect() throws IOException {
        SocketChannel c = SocketChannel.open(UnixDomainSocketAddress.of(socket));
        return new Link(c, new DataInputStream(new BufferedInputStream(Channels.newInputStream(c))),
                new DataOutputStream(new BufferedOutputStream(Channels.newOutputStream(c))));
    }

    private static void close(Link l) {
        if (l == null) return;
        try {
            l.channel().close();
        } catch (IOException ignored) {
            // already gone
        }
    }

    private static void bytes(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    private static void slot(DataOutputStream out, byte[] simId, long serviceId, int keyVersion) throws IOException {
        bytes(out, simId);
        out.writeLong(serviceId);
        out.writeInt(keyVersion);
    }

    @Override
    public byte[] rootPublicKey() {
        if (rootPub == null) rootPub = ask(KeyService.ROOT_PUB, o -> {});
        return rootPub.clone();
    }

    @Override
    public byte[] signCatalog(byte[] catalog) {
        return ask(KeyService.SIGN_CATALOG, o -> bytes(o, catalog));
    }

    @Override
    public byte[] signWebhook(byte[] message) {
        return ask(KeyService.SIGN_WEBHOOK, o -> bytes(o, message));
    }

    @Override
    public byte[] macToSim(byte[] simId, long serviceId, int keyVersion, byte[] message) {
        return ask(KeyService.MAC, o -> {
            slot(o, simId, serviceId, keyVersion);
            bytes(o, message);
        });
    }

    @Override
    public byte[] checkFromSim(byte[] simId, long serviceId, int keyVersion, byte[] messageWithMac) {
        return ask(KeyService.CHECK, o -> {
            slot(o, simId, serviceId, keyVersion);
            bytes(o, messageWithMac);
        });
    }

    @Override
    public byte[] sealNotice(byte[] simId, long serviceId, int keyVersion, Sop.Header header, byte[] body) {
        return ask(KeyService.SEAL, o -> {
            slot(o, simId, serviceId, keyVersion);
            bytes(o, header.encode());
            bytes(o, body);
        });
    }

    @Override
    public void bank(long serviceId, String name, byte[] bankPub, byte[] signature) {
        ask(KeyService.BANK, o -> {
            o.writeLong(serviceId);
            o.writeUTF(name);
            bytes(o, bankPub);
            bytes(o, signature);
        });
    }

    @Override
    public byte[] wrapSlotKey(byte[] simId, long serviceId, int keyVersion) {
        return ask(KeyService.WRAP, o -> slot(o, simId, serviceId, keyVersion));
    }

    @Override
    public byte[] storageKey() {
        return ask(KeyService.STORAGE_KEY, o -> {});
    }

    @Override
    public void close() {
        closed = true;
        for (Link l = idle.poll(); l != null; l = idle.poll()) close(l);
    }
}
