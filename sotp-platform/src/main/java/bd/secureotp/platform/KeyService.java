package bd.secureotp.platform;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import jdk.net.ExtendedSocketOptions;

import bd.secureotp.protocol.Sop;

/**
 * The small process beside each platform node that is the only one with the platform's master key. It listens on a Unix socket, so there is no
 * network port to attack, and answers the questions of {@link PlatformKeys} and nothing else: no key ever leaves it, except
 * the one for the node's own files.
 *
 * <p>Run it as an operating-system user of its own, started by {@link KeyServiceMain}. Only the platform's user may connect.
 *
 * <p>Frame: length (4) | operation (1) | arguments. Answer: length (4) | 0 and the result, or 1 and the reason.
 */
public final class KeyService implements AutoCloseable {
    static final int ROOT_PUB = 1, SIGN_CATALOG = 2, SIGN_WEBHOOK = 3, MAC = 4, CHECK = 5, SEAL = 6, BANK = 7, WRAP = 8, STORAGE_KEY = 9;
    static final int MAX_FRAME = 1 << 20;
    private static final int MAX_CONNECTIONS = 64;

    private final PlatformKeys keys;
    private final Path socket;
    private final Set<String> users;
    private final ServerSocketChannel server;
    private final Set<SocketChannel> open = ConcurrentHashMap.newKeySet();
    private final AtomicInteger count = new AtomicInteger();
    private final ExecutorService threads = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "key-service");
        t.setDaemon(true);
        return t;
    });

    /**
     * @param socket where to listen; the directory must belong to this process's user
     * @param client the operating-system user the platform runs as, or null if it is this process's own user (lab)
     */
    public KeyService(PlatformKeys keys, Path socket, String client) throws IOException {
        this.keys = keys;
        this.socket = socket;
        String me = System.getProperty("user.name");
        users = client == null ? Set.of(me) : Set.of(me, client);
        if (Files.exists(socket)) {
            try (SocketChannel probe = SocketChannel.open(UnixDomainSocketAddress.of(socket))) {
                throw new IOException("a key service is already running at " + socket);
            } catch (java.net.ConnectException stale) {
                Files.delete(socket);                                   // left behind by a crash
            }
        }
        server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        server.bind(UnixDomainSocketAddress.of(socket));
        Files.setPosixFilePermissions(socket, PosixFilePermissions.fromString(client == null ? "rw-------" : "rw-rw----"));
        threads.execute(this::accept);
    }

    private void accept() {
        while (server.isOpen()) {
            try {
                SocketChannel c = server.accept();
                if (count.get() >= MAX_CONNECTIONS || !users.contains(c.getOption(ExtendedSocketOptions.SO_PEERCRED).user().getName())) {
                    c.close();
                    continue;
                }
                count.incrementAndGet();
                open.add(c);
                threads.execute(() -> serve(c));
            } catch (IOException e) {
                if (!server.isOpen()) return;
            }
        }
    }

    private void serve(SocketChannel c) {
        try (c) {
            DataInputStream in = new DataInputStream(new BufferedInputStream(Channels.newInputStream(c)));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Channels.newOutputStream(c)));
            while (true) {
                byte[] question = frame(in), answer;
                byte status = 0;
                try {
                    answer = answer(question);
                } catch (IllegalArgumentException e) {
                    status = 1;
                    answer = String.valueOf(e.getMessage()).getBytes(StandardCharsets.UTF_8);
                }
                if (answer == null) status = 2;                          // "does not verify"
                out.writeInt(1 + (answer == null ? 0 : answer.length));
                out.writeByte(status);
                if (answer != null) out.write(answer);
                out.flush();
            }
        } catch (IOException | RuntimeException e) {
            // the platform went away, sent garbage, or the HSM failed: it connects and asks again
        } finally {
            open.remove(c);
            count.decrementAndGet();
        }
    }

    static byte[] frame(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 1 || n > MAX_FRAME) throw new IOException("bad length " + n);
        byte[] b = in.readNBytes(n);
        if (b.length != n) throw new EOFException();
        return b;
    }

    private byte[] answer(byte[] question) throws IOException {
        DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(question));
        int op = in.readUnsignedByte();
        return switch (op) {
            case ROOT_PUB -> keys.rootPublicKey();
            case STORAGE_KEY -> keys.storageKey();
            case SIGN_CATALOG -> keys.signCatalog(bytes(in));
            case SIGN_WEBHOOK -> keys.signWebhook(bytes(in));
            case MAC -> keys.macToSim(bytes(in), in.readLong(), in.readInt(), bytes(in));
            case CHECK -> keys.checkFromSim(bytes(in), in.readLong(), in.readInt(), bytes(in));
            case SEAL -> keys.sealNotice(bytes(in), in.readLong(), in.readInt(), Sop.Header.decode(bytes(in)), bytes(in));
            case WRAP -> keys.wrapSlotKey(bytes(in), in.readLong(), in.readInt());
            case BANK -> {
                keys.bank(in.readLong(), in.readUTF(), bytes(in), bytes(in));
                yield new byte[0];
            }
            default -> throw new IllegalArgumentException("unknown question " + op);
        };
    }

    private static byte[] bytes(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > in.available()) throw new IOException("bad length " + n);
        return in.readNBytes(n);
    }

    @Override
    public void close() throws IOException {
        server.close();
        for (SocketChannel c : open) c.close();
        threads.shutdownNow();
        Files.deleteIfExists(socket);
    }
}
