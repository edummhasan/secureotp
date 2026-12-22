package bd.secureotp.cluster.raft;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import bd.secureotp.cluster.NodeAccess;
import bd.secureotp.cluster.PlainText;
import bd.secureotp.cluster.PqTls;

/**
 * Request/response over TCP with plain JDK sockets.
 *
 * Frame: int length, long correlation id, then the {@link Wire} message. One long-lived connection per peer carries
 * many requests at once (multiplexed by correlation id), so a slow reply never blocks a heartbeat. Each connection
 * has one reader thread; writes are serialised on the connection. A broken connection fails its pending requests
 * at once and is re-opened on the next send. Optional mutual TLS: pass an SSLContext whose key manager holds the
 * node's certificate and whose trust manager holds the cluster CA ({@link PqTls}: hybrid post-quantum key exchange). The role in
 * the peer's certificate decides what it may send ({@link NodeAccess}); without TLS (loopback, lab) nothing is checked.
 */
public final class TcpTransport implements Transport {
    private static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger(TcpTransport.class.getName());
    private static final int MAX_FRAME = 32 * 1024 * 1024;
    /** Connections one node accepts at a time; a cluster and its clients need far fewer. */
    private static final int MAX_INBOUND = 256;
    private static final int HANDSHAKE_MS = 5_000;

    private final String self;
    private final Map<String, InetSocketAddress> addresses = new ConcurrentHashMap<>();
    private final SSLContext tls;
    private final Map<String, Connection> connections = new ConcurrentHashMap<>();
    private final ExecutorService threads = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "tcp-transport");
        t.setDaemon(true);
        return t;
    });
    private final AtomicInteger inbound = new AtomicInteger();
    private final AtomicLong correlation = new AtomicLong();
    private final AtomicBoolean closed = new AtomicBoolean();
    private volatile ServerSocket server;

    /**
     * @param self      this node's id (its listening address is addresses.get(self)); null for a client that only sends
     * @param addresses every node's address
     * @param tls       mutual TLS context, or null for plain TCP (loopback or lab only, see {@link PlainText})
     */
    public TcpTransport(String self, Map<String, InetSocketAddress> addresses, SSLContext tls) {
        this.self = self;
        this.addresses.putAll(addresses);
        this.tls = tls;
    }

    @Override
    public void serve(Function<RaftMessage, CompletableFuture<RaftMessage>> handler) {
        InetSocketAddress at = addresses.get(self);
        if (at == null) throw new IllegalStateException("no address for " + self);
        if (tls == null) PlainText.require(at, "the node port (whoever reaches it can run any platform call)");
        long end = System.nanoTime() + 5_000_000_000L;
        while (true) {
            try {
                server = bind(at);
                break;
            } catch (java.net.BindException e) {
                // The port can be held for a moment (an outgoing connection's ephemeral port, a socket still closing).
                if (System.nanoTime() > end) throw new IllegalStateException("cannot listen on " + at + ": " + e.getMessage(), e);
                sleepQuietly(50);
            } catch (IOException e) {
                throw new IllegalStateException("cannot listen on " + at + ": " + e.getMessage(), e);
            }
        }
        threads.execute(() -> acceptLoop(handler));
    }

    @Override
    public void updateAddresses(Map<String, String> next) {
        for (Map.Entry<String, String> e : next.entrySet()) {
            if (e.getKey().equals(self) || e.getValue() == null || e.getValue().isBlank()) continue;
            InetSocketAddress a = parse(e.getValue());
            InetSocketAddress before = addresses.put(e.getKey(), a);
            if (before != null && !before.equals(a)) {
                Connection c = connections.get(e.getKey());
                if (c != null) c.fail(new IOException("address changed"));
            }
        }
    }

    /** "host:port" to an address. */
    public static InetSocketAddress parse(String hostPort) {
        int colon = hostPort.lastIndexOf(':');
        if (colon < 1) throw new IllegalArgumentException("expected host:port, got " + hostPort);
        return new InetSocketAddress(hostPort.substring(0, colon), Integer.parseInt(hostPort.substring(colon + 1)));
    }

    private ServerSocket bind(InetSocketAddress at) throws IOException {
        ServerSocket s;
        if (tls != null) {
            SSLServerSocket ss = (SSLServerSocket) tls.getServerSocketFactory().createServerSocket();
            ss.setNeedClientAuth(true);
            s = ss;
        } else {
            s = new ServerSocket();
        }
        try {
            s.setReuseAddress(true);
            s.bind(at);
            return s;
        } catch (IOException e) {
            s.close();
            throw e;
        }
    }

    /** The port actually bound (useful with port 0 in tests). */
    public int localPort() {
        return server.getLocalPort();
    }

    private void acceptLoop(Function<RaftMessage, CompletableFuture<RaftMessage>> handler) {
        while (!closed.get()) {
            Socket s;
            try {
                s = server.accept();
            } catch (IOException e) {
                if (!closed.get()) sleepQuietly(50);
                continue;
            }
            if (inbound.incrementAndGet() > MAX_INBOUND) {
                inbound.decrementAndGet();
                closeQuietly(s);
                continue;
            }
            threads.execute(() -> {
                try {
                    serveConnection(s, handler);
                } finally {
                    inbound.decrementAndGet();
                }
            });
        }
    }

    private void serveConnection(Socket s, Function<RaftMessage, CompletableFuture<RaftMessage>> handler) {
        try (s) {
            s.setTcpNoDelay(true);
            NodeAccess peer = null;
            if (s instanceof SSLSocket ssl) {                     // prove who you are before anything is read, and soon
                s.setSoTimeout(HANDSHAKE_MS);
                ssl.startHandshake();
                s.setSoTimeout(0);
                peer = role(ssl);
            }
            DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
            while (!closed.get()) {
                int len = in.readInt();
                if (len < 8 || len > MAX_FRAME) throw new IOException("bad frame length " + len);
                long id = in.readLong();
                byte[] body = in.readNBytes(len - 8);          // grows as data arrives, not up front
                if (body.length != len - 8) throw new EOFException();
                RaftMessage request;
                try {
                    request = Wire.decode(body);
                } catch (IllegalArgumentException e) {
                    return;                                       // garbage: drop the connection
                }
                CompletableFuture<RaftMessage> f;
                try {
                    if (peer != null) peer.check(request);
                    f = handler.apply(request);
                } catch (RuntimeException e) {
                    f = CompletableFuture.completedFuture(RaftMessage.ClientReply.error(e));
                }
                f.whenComplete((reply, err) -> {
                    RaftMessage r = err != null ? RaftMessage.ClientReply.error(err) : reply;
                    writeFrame(out, id, Wire.encode(r));
                });
            }
        } catch (IOException e) {
            // peer went away
        } catch (SecurityException e) {
            LOG.warning("refused " + s.getRemoteSocketAddress() + ": " + e.getMessage());
        }
    }

    private static NodeAccess role(SSLSocket s) throws IOException {
        return NodeAccess.of((java.security.cert.X509Certificate) s.getSession().getPeerCertificates()[0]);
    }

    private static void writeFrame(DataOutputStream out, long id, byte[] body) {
        synchronized (out) {
            try {
                out.writeInt(body.length + 8);
                out.writeLong(id);
                out.write(body);
                out.flush();
            } catch (IOException e) {
                // the reader side notices and cleans up
            }
        }
    }

    @Override
    public CompletableFuture<RaftMessage> send(String nodeId, RaftMessage request, Duration timeout) {
        if (closed.get()) return CompletableFuture.failedFuture(new IOException("transport closed"));
        Connection c;
        try {
            c = connection(nodeId, timeout);
        } catch (IOException e) {
            return CompletableFuture.failedFuture(e);
        }
        long id = correlation.incrementAndGet();
        CompletableFuture<RaftMessage> f = new CompletableFuture<>();
        c.pending.put(id, f);
        byte[] body = Wire.encode(request);
        synchronized (c.out) {
            try {
                c.out.writeInt(body.length + 8);
                c.out.writeLong(id);
                c.out.write(body);
                c.out.flush();
            } catch (IOException e) {
                c.fail(e);
            }
        }
        return f.orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS).whenComplete((r, e) -> c.pending.remove(id));
    }

    private Connection connection(String nodeId, Duration timeout) throws IOException {
        Connection c = connections.get(nodeId);
        if (c != null && !c.dead) return c;
        InetSocketAddress at = addresses.get(nodeId);
        if (at == null) throw new IOException("unknown node " + nodeId);
        synchronized (this) {
            c = connections.get(nodeId);
            if (c != null && !c.dead) return c;
            Socket s = tls != null ? tls.getSocketFactory().createSocket() : new Socket();
            try {
                s.connect(at, (int) Math.max(100, Math.min(timeout.toMillis(), 2000)));
                s.setTcpNoDelay(true);
                if (s instanceof SSLSocket ssl) {
                    s.setSoTimeout(HANDSHAKE_MS);
                    ssl.startHandshake();
                    s.setSoTimeout(0);
                    if (!role(ssl).isNode(nodeId)) throw new IOException("the server at " + at + " is not node " + nodeId);
                }
            } catch (IOException | SecurityException e) {
                s.close();
                throw e instanceof IOException io ? io : new IOException(e.getMessage(), e);
            }
            Connection fresh = new Connection(nodeId, s);
            connections.put(nodeId, fresh);
            threads.execute(fresh::readLoop);
            return fresh;
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) return;
        try {
            if (server != null) server.close();
        } catch (IOException ignored) {
        }
        for (Connection c : connections.values()) c.fail(new SocketException("transport closed"));
        threads.shutdownNow();
    }

    private static void closeQuietly(Socket s) {
        try {
            s.close();
        } catch (IOException ignored) {
        }
    }

    private static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private final class Connection {
        final String nodeId;
        final Socket socket;
        final DataOutputStream out;
        final DataInputStream in;
        final Map<Long, CompletableFuture<RaftMessage>> pending = new ConcurrentHashMap<>();
        volatile boolean dead;

        Connection(String nodeId, Socket socket) throws IOException {
            this.nodeId = nodeId;
            this.socket = socket;
            this.out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            this.in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        }

        void readLoop() {
            try {
                while (!dead) {
                    int len = in.readInt();
                    if (len < 8 || len > MAX_FRAME) throw new IOException("bad frame length " + len);
                    long id = in.readLong();
                    byte[] body = in.readNBytes(len - 8);          // grows as data arrives, not up front
                    if (body.length != len - 8) throw new EOFException();
                    CompletableFuture<RaftMessage> f = pending.remove(id);
                    if (f != null) {
                        try {
                            f.complete(Wire.decode(body));
                        } catch (IllegalArgumentException e) {
                            f.completeExceptionally(e);
                        }
                    }
                }
            } catch (IOException e) {
                fail(e);
            }
        }

        void fail(IOException e) {
            dead = true;
            connections.remove(nodeId, this);
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            for (CompletableFuture<RaftMessage> f : pending.values()) f.completeExceptionally(e);
            pending.clear();
        }
    }
}
