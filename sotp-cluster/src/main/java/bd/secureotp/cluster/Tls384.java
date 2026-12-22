package bd.secureotp.cluster;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpClient;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.time.Duration;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.BCSSLEngine;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCSSLServerSocket;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;

/**
 * TLS 1.3 with a P-384 key exchange and AES-256-GCM, for every link between servers. A peer that offers less is refused.
 * Like the rest of this edition it is not safe against a large quantum computer.
 *
 * <p>Uses BouncyCastle's TLS, which can be held to one group and one cipher suite per context. The cluster's own certificates
 * have P-384 keys; those of public authorities, which a bank's web server may have, can still be P-256 or RSA.
 */
public final class Tls384 {
    private static final String[] GROUPS = {"secp384r1"}, SUITES = {"TLS_AES_256_GCM_SHA384"};
    /** Certificates: P-384 first, and the others public authorities still issue. */
    private static final String[] SIGNATURES = {"ecdsa_secp384r1_sha384", "ecdsa_secp256r1_sha256",
            "ed25519", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384"};
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final BouncyCastleJsseProvider JSSE = new BouncyCastleJsseProvider(BC);

    private Tls384() {}

    /**
     * A context that only ever negotiates TLS 1.3 with P-384 and AES-256.
     *
     * @param identity this side's key and certificate, or null for a client that has none
     * @param trust    who may be on the other side, or null for the public certificate authorities the JDK trusts
     */
    public static SSLContext context(KeyStore identity, char[] password, KeyStore trust) throws GeneralSecurityException {
        KeyManager[] km = null;
        if (identity != null) {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", JSSE);
            kmf.init(identity, password);
            km = kmf.getKeyManagers();
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", JSSE);
        tmf.init(trust);
        TrustManager[] tm = tmf.getTrustManagers();
        SSLContext inner = SSLContext.getInstance("TLSv1.3", JSSE);
        inner.init(km, tm, new SecureRandom());
        return new Limited384(inner);
    }

    /** An HTTP client for calls between servers: to an https URL. Trust as in {@link #context}. */
    public static HttpClient httpClient(KeyStore trust) {
        try {
            return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(3))
                    .followRedirects(HttpClient.Redirect.NEVER).sslContext(context(null, null, trust)).build();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("TLS is not available", e);
        }
    }

    /**
     * A TLS connection to a server that must prove its host name.
     *
     * @param tls from {@link #context}, or any other context for a server that cannot do that yet
     */
    public static Socket connect(SSLContext tls, String host, int port) throws IOException {
        Socket s = tls.getSocketFactory().createSocket();
        try {
            if (s instanceof BCSSLSocket bc) {
                BCSSLParameters p = bc.getParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                bc.setParameters(p);
                bc.setHost(host);
                s.connect(new java.net.InetSocketAddress(host, port), 5_000);
            } else {
                Socket tcp = new Socket();
                tcp.connect(new java.net.InetSocketAddress(host, port), 5_000);
                s = tls.getSocketFactory().createSocket(tcp, host, port, true);
                SSLParameters p = ((javax.net.ssl.SSLSocket) s).getSSLParameters();
                p.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
                p.setEndpointIdentificationAlgorithm("HTTPS");
                ((javax.net.ssl.SSLSocket) s).setSSLParameters(p);
            }
            s.setSoTimeout(5_000);
            ((javax.net.ssl.SSLSocket) s).startHandshake();
            s.setSoTimeout(0);
            return s;
        } catch (IOException | RuntimeException e) {
            s.close();
            throw e;
        }
    }

    /** For the JDK's HTTPS server: keep the context's own settings. */
    static HttpsConfigurator server(SSLContext tls) {
        return new HttpsConfigurator(tls) {
            @Override
            public void configure(HttpsParameters params) {
                params.setNeedClientAuth(false);
            }
        };
    }

    /** Hands out sockets and engines that are already limited to {@link #GROUPS}. */
    private static final class Limited384 extends SSLContext {
        Limited384(SSLContext inner) {
            super(new Spi(inner), JSSE, "TLSv1.3");
        }
    }

    private static final class Spi extends SSLContextSpi {
        private final SSLContext inner;

        Spi(SSLContext inner) {
            this.inner = inner;
        }

        private static BCSSLParameters limit(BCSSLParameters p) {
            p.setProtocols(new String[] {"TLSv1.3"});
            p.setCipherSuites(SUITES);
            p.setNamedGroups(GROUPS);
            p.setSignatureSchemes(SIGNATURES);
            return p;
        }

        private static SSLEngine limit(SSLEngine e) {
            BCSSLEngine bc = (BCSSLEngine) e;
            bc.setParameters(limit(bc.getParameters()));
            return e;
        }

        private static Socket limit(Socket s) {
            BCSSLSocket bc = (BCSSLSocket) s;
            bc.setParameters(limit(bc.getParameters()));
            return s;
        }

        @Override
        protected void engineInit(KeyManager[] km, TrustManager[] tm, SecureRandom sr) {
            throw new IllegalStateException("already initialised");
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return new LimitedEngine(inner.createSSLEngine());
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(String host, int port) {
            return new LimitedEngine(inner.createSSLEngine(host, port));
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return inner.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return inner.getClientSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            return inner.getDefaultSSLParameters();
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return inner.getSupportedSSLParameters();
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            SSLSocketFactory f = inner.getSocketFactory();
            return new SSLSocketFactory() {
                @Override
                public Socket createSocket() throws IOException {
                    return limit(f.createSocket());
                }

                @Override
                public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
                    return limit(f.createSocket(s, host, port, autoClose));
                }

                @Override
                public Socket createSocket(String host, int port) throws IOException {
                    return limit(f.createSocket(host, port));
                }

                @Override
                public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
                    return limit(f.createSocket(host, port, local, localPort));
                }

                @Override
                public Socket createSocket(InetAddress host, int port) throws IOException {
                    return limit(f.createSocket(host, port));
                }

                @Override
                public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
                    return limit(f.createSocket(host, port, local, localPort));
                }

                @Override
                public String[] getDefaultCipherSuites() {
                    return f.getDefaultCipherSuites();
                }

                @Override
                public String[] getSupportedCipherSuites() {
                    return f.getSupportedCipherSuites();
                }
            };
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            SSLServerSocketFactory f = inner.getServerSocketFactory();
            return new SSLServerSocketFactory() {
                @Override
                public ServerSocket createServerSocket() throws IOException {
                    return limit(f.createServerSocket());
                }

                @Override
                public ServerSocket createServerSocket(int port) throws IOException {
                    return limit(f.createServerSocket(port));
                }

                @Override
                public ServerSocket createServerSocket(int port, int backlog) throws IOException {
                    return limit(f.createServerSocket(port, backlog));
                }

                @Override
                public ServerSocket createServerSocket(int port, int backlog, InetAddress at) throws IOException {
                    return limit(f.createServerSocket(port, backlog, at));
                }

                @Override
                public String[] getDefaultCipherSuites() {
                    return f.getDefaultCipherSuites();
                }

                @Override
                public String[] getSupportedCipherSuites() {
                    return f.getSupportedCipherSuites();
                }
            };
        }

        private static ServerSocket limit(ServerSocket s) {
            BCSSLServerSocket bc = (BCSSLServerSocket) s;
            bc.setParameters(limit(bc.getParameters()));
            return s;
        }
    }

    /**
     * The JDK's HTTP client and server set their own parameters on an engine after it is created, and from JDK 20 that
     * resets the groups to the defaults, which would let a connection fall back to a smaller key exchange. This engine puts the limit back every time.
     */
    private static final class LimitedEngine extends SSLEngine {
        private final SSLEngine e;

        LimitedEngine(SSLEngine e) {
            super(e.getPeerHost(), e.getPeerPort());
            this.e = Spi.limit(e);
        }

        private static void limit(SSLEngine e) {
            Spi.limit(e);
        }

        @Override
        public void setSSLParameters(SSLParameters p) {
            e.setSSLParameters(p);
            limit(e);
        }

        @Override
        public SSLParameters getSSLParameters() {
            return e.getSSLParameters();
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] src, int off, int len, ByteBuffer dst) throws SSLException {
            return e.wrap(src, off, len, dst);
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dst, int off, int len) throws SSLException {
            return e.unwrap(src, dst, off, len);
        }

        @Override
        public Runnable getDelegatedTask() {
            return e.getDelegatedTask();
        }

        @Override
        public void closeInbound() throws SSLException {
            e.closeInbound();
        }

        @Override
        public boolean isInboundDone() {
            return e.isInboundDone();
        }

        @Override
        public void closeOutbound() {
            e.closeOutbound();
        }

        @Override
        public boolean isOutboundDone() {
            return e.isOutboundDone();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return e.getSupportedCipherSuites();
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return e.getEnabledCipherSuites();
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
            e.setEnabledCipherSuites(suites);
        }

        @Override
        public String[] getSupportedProtocols() {
            return e.getSupportedProtocols();
        }

        @Override
        public String[] getEnabledProtocols() {
            return e.getEnabledProtocols();
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
            e.setEnabledProtocols(new String[] {"TLSv1.3"});
        }

        @Override
        public SSLSession getSession() {
            return e.getSession();
        }

        @Override
        public SSLSession getHandshakeSession() {
            return e.getHandshakeSession();
        }

        @Override
        public void beginHandshake() throws SSLException {
            e.beginHandshake();
        }

        @Override
        public SSLEngineResult.HandshakeStatus getHandshakeStatus() {
            return e.getHandshakeStatus();
        }

        @Override
        public void setUseClientMode(boolean mode) {
            e.setUseClientMode(mode);
            limit(e);
        }

        @Override
        public boolean getUseClientMode() {
            return e.getUseClientMode();
        }

        @Override
        public void setNeedClientAuth(boolean need) {
            e.setNeedClientAuth(need);
        }

        @Override
        public boolean getNeedClientAuth() {
            return e.getNeedClientAuth();
        }

        @Override
        public void setWantClientAuth(boolean want) {
            e.setWantClientAuth(want);
        }

        @Override
        public boolean getWantClientAuth() {
            return e.getWantClientAuth();
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
            e.setEnableSessionCreation(flag);
        }

        @Override
        public boolean getEnableSessionCreation() {
            return e.getEnableSessionCreation();
        }

        @Override
        public String getApplicationProtocol() {
            return e.getApplicationProtocol();
        }

        @Override
        public String getHandshakeApplicationProtocol() {
            return e.getHandshakeApplicationProtocol();
        }
    }
}
