package bd.secureotp.smppsim;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import org.jsmpp.bean.BindType;
import org.jsmpp.bean.CancelBroadcastSm;
import org.jsmpp.bean.CancelSm;
import org.jsmpp.bean.DataCodings;
import org.jsmpp.bean.DataSm;
import org.jsmpp.bean.ESMClass;
import org.jsmpp.bean.NumberingPlanIndicator;
import org.jsmpp.bean.OptionalParameter;
import org.jsmpp.bean.QueryBroadcastSm;
import org.jsmpp.bean.QuerySm;
import org.jsmpp.bean.RegisteredDelivery;
import org.jsmpp.bean.ReplaceSm;
import org.jsmpp.bean.SubmitMulti;
import org.jsmpp.bean.SubmitSm;
import org.jsmpp.bean.BroadcastSm;
import org.jsmpp.bean.TypeOfNumber;
import org.jsmpp.extra.ProcessRequestException;
import org.jsmpp.extra.SessionState;
import org.jsmpp.session.BindRequest;
import org.jsmpp.session.BroadcastSmResult;
import org.jsmpp.session.DataSmResult;
import org.jsmpp.session.QueryBroadcastSmResult;
import org.jsmpp.session.QuerySmResult;
import org.jsmpp.session.SMPPServerSession;
import org.jsmpp.session.SMPPServerSessionListener;
import org.jsmpp.session.ServerMessageReceiverListener;
import org.jsmpp.session.Session;
import org.jsmpp.session.SubmitMultiResult;
import org.jsmpp.session.SubmitSmResult;
import org.jsmpp.session.connection.Connection;
import org.jsmpp.session.connection.ServerConnection;
import org.jsmpp.session.connection.ServerConnectionFactory;
import org.jsmpp.session.connection.socket.SocketConnection;
import org.jsmpp.util.MessageId;

import bd.secureotp.protocol.Hex;

/**
 * SMPP 3.4 front end of the lab SMSC. The platform binds as a transceiver, sends submit_sm (binary,
 * protocol_id 0x7F, data_coding 0xF6, UDHI) and receives MO messages as deliver_sm. Same interface an operator
 * SMSC, an aggregator or OsmoMSC's SMPP port offers, so the platform code does not change at tier 3.
 */
public final class SmppSmscServer implements AutoCloseable {
    private final Smsc smsc;
    private final String systemId;
    private final String password;
    private final SMPPServerSessionListener listener;
    private final List<SMPPServerSession> sessions = new CopyOnWriteArrayList<>();
    private final AtomicLong ids = new AtomicLong(1);
    private final Thread acceptor;
    private volatile boolean running = true;

    public SmppSmscServer(Smsc smsc, int port, String systemId, String password) throws IOException {
        this(smsc, port, systemId, password, null);
    }

    /** @param tls the server's certificate and key, or null for plain TCP */
    public SmppSmscServer(Smsc smsc, int port, String systemId, String password, javax.net.ssl.SSLContext tls) throws IOException {
        this.smsc = smsc;
        this.systemId = systemId;
        this.password = password;
        this.listener = tls == null ? new SMPPServerSessionListener(port) : new SMPPServerSessionListener(port, new TlsPort(tls));
        this.listener.setMessageReceiverListener(new Receiver());
        smsc.onMo(this::deliverMo);
        acceptor = new Thread(this::acceptLoop, "smpp-acceptor");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    private record TlsPort(javax.net.ssl.SSLContext tls) implements ServerConnectionFactory {
        @Override
        public ServerConnection listen(int port) throws IOException {
            return listen(port, 0, 0);
        }

        @Override
        public ServerConnection listen(int port, int timeout) throws IOException {
            return listen(port, timeout, 0);
        }

        @Override
        public ServerConnection listen(int port, int timeout, int backlog) throws IOException {
            java.net.ServerSocket s = tls.getServerSocketFactory().createServerSocket(port, backlog);
            s.setSoTimeout(timeout);
            return overTls(s);
        }
    }

    private static ServerConnection overTls(java.net.ServerSocket s) {
        return new ServerConnection() {
            @Override
            public Connection accept() throws IOException {
                return new SocketConnection(s.accept());
            }

            @Override
            public int getSoTimeout() throws IOException {
                return s.getSoTimeout();
            }

            @Override
            public void setSoTimeout(int ms) throws IOException {
                s.setSoTimeout(ms);
            }

            @Override
            public void close() throws IOException {
                s.close();
            }
        };
    }

    public int port() {
        return listener.getPort();
    }

    private void acceptLoop() {
        while (running) {
            try {
                SMPPServerSession session = listener.accept();
                Thread t = new Thread(() -> bind(session), "smpp-bind");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                if (running) System.err.println("SMPP accept failed: " + e);
            }
        }
    }

    private void bind(SMPPServerSession session) {
        try {
            BindRequest req = session.waitForBind(10_000);
            if (!systemId.equals(req.getSystemId()) || !password.equals(req.getPassword())) {
                req.reject(0x0E);                              // ESME_RINVPASWD
                return;
            }
            req.accept("sotp-lab-smsc");
            if (req.getBindType() != BindType.BIND_TX) sessions.add(session);
        } catch (Exception e) {
            System.err.println("SMPP bind failed: " + e);
        }
    }

    private void deliverMo(Smsc.Mo mo) {
        byte[] ud = mo.udh().length == 0 ? mo.payload() : Hex.concat(new byte[] {(byte) mo.udh().length}, mo.udh(), mo.payload());
        for (SMPPServerSession s : sessions) {
            if (!s.getSessionState().isBound()) continue;
            try {
                s.deliverShortMessage("", TypeOfNumber.UNKNOWN, NumberingPlanIndicator.UNKNOWN, mo.from(),
                        TypeOfNumber.UNKNOWN, NumberingPlanIndicator.UNKNOWN, mo.to(),
                        new ESMClass(mo.udh().length > 0 ? 0x40 : 0x00), (byte) 0, (byte) 0, new RegisteredDelivery(0),
                        DataCodings.newInstance((byte) mo.dcs()), ud);
                return;
            } catch (Exception e) {
                System.err.println("deliver_sm failed: " + e);
            }
        }
    }

    private final class Receiver implements ServerMessageReceiverListener {
        @Override
        public SubmitSmResult onAcceptSubmitSm(SubmitSm sm, SMPPServerSession source) throws ProcessRequestException {
            byte[] ud = sm.getShortMessage();
            byte[] udh = new byte[0];
            byte[] payload = ud;
            if ((sm.getEsmClass() & 0x40) != 0) {
                int l = ud[0] & 0xFF;
                udh = Hex.slice(ud, 1, 1 + l);
                payload = Hex.slice(ud, 1 + l, ud.length);
            }
            smsc.submitMt(sm.getSourceAddr(), sm.getDestAddress(), sm.getProtocolId() & 0xFF, sm.getDataCoding() & 0xFF, udh, payload);
            try {
                return new SubmitSmResult(new MessageId(Long.toHexString(ids.getAndIncrement())), new OptionalParameter[0]);
            } catch (org.jsmpp.PDUStringException e) {
                throw new ProcessRequestException(e.getMessage(), 0x08);
            }
        }

        @Override
        public SubmitMultiResult onAcceptSubmitMulti(SubmitMulti m, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public QuerySmResult onAcceptQuerySm(QuerySm q, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public void onAcceptReplaceSm(ReplaceSm r, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public void onAcceptCancelSm(CancelSm c, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public BroadcastSmResult onAcceptBroadcastSm(BroadcastSm b, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public void onAcceptCancelBroadcastSm(CancelBroadcastSm c, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public QueryBroadcastSmResult onAcceptQueryBroadcastSm(QueryBroadcastSm q, SMPPServerSession s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }

        @Override
        public DataSmResult onAcceptDataSm(DataSm d, Session s) throws ProcessRequestException {
            throw new ProcessRequestException("not supported", 0x03);
        }
    }

    @Override
    public void close() throws IOException {
        running = false;
        listener.close();                                      // first, so that nobody comes back while we hang up
        for (SMPPServerSession s : sessions) {
            if (s.getSessionState() != SessionState.CLOSED) s.unbindAndClose();
        }
        try {
            acceptor.join(2_000);                              // the port is free only once accept() has returned
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
