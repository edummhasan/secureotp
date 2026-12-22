package bd.secureotp.cluster;

import java.util.List;
import java.util.function.BiConsumer;
import java.util.logging.Logger;

import bd.secureotp.platform.SmsGateway;
import bd.secureotp.protocol.Tpdu;

/** An SMS connection that only logs what it would send: for running nodes without an SMSC. */
public final class LoggingSmsGateway implements SmsGateway {
    private static final Logger LOG = Logger.getLogger(LoggingSmsGateway.class.getName());
    private final String nodeId;

    public LoggingSmsGateway(String nodeId) {
        this.nodeId = nodeId;
    }

    @Override
    public void sendDataDownload(String from, String msisdn, List<Tpdu.Segment> segments) {
        LOG.info(() -> nodeId + " -> " + msisdn + ": SecureOTP message, " + segments.size() + " SMS");
    }

    @Override
    public void sendText(String from, String msisdn, String text) {
        LOG.info(() -> nodeId + " -> " + msisdn + ": \"" + text + "\"");
    }

    @Override
    public void onMo(BiConsumer<String, Tpdu.Segment> handler) {}
}
