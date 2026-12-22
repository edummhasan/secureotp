package bd.secureotp.platform;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;

import org.jsmpp.bean.AlertNotification;
import org.jsmpp.bean.BindType;
import org.jsmpp.bean.DataCodings;
import org.jsmpp.bean.DataSm;
import org.jsmpp.bean.DeliverSm;
import org.jsmpp.bean.ESMClass;
import org.jsmpp.bean.NumberingPlanIndicator;
import org.jsmpp.bean.RegisteredDelivery;
import org.jsmpp.bean.TypeOfNumber;
import org.jsmpp.extra.ProcessRequestException;
import org.jsmpp.session.BindParameter;
import org.jsmpp.session.DataSmResult;
import org.jsmpp.session.MessageReceiverListener;
import org.jsmpp.session.SMPPSession;
import org.jsmpp.session.Session;

import bd.secureotp.protocol.Gsm7;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Tpdu;

/** SMPP 3.4 transceiver: the same code talks to the lab SMSC, an aggregator, or OsmoMSC's SMPP port. */
public final class SmppGateway implements SmsGateway, AutoCloseable {
    private final SMPPSession session = new SMPPSession();
    /** Bounded: a flood of MO messages drops the newest instead of filling the memory. */
    private final ExecutorService moWorker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new LinkedBlockingQueue<>(MO_QUEUE), r -> {
        Thread t = new Thread(r, "platform-mo");
        t.setDaemon(true);
        return t;
    }, new ThreadPoolExecutor.DiscardPolicy());
    private static final int MO_QUEUE = 10_000;
    private volatile BiConsumer<String, Tpdu.Segment> handler = (a, b) -> {};

    public SmppGateway(String host, int port, String systemId, String password) throws Exception {
        session.setMessageReceiverListener(new MessageReceiverListener() {
            @Override
            public void onAcceptDeliverSm(DeliverSm sm) {
                byte[] ud = sm.getShortMessage();
                byte[] udh = new byte[0];
                byte[] payload = ud;
                if (ud == null) return;
                if ((sm.getEsmClass() & 0x40) != 0) {
                    int l = ud.length == 0 ? 0 : ud[0] & 0xFF;
                    if (ud.length < 1 + l) return;          // malformed: anyone can send this
                    udh = Hex.slice(ud, 1, 1 + l);
                    payload = Hex.slice(ud, 1 + l, ud.length);
                }
                Tpdu.Segment seg = new Tpdu.Segment(udh, payload);
                String from = sm.getSourceAddr();
                moWorker.submit(() -> {
                    try {
                        handler.accept(from, seg);
                    } catch (RuntimeException e) {
                        System.err.println("MO handling failed: " + e);
                        e.printStackTrace();
                    }
                });
            }

            @Override
            public void onAcceptAlertNotification(AlertNotification a) {}

            @Override
            public DataSmResult onAcceptDataSm(DataSm d, Session s) throws ProcessRequestException {
                throw new ProcessRequestException("not supported", 0x03);
            }
        });
        session.connectAndBind(host, port, new BindParameter(BindType.BIND_TRX, systemId, password, "sotp",
                TypeOfNumber.UNKNOWN, NumberingPlanIndicator.UNKNOWN, null));
    }

    @Override
    public void sendDataDownload(String from, String msisdn, List<Tpdu.Segment> segments) {
        for (Tpdu.Segment s : segments) {
            submit(from, msisdn, new ESMClass(0x40), (byte) Tpdu.PID_USIM_DATA_DOWNLOAD, (byte) Tpdu.DCS_8BIT_CLASS2, s.userData());
        }
    }

    /**
     * Plain text for the inbox. GSM 7-bit (data_coding 0, one septet per byte) when the text fits the default
     * alphabet, otherwise UCS-2 (data_coding 8). Not Latin-1 (data_coding 3): OsmoMSC and many operator SMSCs
     * refuse it (found on the virtual GSM network, docs/FIELD_LAB.md).
     */
    @Override
    public void sendText(String from, String msisdn, String text) {
        if (Gsm7.encodable(text)) {
            submit(from, msisdn, new ESMClass(0), (byte) 0, (byte) 0x00, Gsm7.toSeptets(text));
        } else {
            submit(from, msisdn, new ESMClass(0), (byte) 0, (byte) 0x08, text.getBytes(StandardCharsets.UTF_16BE));
        }
    }

    private void submit(String from, String to, ESMClass esm, byte pid, byte dcs, byte[] ud) {
        try {
            // Destination: an MSISDN in international format (country code, no '+'), so TON international and
            // NPI ISDN/E.164, which operator SMSCs expect (OsmoMSC logs "Unsupported NPI: 0" otherwise).
            // Source: a bank's alphanumeric sender ID goes as TON 5 (alphanumeric); a short code as unknown.
            boolean alpha = !Tpdu.numeric(from);
            session.submitShortMessage("", alpha ? TypeOfNumber.ALPHANUMERIC : TypeOfNumber.UNKNOWN,
                    NumberingPlanIndicator.UNKNOWN, from,
                    TypeOfNumber.INTERNATIONAL, NumberingPlanIndicator.ISDN, to, esm, pid, (byte) 0, null, null,
                    new RegisteredDelivery(0), (byte) 0, DataCodings.newInstance(dcs), (byte) 0, ud);
        } catch (Exception e) {
            throw new IllegalStateException("submit_sm failed", e);
        }
    }

    @Override
    public void onMo(BiConsumer<String, Tpdu.Segment> handler) {
        this.handler = handler;
    }

    @Override
    public void close() {
        session.unbindAndClose();
        moWorker.shutdownNow();
    }
}
