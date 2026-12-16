package bd.secureotp.smppsim;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import bd.secureotp.protocol.Gsm7;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Tpdu;

/**
 * The radio side of the lab SMSC: routes MT messages to attached virtual handsets and MO messages from them
 * to listeners (the SMPP front end). Delivery runs on one "radio" thread, like a real network: asynchronous.
 * Keeps a log of every payload it carried, so tests can prove no OTP ever crossed the network in clear.
 */
public final class Smsc implements AutoCloseable {
    /** An MO short message from a handset. */
    public record Mo(String from, String to, byte[] udh, byte[] payload, int dcs) {}

    private final Map<String, Handset> handsets = new ConcurrentHashMap<>();
    private final List<MoListenerHolder> listeners = new CopyOnWriteArrayList<>();
    private final List<byte[]> seen = new CopyOnWriteArrayList<>();
    private final ExecutorService radio = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "smsc-radio");
        t.setDaemon(true);
        return t;
    });
    private final String shortCodeOrMatch;

    private record MoListenerHolder(java.util.function.Consumer<Mo> listener) {}

    /** @param shortCode the SecureOTP short code MO messages are addressed to (others are dropped in the lab) */
    public Smsc(String shortCode) {
        this.shortCodeOrMatch = shortCode;
    }

    public void attach(Handset h) {
        handsets.put(h.msisdn(), h);
        h.connect(tpdu -> onHandsetMo(h.msisdn(), tpdu));
    }

    /** A handset leaves the network (SIM removed, phone off). */
    public void detach(String msisdn) {
        handsets.remove(msisdn);
    }

    public boolean reachable(String msisdn) {
        return handsets.containsKey(msisdn);
    }

    public void onMo(java.util.function.Consumer<Mo> listener) {
        listeners.add(new MoListenerHolder(listener));
    }

    /** MT short message from an ESME. Delivered asynchronously. */
    public void submitMt(String from, String to, int pid, int dcs, byte[] udh, byte[] payload) {
        seen.add(Hex.concat(udh, payload));
        Handset h = handsets.get(to);
        if (h == null) return;                     // absent subscriber: dropped in the lab
        // data_coding 0 (SMSC default alphabet): one septet per byte from the ESME; packed into the TP-UD like a
        // real SMSC. Other codings (8-bit, UCS-2) go through as they are.
        byte[] tpdu = dcs == 0 && udh.length == 0
                ? Tpdu.deliverText7(from, Gsm7.fromSeptets(payload))
                : Tpdu.deliver(from, new Tpdu.Segment(udh, payload), pid, dcs);
        radio.submit(() -> {
            try {
                h.receiveSms(tpdu);
            } catch (RuntimeException e) {
                System.err.println("handset " + to + " failed: " + e);
                e.printStackTrace();
            }
        });
    }

    private void onHandsetMo(String msisdn, byte[] submitTpdu) {
        Tpdu.Submit s = Tpdu.parseSubmit(submitTpdu);
        seen.add(Hex.concat(s.udh(), s.payload()));
        if (!s.destination().equals(shortCodeOrMatch)) return;
        Mo mo = new Mo(msisdn, s.destination(), s.udh(), s.payload(), Tpdu.DCS_8BIT);
        for (MoListenerHolder l : listeners) l.listener().accept(mo);
    }

    /** Everything this SMSC carried, MT and MO, as the operator or an aggregator could see it. */
    public List<byte[]> trafficSeen() {
        return new ArrayList<>(seen);
    }

    /** Runs an action on the radio thread after everything queued so far, and waits for it. */
    public void drainThen(Runnable action) {
        try {
            radio.submit(action).get(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Waits until every queued delivery has run. */
    public void drain() {
        try {
            radio.submit(() -> {}).get(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        radio.shutdownNow();
    }
}
