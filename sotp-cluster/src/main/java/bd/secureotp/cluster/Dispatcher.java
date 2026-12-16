package bd.secureotp.cluster;

import java.util.List;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Level;
import java.util.logging.Logger;

import bd.secureotp.platform.Platform;
import bd.secureotp.platform.SmsGateway;

/**
 * Sends what the platform produced, on the leader only, with retries.
 *
 * SMS go out on lanes keyed by phone number (order per SIM is kept, different SIMs in parallel), webhooks on lanes
 * keyed by bank. Each send is retried with exponential back-off. The dispatcher tracks which log entries are fully
 * sent so the leader can tell followers to forget them ({@link Op#OUTBOX_ACK}); whatever is not acknowledged when a
 * leader fails is sent again by the next one (at-least-once). A repeated SMS is harmless: the SIM rejects a counter
 * it has already seen. A repeated webhook carries the same event id.
 */
final class Dispatcher implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(Dispatcher.class.getName());
    private static final int ATTEMPTS = 6;

    private final SmsGateway sms;
    private final WebhookResolver hooks;
    private final StripedExecutor smsLanes;
    private final StripedExecutor hookLanes;
    private final AtomicLong epoch = new AtomicLong();
    private volatile boolean active;

    private final Object lock = new Object();
    private final TreeMap<Long, Integer> remaining = new TreeMap<>();
    private long watermark;

    final LongAdder smsSent = new LongAdder();
    final LongAdder webhooksSent = new LongAdder();
    final LongAdder retries = new LongAdder();
    final LongAdder dropped = new LongAdder();

    Dispatcher(String nodeId, SmsGateway sms, WebhookResolver hooks, int smsLanes, int hookLanes) {
        this.sms = sms;
        this.hooks = hooks;
        this.smsLanes = new StripedExecutor("sms-" + nodeId, smsLanes);
        this.hookLanes = new StripedExecutor("webhook-" + nodeId, hookLanes);
    }

    /** This node became the leader: start sending. */
    void activate() {
        synchronized (lock) {
            epoch.incrementAndGet();
            remaining.clear();
            active = true;
        }
    }

    /** This node is no longer the leader: stop at once (queued sends give up at their next attempt). */
    void deactivate() {
        synchronized (lock) {
            epoch.incrementAndGet();
            remaining.clear();
            active = false;
        }
    }

    boolean active() {
        return active;
    }

    /** Everything up to this index was handed to the dispatcher (entries with nothing to send included). */
    void noteApplied(long index) {
        synchronized (lock) {
            if (active && index > watermark) watermark = index;
        }
    }

    void dispatch(long index, List<Outbound> items) {
        long myEpoch;
        synchronized (lock) {
            if (!active) return;
            myEpoch = epoch.get();
            if (index > watermark) watermark = index;
            if (items.isEmpty()) return;
            remaining.merge(index, items.size(), Integer::sum);
        }
        for (Outbound o : items) {
            StripedExecutor lanes = o instanceof Outbound.Webhook ? hookLanes : smsLanes;
            lanes.execute(o.lane(), () -> sendWithRetry(myEpoch, index, o));
        }
    }

    /** Highest index whose outbound messages, and those of every earlier entry, are all sent. */
    long ackable() {
        synchronized (lock) {
            return remaining.isEmpty() ? watermark : remaining.firstKey() - 1;
        }
    }

    private void sendWithRetry(long myEpoch, long index, Outbound o) {
        long backoff = 50;
        for (int attempt = 1; ; attempt++) {
            if (epoch.get() != myEpoch) return;                  // no longer leader: the next one sends it
            try {
                send(o);
                break;
            } catch (RuntimeException e) {
                if (attempt >= ATTEMPTS) {
                    dropped.increment();
                    LOG.log(Level.WARNING, "giving up on " + describe(o) + " (entry " + index + ")", e);
                    break;
                }
                retries.increment();
                try {
                    Thread.sleep(backoff);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
                backoff = Math.min(backoff * 2, 2000);
            }
        }
        synchronized (lock) {
            if (epoch.get() != myEpoch) return;
            remaining.computeIfPresent(index, (k, n) -> n == 1 ? null : n - 1);
        }
    }

    private void send(Outbound o) {
        if (o instanceof Outbound.DataDownload d) {
            sms.sendDataDownload(d.from(), d.msisdn(), d.segments());
            smsSent.increment();
        } else if (o instanceof Outbound.Text t) {
            sms.sendText(t.from(), t.msisdn(), t.text());
            smsSent.increment();
        } else if (o instanceof Outbound.Webhook w) {
            Platform.Webhook h = hooks.resolve(w.senderId());
            if (h == null) {
                LOG.warning(() -> "no webhook endpoint for " + w.senderId() + "; event " + w.event().type() + " not delivered");
                dropped.increment();
                return;
            }
            if (h instanceof HttpWebhook http) http.send(w.eventId(), w.event());
            else deliverInProcess(h, w);
            webhooksSent.increment();
        }
    }

    /** A bank object in the same JVM: it got the event; an exception is the bank's own failure, not a network one. */
    private static void deliverInProcess(Platform.Webhook h, Outbound.Webhook w) {
        try {
            h.onEvent(w.eventId(), w.event());
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, w.senderId() + " failed to handle event " + w.eventId() + " (" + w.event().type() + ")", e);
        }
    }

    private static String describe(Outbound o) {
        if (o instanceof Outbound.Webhook w) return "webhook " + w.event().type() + " to " + w.senderId();
        return "SMS to " + o.lane();
    }

    @Override
    public void close() {
        deactivate();
        smsLanes.close();
        hookLanes.close();
    }
}
