package bd.secureotp.cluster;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.DoubleSupplier;

/**
 * Counters and gauges in the Prometheus text format (version 0.0.4), with no library: scrape GET /metrics.
 * Counters are {@link LongAdder}s (cheap under contention); gauges are read when scraped.
 */
public final class Metrics {
    private record Gauge(String help, DoubleSupplier value) {}

    private record Counter(String help, Map<String, LongAdder> byLabels) {}

    private final Map<String, Gauge> gauges = new ConcurrentSkipListMap<>();
    private final Map<String, Counter> counters = new ConcurrentSkipListMap<>();
    private final String nodeLabel;

    /** @param node the node id, added as label node="..." to every sample */
    public Metrics(String node) {
        this.nodeLabel = "node=\"" + escape(node) + "\"";
    }

    public void gauge(String name, String help, DoubleSupplier value) {
        gauges.put(name, new Gauge(help, value));
    }

    /** A counter; labels like "status=\"200\"" or "" for none. */
    public LongAdder counter(String name, String help, String labels) {
        return counters.computeIfAbsent(name, k -> new Counter(help, new ConcurrentHashMap<>()))
                .byLabels().computeIfAbsent(labels == null ? "" : labels, k -> new LongAdder());
    }

    public String render() {
        StringBuilder b = new StringBuilder();
        for (Map.Entry<String, Gauge> e : gauges.entrySet()) {
            b.append("# HELP ").append(e.getKey()).append(' ').append(e.getValue().help()).append('\n');
            b.append("# TYPE ").append(e.getKey()).append(" gauge\n");
            double v;
            try {
                v = e.getValue().value().getAsDouble();
            } catch (RuntimeException ex) {
                v = Double.NaN;
            }
            b.append(e.getKey()).append('{').append(nodeLabel).append("} ").append(num(v)).append('\n');
        }
        for (Map.Entry<String, Counter> e : counters.entrySet()) {
            b.append("# HELP ").append(e.getKey()).append(' ').append(e.getValue().help()).append('\n');
            b.append("# TYPE ").append(e.getKey()).append(" counter\n");
            for (Map.Entry<String, LongAdder> s : new java.util.TreeMap<>(e.getValue().byLabels()).entrySet()) {
                b.append(e.getKey()).append('{').append(nodeLabel);
                if (!s.getKey().isEmpty()) b.append(',').append(s.getKey());
                b.append("} ").append(s.getValue().sum()).append('\n');
            }
        }
        return b.toString();
    }

    private static String num(double v) {
        if (Double.isNaN(v)) return "NaN";
        return v == Math.rint(v) && Math.abs(v) < 1e15 ? Long.toString((long) v) : Double.toString(v);
    }

    static String escape(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }
}
