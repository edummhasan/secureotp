package bd.secureotp.guard;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import bd.secureotp.guard.Assessment.Decision;

/**
 * Decides whether a code may be sent. Fixed rules first, then the model; the stricter answer wins.
 *
 * Limits by design:
 *   - It only ever makes things stricter. A payment the bank's own limits refuse stays refused whatever the model says,
 *     so fooling the model gains an attacker nothing beyond today's rules.
 *   - It never sees the code, a key or the PIN, and nothing leaves the bank.
 *   - It does not learn by itself from live traffic (that would let an attacker teach it slowly). Retraining is a
 *     deliberate step on reviewed data.
 */
public final class FraudGuard {
    static final int MAX_CODES_PER_HOUR = 10, WRONG_CODES_STEP_UP = 5;

    private final IsolationForest forest;
    private final double[] typical;
    private final double stepUpAt, holdAt;

    private FraudGuard(IsolationForest forest, double[] typical, double stepUpAt, double holdAt) {
        this.forest = forest;
        this.typical = typical;
        this.stepUpAt = stepUpAt;
        this.holdAt = holdAt;
    }

    /**
     * Trains on ordinary payments. stepUpShare and holdShare are the shares of ordinary payments the bank accepts to
     * question or stop, for example 0.01 and 0.001: they set the thresholds.
     */
    public static FraudGuard train(List<Payment> ordinary, double stepUpShare, double holdShare, long seed) {
        double[][] x = ordinary.stream().map(Payment::features).toArray(double[][]::new);
        IsolationForest f = IsolationForest.train(x, 200, 256, seed);
        double[] scores = Arrays.stream(x).mapToDouble(f::score).sorted().toArray();
        double[] typical = new double[x[0].length];
        for (int i = 0; i < typical.length; i++) {
            int k = i;
            double[] column = Arrays.stream(x).mapToDouble(r -> r[k]).sorted().toArray();
            typical[i] = column[column.length / 2];
        }
        return new FraudGuard(f, typical, quantile(scores, 1 - stepUpShare), quantile(scores, 1 - holdShare));
    }

    private static double quantile(double[] sorted, double q) {
        return sorted[(int) Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
    }

    /** Up to this amount, and this many codes in the hour before, an unusual pattern alone does not hold a customer up. */
    static final long LOW_VALUE_POISHA = 100_000;
    static final int LOW_VALUE_CODES = 3;

    /**
     * A guard for the lab, trained on made-up payments ({@link SyntheticPayments}). It shows the mechanism. A bank must
     * train on its own history and measure it there before any decision depends on it.
     */
    public static FraudGuard lab() {
        return LabGuard.INSTANCE;
    }

    private static final class LabGuard {
        static final FraudGuard INSTANCE = train(new SyntheticPayments(1).ordinary(20_000), 0.01, 0.001, 1);
    }

    public Assessment assess(Payment p) {
        List<String> reasons = new ArrayList<>();
        Decision d = Decision.ALLOW;
        if (p.reportedByCustomer()) {
            d = Decision.HOLD;
            reasons.add("the customer reported a request they did not make");
        }
        if (p.codesLastHour() >= MAX_CODES_PER_HOUR) {
            d = Decision.HOLD;
            reasons.add("too many codes in one hour");
        }
        if (d == Decision.ALLOW && p.wrongCodesToday() >= WRONG_CODES_STEP_UP) {
            d = Decision.STEP_UP;
            reasons.add("many wrong codes today");
        }
        double[] x = p.features();
        double score = forest.score(x);
        boolean small = p.amountPoisha() < LOW_VALUE_POISHA && p.codesLastHour() <= LOW_VALUE_CODES;
        if (score > stepUpAt && !small) {
            Decision m = score > holdAt ? Decision.HOLD : Decision.STEP_UP;
            if (m.compareTo(d) > 0) d = m;
            reasons.add("unusual for this bank: " + Payment.FEATURES[mainCause(x, score)]);
        }
        return new Assessment(d, score, List.copyOf(reasons));
    }

    /** The feature that, set back to its typical value, lowers the score most. */
    private int mainCause(double[] x, double score) {
        int best = 0;
        double drop = Double.NEGATIVE_INFINITY;
        for (int i = 0; i < x.length; i++) {
            double[] y = x.clone();
            y[i] = typical[i];
            double d = score - forest.score(y);
            if (d > drop) {
                drop = d;
                best = i;
            }
        }
        return best;
    }
}
