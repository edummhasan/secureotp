package bd.secureotp.guard;

import java.util.ArrayList;
import java.util.List;

/**
 * Notices money leaving slowly. A careful thief takes ordinary amounts, by day, to a new payee now and then: no single
 * payment looks wrong to {@link FraudGuard}. Over days they add up. This watch compares the payments to new payees in the last 30
 * days, their pace and their total, with what this customer usually does in 30 days. The pace
 * is judged with a running sum (CUSUM): each such payment adds to it, quiet days let it drain, faster for a customer who
 * often pays someone new.
 *
 * <p>Like the guard it can only ask for a check with the customer, never let more through. It cannot notice the first one or two
 * ordinary payments of a thief: nothing distinguishes them. It limits how much can go before someone asks.
 */
public final class SlowTheftWatch {
    public static final long WINDOW_S = 30 * 24 * 3600L, HISTORY_S = 4 * WINDOW_S;

    /**
     * A payment the customer made.
     *
     * @param newPayee the payee was first paid less than 30 days before this payment
     */
    public record Paid(long at, long amountPoisha, boolean newPayee) {}

    /** The running sum is tuned to notice someone paying new people four times as often as before. */
    private static final double FASTER = 4;

    /** How far beyond habit: the running sum of payments, money (as a share of 30 days' spending). */
    record Excess(double pace, double money) {}

    private final Excess limit;

    private SlowTheftWatch(Excess limit) {
        this.limit = limit;
    }

    /**
     * @param customers ordinary customers' payments, each list oldest first
     * @param share     the share of customers the bank accepts to question wrongly in a month, for example 0.01
     */
    public static SlowTheftWatch learn(List<List<Paid>> customers, double share) {
        List<Excess> worst = customers.stream().map(SlowTheftWatch::worstMonth).toList();
        return new SlowTheftWatch(new Excess(limit(worst.stream().mapToDouble(Excess::pace), share / 2),
                limit(worst.stream().mapToDouble(Excess::money), share / 2)));
    }

    private static double limit(java.util.stream.DoubleStream values, double share) {
        double[] v = values.sorted().toArray();
        return v[(int) Math.min(v.length - 1, Math.floor((1 - share) * v.length))];
    }

    private static Excess worstMonth(List<Paid> all) {
        if (all.isEmpty()) return new Excess(0, 0);
        long end = all.get(all.size() - 1).at();
        Excess worst = new Excess(0, 0);
        for (int i = 0; i < all.size(); i++) {
            Paid p = all.get(i);
            if (!p.newPayee() || p.at() <= end - WINDOW_S) continue;
            Excess e = excess(all.subList(0, i), p, Long.MIN_VALUE);
            worst = new Excess(Math.max(worst.pace(), e.pace()), Math.max(worst.money(), e.money()));
        }
        return worst;
    }

    /** For the lab, learned from made-up customers ({@link SyntheticPayments#customer}). A bank learns from its own. */
    public static SlowTheftWatch lab() {
        return Lab.INSTANCE;
    }

    private static final class Lab {
        static final SlowTheftWatch INSTANCE = learnFromMadeUp();

        private static SlowTheftWatch learnFromMadeUp() {
            SyntheticPayments s = new SyntheticPayments(2);
            List<List<Paid>> all = new ArrayList<>();
            for (int i = 0; i < 4_000; i++) all.add(s.customer(150));
            return learn(all, 0.01);
        }
    }

    /**
     * True if this payment should wait for a check with the customer.
     *
     * @param before      the customer's confirmed payments of the last 120 days
     * @param confirmedAt when the bank last checked with the customer that their payments are their own (or Long.MIN_VALUE)
     */
    public boolean asks(List<Paid> before, Paid next, long confirmedAt) {
        if (!next.newPayee()) return false;
        Excess e = excess(before, next, confirmedAt);
        return e.pace() > limit.pace() || e.money() > limit.money();
    }

    static Excess excess(List<Paid> before, Paid next, long confirmedAt) {
        long now = next.at(), from = Math.max(now - WINDOW_S, confirmedAt);
        double toNew = next.amountPoisha(), habitNew = 0, habitAll = 0;
        int habitCount = 0;
        List<Long> recent = new ArrayList<>();
        long oldest = now;
        List<Long> amounts = new ArrayList<>(List.of(next.amountPoisha()));
        for (Paid p : before) {
            if (p.at() < now - HISTORY_S || p.amountPoisha() <= 0) continue;
            amounts.add(p.amountPoisha());
            oldest = Math.min(oldest, p.at());
            if (p.newPayee() && p.at() > from) {
                toNew += p.amountPoisha();
                recent.add(p.at());
            }
            if (p.at() <= now - WINDOW_S) {
                habitAll += p.amountPoisha();
                if (p.newPayee()) {
                    habitNew += p.amountPoisha();
                    habitCount++;
                }
            }
        }
        double months = Math.max(1, (double) (now - WINDOW_S - oldest) / WINDOW_S);
        long[] sorted = amounts.stream().mapToLong(Long::longValue).sorted().toArray();
        double floor = 8.0 * sorted[sorted.length / 2];              // a customer with little history still gets some room
        recent.add(now);
        double usualPace = (habitCount + 1) / (months * WINDOW_S), sum = 0;            // payments per second; + 1: never quite zero
        long last = recent.get(0);
        for (long at : recent) {
            sum = Math.max(0, sum - (FASTER - 1) * usualPace * (at - last)) + Math.log(FASTER);
            last = at;
        }
        return new Excess(sum, (toNew - habitNew / months) / Math.max(habitAll / months, floor));
    }

    @Override
    public String toString() {
        return "SlowTheftWatch " + limit;
    }
}
