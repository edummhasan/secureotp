package bd.secureotp.guard;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Made-up payments for the lab: ordinary customers and four kinds of attack. The shapes are assumptions, not
 * measurements of any bank, so results on them say the code works, not how much fraud it would stop.
 */
public final class SyntheticPayments {
    public enum Attack {
        /** The SIM was swapped; the thief waits for the 48-hour limit to end, then empties the account at night. */
        SIM_SWAP_CASH_OUT,
        /** Many new payees and codes within an hour. */
        MULE_BURST,
        /** A cloned voice talks the customer into reading out a code for one large payment to a new payee. */
        AI_VOICE_CALL,
        /** The attacker knows about the guard: ordinary amounts, daytime, one payment. */
        LOW_AND_SLOW
    }

    private final Random r;

    public SyntheticPayments(long seed) {
        r = new Random(seed);
    }

    public List<Payment> ordinary(int n) {
        List<Payment> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(ordinary());
        return out;
    }

    private Payment ordinary() {
        double usual = Math.exp(7.3 + 0.9 * r.nextGaussian());                       // Tk, median about 1,500
        boolean signIn = r.nextDouble() < 0.35, history = r.nextDouble() > 0.1;
        double amount = signIn ? 0 : usual * Math.exp(0.8 * r.nextGaussian());
        double change = r.nextDouble() < 0.06 ? r.nextDouble() * 96 : 96 + r.nextDouble() * 24 * 700;
        return new Payment(Math.round(amount * 100), history ? Math.round(usual * 100) : 0, hour(), !signIn && r.nextDouble() < 0.3, change,
                few(0.5), few(0.12), signIn ? few(0.5) : 1 + few(0.6), false);
    }

    /** Mostly 9 to 23, with some at night. */
    private int hour() {
        return r.nextDouble() < 0.06 ? r.nextInt(7) : Math.floorMod((int) Math.round(16 + 3.8 * r.nextGaussian()), 24);
    }

    /** A small count: 0 most often. */
    private int few(double mean) {
        int k = 0;
        double p = Math.exp(-mean), limit = p, u = r.nextDouble();
        while (u > limit && k < 20) {
            k++;
            p *= mean / k;
            limit += p;
        }
        return k;
    }

    /** One ordinary customer's payments over this many days, oldest first: their own pace, amounts and taste for new payees. */
    public List<SlowTheftWatch.Paid> customer(int days) {
        double usual = Math.exp(7.3 + 0.9 * r.nextGaussian()), perDay = Math.exp(-0.6 + 0.6 * r.nextGaussian());
        double newShare = 0.05 + 0.35 * r.nextDouble();
        List<SlowTheftWatch.Paid> out = new ArrayList<>();
        java.util.Map<Integer, Long> firstPaid = new java.util.HashMap<>();
        int payees = 2 + r.nextInt(6);
        for (int i = 0; i < payees; i++) firstPaid.put(i, -DAY * 365);
        double t = 0;
        while (true) {
            t += -Math.log(1 - r.nextDouble()) / perDay * DAY;
            if (t >= days * DAY) return out;
            long at = (long) t;
            int payee = r.nextDouble() < newShare ? payees++ : r.nextInt(payees);
            long first = firstPaid.computeIfAbsent(payee, k -> at);
            out.add(new SlowTheftWatch.Paid(at, amount(usual), at - first < SlowTheftWatch.WINDOW_S));
        }
    }

    private static final double DAY_S = 24 * 3600;
    private static final long DAY = 24 * 3600;

    private long amount(double usual) {
        return Math.max(100, Math.round(usual * Math.exp(0.8 * r.nextGaussian()) * 100));
    }

    /**
     * A thief in this customer's account from fromDay on: one ordinary-looking payment to a new payee every everyDays days, for
     * 0.7 to 1.5 times the customer's middle payment.
     */
    public List<SlowTheftWatch.Paid> slowTheft(List<SlowTheftWatch.Paid> customer, int fromDay, int days, double everyDays) {
        long[] a = customer.stream().mapToLong(SlowTheftWatch.Paid::amountPoisha).sorted().toArray();
        long middle = a.length == 0 ? 150_000 : a[a.length / 2];
        List<SlowTheftWatch.Paid> out = new ArrayList<>();
        for (double d = fromDay + r.nextDouble() * everyDays; d < fromDay + days; d += everyDays) {
            out.add(new SlowTheftWatch.Paid((long) (d * DAY_S), Math.round(middle * (0.7 + 0.8 * r.nextDouble())), true));
        }
        return out;
    }

    public List<Payment> attacks(Attack kind, int n) {
        List<Payment> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(attack(kind));
        return out;
    }

    private Payment attack(Attack kind) {
        double usual = Math.exp(7.3 + 0.9 * r.nextGaussian());
        long u = Math.round(usual * 100);
        return switch (kind) {
            case SIM_SWAP_CASH_OUT -> new Payment(Math.round(u * (8 + 25 * r.nextDouble())), u, r.nextInt(6), true, 48 + r.nextDouble() * 24,
                    1 + few(2), few(0.5), 2 + few(2), false);
            case MULE_BURST -> new Payment(Math.round(u * (2 + 6 * r.nextDouble())), u, hour(), true, 48 + r.nextDouble() * 24 * 200,
                    5 + few(3), few(0.5), 5 + few(3), false);
            case AI_VOICE_CALL -> new Payment(Math.round(u * (8 + 25 * r.nextDouble())), u, 10 + r.nextInt(9), true, 96 + r.nextDouble() * 24 * 700,
                    1 + few(1), few(1), 1 + few(0.5), false);
            case LOW_AND_SLOW -> new Payment(Math.round(u * (0.7 + 0.8 * r.nextDouble())), u, 10 + r.nextInt(9), true, 24 * 30 + r.nextDouble() * 24 * 300,
                    few(0.5), 0, 1, false);
        };
    }
}
