package bd.secureotp.guard;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import org.junit.jupiter.api.Test;

import bd.secureotp.guard.SlowTheftWatch.Paid;

class SlowTheftWatchTest {
    static final long DAY = 24 * 3600;
    final SlowTheftWatch watch = SlowTheftWatch.lab();

    /** Theft on days 120 to 150 on top of the customer's own payments. Returns {share noticed, middle number of thefts let through}. */
    double[] theft(double everyDays, long seed) {
        SyntheticPayments s = new SyntheticPayments(seed);
        int n = 1_000, noticed = 0;
        List<Integer> before = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            List<Paid> own = s.customer(150), stolen = s.slowTheft(own, 120, 30, everyDays), all = new ArrayList<>(own);
            all.addAll(stolen);
            all.sort(Comparator.comparingLong(Paid::at));
            int through = 0;
            boolean asked = false;
            for (int k = 0; k < all.size() && !asked; k++) {
                Paid p = all.get(k);
                if (p.at() < 120 * DAY) continue;
                asked = watch.asks(all.subList(0, k), p, Long.MIN_VALUE);
                if (!asked && stolen.contains(p)) through++;
            }
            if (asked) noticed++;
            before.add(through);
        }
        before.sort(null);
        return new double[] {noticed / (double) n, before.get(n / 2)};
    }

    @Test
    void slowTheftIsNoticedWhileOrdinaryCustomersAreLeftAlone() {
        SyntheticPayments s = new SyntheticPayments(77);
        int wrong = 0, n = 4_000;
        for (int i = 0; i < n; i++) {
            List<Paid> own = s.customer(150);
            boolean asked = false;
            for (int k = 0; k < own.size(); k++) if (own.get(k).at() >= 120 * DAY) asked |= watch.asks(own.subList(0, k), own.get(k), Long.MIN_VALUE);
            if (asked) wrong++;
        }
        double[] daily = theft(1, 5), other = theft(2, 6), weekly = theft(7, 7);
        System.out.printf("slow theft on made-up data: ordinary customers questioned in a month %.2f%%; noticed within a month: daily %.0f%% (%.0f payments before), "
                + "every 2 days %.0f%% (%.0f), weekly %.0f%% (%.0f)%n", 100.0 * wrong / n, 100 * daily[0], daily[1], 100 * other[0], other[1], 100 * weekly[0], weekly[1]);
        assertTrue(wrong / (double) n < 0.02, "false questions " + wrong);
        assertTrue(daily[0] > 0.8, "daily theft noticed " + daily[0]);
    }

    @Test
    void afterTheCustomerConfirmsTheCountStartsAgain() {
        List<Paid> own = new ArrayList<>();
        for (int d = 0; d < 90; d++) own.add(new Paid(d * DAY, 100_000, false));
        for (int d = 90; d < 120; d++) own.add(new Paid(d * DAY, 100_000, true));
        Paid next = new Paid(120 * DAY, 100_000, true);
        assertTrue(watch.asks(own, next, Long.MIN_VALUE));
        assertFalse(watch.asks(own, next, 119 * DAY));
        assertFalse(watch.asks(own, new Paid(120 * DAY, 100_000, false), Long.MIN_VALUE), "a payee they know");
        assertFalse(watch.asks(List.of(), next, Long.MIN_VALUE), "a first payment");
    }
}
