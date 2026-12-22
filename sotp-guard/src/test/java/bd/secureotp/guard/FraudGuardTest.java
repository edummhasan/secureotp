package bd.secureotp.guard;

import static org.junit.jupiter.api.Assertions.*;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import bd.secureotp.guard.Assessment.Decision;
import bd.secureotp.guard.SyntheticPayments.Attack;

class FraudGuardTest {
    final FraudGuard guard = FraudGuard.lab();

    static double questioned(FraudGuard g, List<Payment> ps) {
        return ps.stream().filter(p -> g.assess(p).decision() != Decision.ALLOW).count() / (double) ps.size();
    }

    @Test
    void ratesOnPaymentsItHasNotSeen() {
        SyntheticPayments fresh = new SyntheticPayments(99);
        double falseAlarms = questioned(guard, fresh.ordinary(20_000));
        Map<Attack, Double> caught = new EnumMap<>(Attack.class);
        for (Attack a : Attack.values()) caught.put(a, questioned(guard, fresh.attacks(a, 2_000)));
        System.out.printf("guard on made-up data: ordinary payments questioned %.2f%%, attacks questioned %s%n", 100 * falseAlarms, caught);
        assertTrue(falseAlarms < 0.02, "false alarms " + falseAlarms);
        assertTrue(caught.get(Attack.SIM_SWAP_CASH_OUT) > 0.8, "" + caught);
        assertTrue(caught.get(Attack.MULE_BURST) > 0.8, "" + caught);
        // Not asserted high: a careful attacker, or a customer who was talked into it, looks ordinary. The SIM's own
        // screen (amount and payee before the PIN) and the bank's limits must carry those.
        assertTrue(caught.get(Attack.LOW_AND_SLOW) < 0.2, "" + caught);
    }

    @Test
    void rulesHoldWhateverTheModelSays() {
        Payment quiet = new Payment(0, 100_000, 15, false, 5000, 0, 0, 0, false);
        assertEquals(Decision.ALLOW, guard.assess(quiet).decision());
        Assessment reported = guard.assess(new Payment(0, 100_000, 15, false, 5000, 0, 0, 0, true));
        assertEquals(Decision.HOLD, reported.decision());
        assertTrue(reported.reasons().get(0).contains("did not make"));
        assertEquals(Decision.HOLD, guard.assess(new Payment(0, 100_000, 15, false, 5000, 10, 0, 0, false)).decision());
        assertNotEquals(Decision.ALLOW, guard.assess(new Payment(0, 100_000, 15, false, 5000, 0, 5, 0, false)).decision());
    }

    @Test
    void everyStrictDecisionHasAReason() {
        for (Payment p : new SyntheticPayments(7).attacks(Attack.MULE_BURST, 200)) {
            Assessment a = guard.assess(p);
            if (a.decision() != Decision.ALLOW) assertFalse(a.reasons().isEmpty());
        }
    }

    @Test
    void trainingIsRepeatable() {
        List<Payment> data = new SyntheticPayments(3).ordinary(2_000);
        Payment p = data.get(5);
        assertEquals(FraudGuard.train(data, 0.01, 0.001, 9).assess(p).score(), FraudGuard.train(data, 0.01, 0.001, 9).assess(p).score());
    }
}
