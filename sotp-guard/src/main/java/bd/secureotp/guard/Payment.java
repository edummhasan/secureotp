package bd.secureotp.guard;

/**
 * What the bank knows when it is about to send a code. No name, number, account or payee: the guard does not need them.
 *
 * @param amountPoisha      0 for a sign-in
 * @param usualPoisha       the customer's typical payment, 0 if there is no history
 * @param hour              local hour, 0 to 23
 * @param newPayee          first payment to this payee
 * @param hoursSinceChange  since the SIM, the SecureOTP setup or the PIN last changed (large if never)
 * @param codesLastHour     codes sent to this account in the last hour
 * @param wrongCodesToday   wrong codes typed in the last 24 hours
 * @param payeesToday       different payees paid in the last 24 hours
 * @param reportedByCustomer the customer pressed "I didn't request this" in the last 24 hours
 */
public record Payment(long amountPoisha, long usualPoisha, int hour, boolean newPayee, double hoursSinceChange,
                      int codesLastHour, int wrongCodesToday, int payeesToday, boolean reportedByCustomer) {

    static final String[] FEATURES = {"amount", "amount against the customer's usual", "time of day", "new payee",
            "recent SIM, setup or PIN change", "codes in the last hour", "wrong codes today", "payees today"};

    double[] features() {
        double ratio = usualPoisha <= 0 || amountPoisha <= 0 ? 0 : Math.log((double) amountPoisha / usualPoisha);
        int fromAfternoon = Math.abs(hour - 15);                              // 0 at 15:00, 12 at 03:00
        return new double[] {Math.log1p(amountPoisha / 100.0), ratio, Math.min(fromAfternoon, 24 - fromAfternoon), newPayee ? 1 : 0,
                -Math.log1p(Math.min(hoursSinceChange, 24 * 365)), codesLastHour, wrongCodesToday, payeesToday};
    }
}
