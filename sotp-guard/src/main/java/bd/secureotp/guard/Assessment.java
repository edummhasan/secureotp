package bd.secureotp.guard;

import java.util.List;

/**
 * The guard's answer, with reasons a bank officer can read and defend to the customer.
 *
 * @param score 0 to 1 from the model (higher is more unusual); the decision also depends on the fixed rules
 */
public record Assessment(Decision decision, double score, List<String> reasons) {
    /** ALLOW: send the code. STEP_UP: confirm with the customer another way first. HOLD: stop, a person looks at it. */
    public enum Decision { ALLOW, STEP_UP, HOLD }
}
