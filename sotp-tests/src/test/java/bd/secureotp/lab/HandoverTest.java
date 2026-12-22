package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Sop;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * Moving a bank to another SIM, on the real applet over the lab network (PROTOCOL section 6, ported from
 * reference-python/tests/test_journeys.py): approval on the old SIM, "not me" on the old SIM, SIM swap with
 * cooling-off, and the bank's own in-person recovery when the old SIM never answers.
 */
class HandoverTest {
    static final String OLD_NUMBER = "8801711000001", NEW_NUMBER = "8801811000002";
    static final String OLD_ICCID = "8988011234567890123", NEW_ICCID = "8988011234567890999";
    static final String ACCOUNT = "0012345674821";
    static final String PIN = "2580", NEW_PIN = "1357";
    static final long SID = 1001;

    LabNetwork lab;
    DemoBank bank;
    ScriptedUser oldUser, newUser;
    LabNetwork.Subscriber oldSub;

    @BeforeEach
    void setUp() throws Exception {
        lab = new LabNetwork();
        bank = lab.addBank("demobank", "Demo Bank", SID);
        bank.addAccount(ACCOUNT, OLD_NUMBER);
        oldUser = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        newUser = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        oldSub = lab.addSubscriber(OLD_NUMBER, OLD_ICCID, oldUser);
        register(oldUser, PIN);
        await("old SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(oldUser.lastScreen()));
    }

    @AfterEach
    void tearDown() throws Exception {
        lab.close();
    }

    /** Bank-led setup on the account's number now: setup code, then (a fresh SIM) the PIN twice. */
    void register(ScriptedUser u, String pin) {
        AtomicReference<String> code = new AtomicReference<>();
        u.typeWhenKnown(code::get).type(pin).type(pin);
        int before = bank.log().size();
        code.set(bank.enableSecureOtp(ACCOUNT));
        await("bank decides on the setup", () -> bank.log().stream().skip(before).anyMatch(l -> l.startsWith("setup.")));
    }

    /** The customer gets a second SIM with a new number and tells the bank (after the bank's own checks). */
    void newSimOnNewNumber() {
        lab.addSubscriber(NEW_NUMBER, NEW_ICCID, newUser);
        bank.changeNumber(ACCOUNT, NEW_NUMBER);
    }

    String showCode(ScriptedUser u, String pin, long ref, long poisha) {
        int before = u.screens().size();
        u.choose("Show code").type(pin);
        bank.sendOtp(ACCOUNT, ref, poisha, "ABC Store");
        await("code on screen", () -> u.screens().size() >= before + 3 && u.lastScreen().contains("Never tell"));
        String screen = u.lastScreen();
        return screen.substring(0, screen.indexOf('\n')).replace(" ", "");
    }

    @Test
    void moveApprovedWithPinOnTheOldSim() {
        oldUser.choose("Approve move").type(PIN);
        newSimOnNewNumber();
        register(newUser, NEW_PIN);
        await("bank checked the old SIM's approval", () -> bank.log().contains("move.approved " + ACCOUNT));

        assertTrue(oldUser.screens().contains("Demo Bank: move SecureOTP to a new SIM? [Approve move, I didn't request this]"));
        assertTrue(oldUser.screens().contains("Approve moving Demo Bank to a new SIM. Enter your SecureOTP PIN."));
        assertTrue(oldUser.screens().contains("Approved. Waiting for Demo Bank to confirm the move."));
        await("old SIM told", () -> oldUser.lastScreen().startsWith("Demo Bank has moved to your new phone."));
        await("new SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(newUser.lastScreen()));
        assertTrue(newUser.screens().stream().anyMatch(s -> s.startsWith("Approve this change on your old phone.")));

        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(NEW_NUMBER, SID));
        assertEquals(Platform.SlotState.MOVED, lab.platform.slotState(OLD_NUMBER, SID));
        assertArrayEquals(Sop.simIdFromIccid(NEW_ICCID), bank.simInUse(ACCOUNT));
        assertFalse(bank.limited(ACCOUNT), "an approved move needs no cooling-off");
        assertEquals(4, oldSub.card().state(0)[0], "the old SIM dropped the bank (REVOKED)");

        // A scammer on the phone can talk someone into approving a move, so the guard has the bank ask once more before the first big payment.
        assertThrows(DemoBank.StepUpRequired.class, () -> bank.sendOtp(ACCOUNT, 9101, 2_000_000, "ABC Store"));
        bank.confirmedWithCustomer(ACCOUNT, 9101);
        String code = showCode(newUser, NEW_PIN, 9101, 2_000_000);
        assertTrue(bank.verifyEnteredOtp(9101, code), "codes now come to the new SIM");
    }

    @Test
    void notMeOnTheOldSimBlocksTheNewSim() {
        oldUser.choose("I didn't request this");
        newSimOnNewNumber();
        register(newUser, NEW_PIN);
        await("bank told, with the old SIM's signature", () -> bank.log().contains("fraud.endpoint_change_rejected " + ACCOUNT));

        assertTrue(oldUser.screens().contains("Blocked. Demo Bank has been told this was not you."));
        assertTrue(oldUser.screens().stream().noneMatch(s -> s.startsWith("Approve moving")), "saying no needs no PIN");
        await("new SIM told", () -> newUser.lastScreen().startsWith("Demo Bank was not added to this phone."));
        assertEquals(Platform.SlotState.BLOCKED, lab.platform.slotState(NEW_NUMBER, SID));
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(OLD_NUMBER, SID));
        assertArrayEquals(Sop.simIdFromIccid(OLD_ICCID), bank.simInUse(ACCOUNT), "codes still go to the old SIM");

        // The account still works on the old SIM, with the old number.
        bank.changeNumber(ACCOUNT, OLD_NUMBER);
        String code = showCode(oldUser, PIN, 9102, 0);
        assertTrue(bank.verifyEnteredOtp(9102, code));
    }

    @Test
    void simSwapGivesCoolingOffWithAPaymentLimit() {
        lab.swapSim(OLD_NUMBER, NEW_ICCID, newUser);
        register(newUser, NEW_PIN);
        await("new SIM ready with cooling-off", () -> newUser.lastScreen() != null && newUser.lastScreen().contains("48 hours"));
        assertEquals("Demo Bank is ready. Because your SIM or phone changed, Demo Bank may ask for extra checks for 48 hours.",
                newUser.lastScreen());
        assertTrue(bank.log().contains("account.sim_swapped " + ACCOUNT));
        assertEquals(Platform.SlotState.COOLING, lab.platform.slotState(OLD_NUMBER, SID));
        assertTrue(bank.limited(ACCOUNT));
        assertTrue(oldUser.screens().stream().noneMatch(s -> s.contains("move SecureOTP")), "the swapped-out SIM gets nothing");

        assertThrows(IllegalStateException.class, () -> bank.sendOtp(ACCOUNT, 9103, 2_000_000, "ABC Store"),
                "big payments wait for the cooling-off");
        String code = showCode(newUser, NEW_PIN, 9104, 150_000);
        assertTrue(bank.verifyEnteredOtp(9104, code), "small payments and sign-in still work");

        lab.clock.advanceSeconds((int) Platform.COOLING_OFF_S);
        assertFalse(bank.limited(ACCOUNT));
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(OLD_NUMBER, SID));
    }

    @Test
    void bankConfirmsTheMoveItselfWhenTheOldSimNeverAnswers() {
        // No answer queued on the old SIM: the customer ignores the question (or the phone is in a drawer).
        newSimOnNewNumber();
        register(newUser, NEW_PIN);
        await("old SIM asked", () -> oldUser.screens().stream().anyMatch(s -> s.contains("move SecureOTP")));
        assertEquals(Platform.SlotState.PENDING_HANDOVER, lab.platform.slotState(NEW_NUMBER, SID));
        assertThrows(IllegalStateException.class, () -> lab.platform.prepareOtp("demobank", NEW_NUMBER, SID),
                "no codes to the new SIM before the move is approved");

        bank.approveReplacementAfterCheck(ACCOUNT);       // branch staff re-verified the customer in person
        await("new SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(newUser.lastScreen()));
        await("old SIM told", () -> oldUser.lastScreen().startsWith("Demo Bank has moved to your new phone."));
        assertEquals(Platform.SlotState.MOVED, lab.platform.slotState(OLD_NUMBER, SID));
        String code = showCode(newUser, NEW_PIN, 9105, 0);
        assertTrue(bank.verifyEnteredOtp(9105, code));
    }
}
