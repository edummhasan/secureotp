package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.BankPortal;
import bd.secureotp.mockbank.CustomerSignIn;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.smppsim.ScriptedUser;

/** Attacks on the business rules. Each test asserts the SAFE outcome, so a failure is a working attack. */
class RedTeamTest {
    static final String MSISDN = "8801711000001", ACCOUNT = "0012345674821", ICCID = "8988011234567890123", PIN = "2580";
    LabNetwork lab;
    DemoBank bank, wallet;
    ScriptedUser user;

    @BeforeEach
    void setUp() throws Exception {
        lab = new LabNetwork();
        bank = lab.addBank("demobank", "Demo Bank", 1001);
        wallet = lab.addBank("demowallet", "Demo Wallet", 2001);
        bank.addAccount(ACCOUNT, MSISDN);
        wallet.addAccount(ACCOUNT, MSISDN);
        user = new ScriptedUser(false);
        lab.addSubscriber(MSISDN, ICCID, user);
    }

    @AfterEach
    void tearDown() throws Exception { lab.close(); }

    void setup(DemoBank b, ScriptedUser u, boolean first) {
        AtomicReference<String> code = new AtomicReference<>();
        int n = u.screens().size();
        u.typeWhenKnown(code::get);
        if (first) u.type(PIN).type(PIN);
        code.set(b.enableSecureOtp(ACCOUNT));
        await("set up", () -> u.screens().size() > n && u.lastScreen() != null && (u.lastScreen().contains("is ready") || u.lastScreen().contains("48 hours")));
    }

    void turnOff(BankPortal p) {
        byte[] app = p.enrol(ACCOUNT, "correct horse battery");
        p.turnOff(p.signIn(ACCOUNT, "correct horse battery", CustomerSignIn.codeAt(app, lab.clock.millis() / 1000)));
    }

    void bigPaymentMustBeRefused() {
        assertThrows(IllegalStateException.class, () -> bank.sendOtp(ACCOUNT, 1, 5_000_000, "Mule"), "Tk 50,000 right after a SIM swap");
    }

    @Test
    void a1_offThenOnAfterSimSwapKeepsTheLimit() {
        setup(bank, user, true);
        ScriptedUser thief = new ScriptedUser(false);
        lab.swapSim(MSISDN, "8988011234567890999", thief);
        setup(bank, thief, true);
        BankPortal p = new BankPortal(bank, lab.platform, lab.clock);
        turnOff(p);
        await("removed", () -> thief.lastScreen().contains("was removed"));
        setup(bank, thief, false);
        bigPaymentMustBeRefused();
    }

    @Test
    void a2_offBeforeTheSimSwapKeepsTheLimit() {
        setup(bank, user, true);
        BankPortal p = new BankPortal(bank, lab.platform, lab.clock);
        turnOff(p);
        ScriptedUser thief = new ScriptedUser(false);
        lab.swapSim(MSISDN, "8988011234567890999", thief);
        setup(bank, thief, true);
        bigPaymentMustBeRefused();
    }

    @Test
    void a3_settingUpAgainDuringCoolingOffKeepsTheLimit() {
        setup(bank, user, true);
        ScriptedUser thief = new ScriptedUser(false);
        lab.swapSim(MSISDN, "8988011234567890999", thief);
        setup(bank, thief, true);
        setup(bank, thief, false);
        bigPaymentMustBeRefused();
    }

    @Test
    void a4_firstSetupRightAfterASimSwapIsLimited() {
        ScriptedUser thief = new ScriptedUser(false);
        lab.swapSim(MSISDN, "8988011234567890999", thief);
        setup(bank, thief, true);
        bigPaymentMustBeRefused();
    }

    @Test
    void b1_twoBanksAtOnceGetDifferentSlots() {
        long r1 = lab.platform.startRegistration("demobank", MSISDN, 1001, ACCOUNT);
        long r2 = lab.platform.startRegistration("demowallet", MSISDN, 2001, ACCOUNT);
        byte[] m1 = lab.platform.activationToSign("demobank", r1, "4821", 4), m2 = lab.platform.activationToSign("demowallet", r2, "4821", 4);
        int slotAt = SotpCrypto.CTX_ACTIVATE.length + 8 + 4 + 1 + 2;
        assertNotEquals(m1[slotAt], m2[slotAt], "same slot number given to two banks");
    }

    @Test
    void b2_aBankCannotCancelAnotherBanksTicketOrRegistration() {
        setup(bank, user, true);
        Platform.Ticket t = lab.platform.prepareOtp("demobank", MSISDN, 1001);
        assertThrows(RuntimeException.class, () -> lab.platform.deliverPrepared("demowallet", t.id(), new byte[200]));
        try {
            lab.platform.deliverPrepared("demobank", t.id(), new byte[10]);
            fail();
        } catch (IllegalArgumentException e) {
            assertFalse(e.getMessage().contains("used ticket"), "the other bank burned the ticket: " + e.getMessage());
        }
    }

    @Test
    void b3_startingASetupDoesNotSwitchOffTheWorkingOne() {
        setup(bank, user, true);
        user.cancel();
        bank.enableSecureOtp(ACCOUNT);          // nobody answers it
        lab.smsc.drain();
        assertDoesNotThrow(() -> lab.platform.prepareOtp("demobank", MSISDN, 1001));
    }

    @Test
    void b4_theCodeGeneratorStopsAGuessingRun() {
        setup(bank, user, true);
        int sent = 0;
        try {
            for (int i = 0; i < 40; i++, sent++) {
                user.choose("Later");
                bank.sendOtp(ACCOUNT, 100 + i, 0, "");
            }
        } catch (IllegalStateException stop) { /* refused: good */ }
        assertTrue(sent < 40, "40 codes in a row, 3 guesses each, no limit");
    }

    @Test
    void c1_thePlatformAloneCannotShowACodeAsTheBank() {
        setup(bank, user, true);
        byte[] simId = Sop.simIdFromIccid(ICCID);                 // the insider has everything the platform has: no key at all
        byte[] body = Sop.otpPlaintext(new Sop.OtpBody("123456", 180, 100, "Attacker", 1), null);
        int n = user.screens().size();
        for (byte[] key : new byte[][] {new byte[32], SotpCrypto.sha256(simId), SotpCrypto.random(32)}) {
            user.choose("Show code").type(PIN);
            Platform.Ticket t = lab.platform.prepareOtp("demobank", MSISDN, 1001);
            int seen = lab.smsc.trafficSeen().size();
            lab.platform.deliverPrepared("demobank", t.id(), Sop.seal(key, SotpCrypto.KeyPair.generate().pub(), new Sop.Address(simId, 1001, 1), Sop.Header.decode(t.header()), body));
            await("forged code reaches the phone", () -> lab.smsc.trafficSeen().size() > seen);
            lab.smsc.drain();
        }
        assertEquals(n, user.screens().size(), "a platform insider put a payee of its choice on the bank's screen");
    }

    @Test
    void c2_aBankCannotResetThePinUnnoticedByTheOthers() {
        setup(bank, user, true);
        setup(wallet, user, false);
        user.type("4321").type("4321");
        wallet.unlockPinAfterCheck(ACCOUNT);
        await("the other bank hears of it", () -> bank.log().contains("account.pin_reset_elsewhere " + ACCOUNT));
        bigPaymentMustBeRefused();
    }

    @Test
    void c3_aFraudReportStopsABigPayment() {
        setup(bank, user, true);
        lab.clock.advanceSeconds(400 * 24 * 3600);                // an old, quiet account
        user.choose("I didn't request this");
        bank.sendOtp(ACCOUNT, 50, 0, "");
        await("reported", () -> bank.log().stream().anyMatch(l -> l.startsWith("fraud.reported")));
        bigPaymentMustBeRefused();
        lab.clock.advanceSeconds(47 * 3600);
        assertThrows(IllegalStateException.class, () -> bank.sendOtp(ACCOUNT, 51, 4_500_000, "New payee"), "still, 47 hours later");
        assertFalse(bank.verifyEnteredOtp(50, "000000"));
        user.choose("Later");
        assertDoesNotThrow(() -> bank.sendOtp(ACCOUNT, 52, 400_000, "Shop"), "small payments go on");
    }
}
