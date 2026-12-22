package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.mockbank.UssdMenu;
import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * Whole system on one machine: mock bank -> platform -> SMPP -> lab SMSC -> handset -> applet in jCardSim.
 * Ports the journeys of reference-python/tests/test_end_to_end.py and test_v05_sim_only.py to the real applet.
 */
class EndToEndTest {
    static final String MSISDN = "8801711000001";
    static final String ACCOUNT = "0012345674821";
    static final String PIN = "2580";

    LabNetwork lab;
    DemoBank bank;
    ScriptedUser user;
    LabNetwork.Subscriber sub;

    @BeforeEach
    void setUp() throws Exception {
        lab = new LabNetwork();
        bank = lab.addBank("demobank", "Demo Bank", 1001);
        lab.addBank("demowallet", "Demo Wallet", 2001);
        bank.addAccount(ACCOUNT, MSISDN);
        user = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        sub = lab.addSubscriber(MSISDN, "8988011234567890123", user);
    }

    @AfterEach
    void tearDown() throws Exception {
        lab.close();
    }

    /** Bank-led registration with the 6-digit setup code; first bank sets the PIN. */
    void register(String typedCode) {
        AtomicReference<String> code = new AtomicReference<>();
        user.typeWhenKnown(() -> typedCode != null ? typedCode : code.get()).type(PIN).type(PIN);
        code.set(bank.enableSecureOtp(ACCOUNT));
        await("bank decides on the setup", () -> bank.log().stream().anyMatch(l -> l.startsWith("setup.")));
        await("SIM shows the outcome", () -> {
            String s = user.lastScreen();
            return s != null && (s.contains("is ready") || s.contains("did not match"));
        });
    }

    String showCode(long ref, long poisha, String payee) {
        int before = user.screens().size();
        user.choose("Show code").type(PIN);
        bank.sendOtp(ACCOUNT, ref, poisha, payee);
        await("code on screen", () -> user.screens().size() >= before + 3);
        String screen = user.lastScreen();
        return screen.substring(0, screen.indexOf('\n')).replace(" ", "");
    }

    @Test
    void fullJourneyOverSmpp() {
        register(null);
        assertEquals("Demo Bank is ready. Codes from Demo Bank will now come here.", user.lastScreen());
        assertTrue(user.screens().get(0).startsWith("Set up SecureOTP for Demo Bank account ending 4821."));
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(MSISDN, 1001));

        String code = showCode(9001, 125075, "ABC Store");
        assertTrue(user.screens().contains("Demo Bank: pay Tk 1,250.75 to ABC Store. Enter your SecureOTP PIN to see your code."));
        assertEquals(6, code.length());
        assertTrue(bank.verifyEnteredOtp(9001, code), "bank accepts the code the customer read off the SIM");
        assertFalse(bank.verifyEnteredOtp(9001, code), "single use");

        await("receipt in the inbox", () -> !sub.handset().inbox().isEmpty());
        String receipt = sub.handset().inbox().get(0);
        assertTrue(receipt.startsWith("Demo Bank: code used for Tk 1,250.75 to ABC Store"));
        assertFalse(receipt.contains(code), "the receipt never contains the code");
    }

    @Test
    void noCodeAmountOrPayeeEverCrossesTheNetworkInClear() {
        register(null);
        String code = showCode(9002, 99999, "Secret Shop");
        byte[] bcd = new Sop.OtpBody(code, 180, 0, "", 0).encode();
        for (byte[] seen : lab.smsc.trafficSeen()) {
            String hex = Hex.encode(seen);
            assertFalse(new String(seen, StandardCharsets.ISO_8859_1).contains(code));
            assertFalse(hex.contains(Hex.encode(Hex.slice(bcd, 1, 4))), "OTP digits in BCD");
            assertFalse(new String(seen, StandardCharsets.ISO_8859_1).contains("Secret Shop"));
        }
        assertTrue(lab.platform.audit().stream().noneMatch(l -> l.contains(code)));
    }

    @Test
    void wrongSetupCodeIsRejectedByTheBank() {
        register("000000");
        assertEquals("The setup code did not match. Nothing was added. Ask Demo Bank for a new code.", user.lastScreen());
        assertEquals(Platform.SlotState.FAILED, lab.platform.slotState(MSISDN, 1001));
        assertFalse(bank.hasKeys(ACCOUNT));
        assertThrows(IllegalStateException.class, () -> bank.sendOtp(ACCOUNT, 1, 0, ""));
    }

    @Test
    void bankRejectsKeysSwappedByThePlatform() {
        // The SIM's proof covers both of its public keys and needs the setup code: anything swapped on the way fails the bank's check.
        byte[] simId = Sop.simIdFromIccid("8988011234567890123");
        SotpCrypto.KeyPair sign = SotpCrypto.KeyPair.generate(), box = SotpCrypto.KeyPair.generate(), evil = SotpCrypto.KeyPair.generate();
        byte[] keys = Hex.concat(sign.pub(), box.pub());
        byte[] k = SotpCrypto.bankKey(box.ecdh(bank.publicKey()), simId, 1001, 1, bank.publicKey(), keys);
        byte[] proof = SotpCrypto.slotProof(k, "123456", simId, 1001, 1, keys, "4821", Sop.DEFAULT_POLICY);
        assertArrayEquals(k, bank.openSetup(simId, 1, keys, proof, "123456", "4821", Sop.DEFAULT_POLICY));
        assertNull(bank.openSetup(simId, 1, Hex.concat(evil.pub(), evil.pub()), proof, "123456", "4821", Sop.DEFAULT_POLICY), "other keys");
        assertNull(bank.openSetup(simId, 1, Hex.concat(evil.pub(), box.pub()), proof, "123456", "4821", Sop.DEFAULT_POLICY), "another signing key");
        assertNull(bank.openSetup(simId, 1, Hex.concat(sign.pub(), evil.pub()), proof, "123456", "4821", Sop.DEFAULT_POLICY), "another key for codes");
        assertNull(bank.openSetup(simId, 1, new byte[keys.length], proof, "123456", "4821", Sop.DEFAULT_POLICY), "not a point of the curve");
        assertNull(bank.openSetup(simId, 1, keys, proof, "123457", "4821", Sop.DEFAULT_POLICY), "another setup code");
        assertNull(bank.openSetup(simId, 2, keys, proof, "123456", "4821", Sop.DEFAULT_POLICY), "another key version");
        assertNull(bank.openSetup(simId, 1, keys, proof, "123456", "0193", Sop.DEFAULT_POLICY), "the SIM showed another account");
        assertNull(bank.openSetup(simId, 1, keys, proof, "123456", "4821", 0), "the SIM was told another permission");
    }

    @Test
    void notMeReachesTheBankSignedBySim() {
        register(null);
        user.choose("I didn't request this");
        bank.sendOtp(ACCOUNT, 9003, 0, "");
        await("bank gets the report", () -> bank.log().contains("fraud.reported " + MSISDN + " ref 9003"));
        assertEquals("Reported to Demo Bank. Do not share any code.", user.lastScreen());
    }

    @Test
    void lockedPinIsUnlockedByTheBankAfterAnInPersonCheck() {
        register(null);
        int before = user.screens().size();
        user.choose("Show code").type("1111").type("1111").type("1111");
        bank.sendOtp(ACCOUNT, 9004, 0, "");
        await("locked", () -> "SecureOTP locked. Contact your bank.".equals(user.lastScreen()) && user.screens().size() > before);
        user.type("4321").type("4321");
        bank.unlockPinAfterCheck(ACCOUNT);
        await("new PIN set", () -> "PIN changed.".equals(user.lastScreen()));
        int n = user.screens().size();
        user.choose("Show code").type("4321");
        bank.sendOtp(ACCOUNT, 9005, 0, "");
        await("code shown with the new PIN", () -> user.screens().size() >= n + 3 && user.lastScreen().contains("Never tell"));
    }

    @Test
    void codesLeaveTheSimAfterFiveMinutesAndExpireAtTheBank() {
        register(null);
        user.choose("Later");
        bank.sendOtp(ACCOUNT, 9006, 0, "");
        await("code held on the SIM", () -> { lab.smsc.drain(); return sub.card().state(0)[4] == 1; });
        lab.advance(181);
        assertFalse(bank.verifyEnteredOtp(9006, "000000"));
        lab.advance(120);
        assertEquals(0, sub.card().state(0)[4], "wiped 5 minutes after arrival");
    }

    // ------------------------------------------------------------------ the other ways to start (JOURNEYS.md R2, R5, R6)
    /** The customer types the code the bank gives them in its own way. */
    private void bankGivesTheCode() {
        AtomicReference<String> code = new AtomicReference<>();
        bank.serveCustomerRequests((account, c, newSim) -> {
            assertEquals(ACCOUNT, account);
            code.set(c);
        });
        user.typeWhenKnown(code::get).type(PIN).type(PIN);
    }

    @Test
    void customerAsksFromTheSimMenu() {
        user.choose("Add a bank").choose("Demo Bank");
        bankGivesTheCode();
        sub.handset().openSimMenu();
        await("the bank is ready", () -> user.lastScreen().equals("Demo Bank is ready. Codes from Demo Bank will now come here."));
        assertTrue(user.screens().stream().anyMatch(s -> s.startsWith("Request sent to Demo Bank.")));
        assertEquals("482615".length(), showCode(9001, 0, "").length());
    }

    @Test
    void customerAsksWithAnOrdinarySms() {
        bankGivesTheCode();
        sub.handset().sendText(LabNetwork.SHORT_CODE, "secureotp demobank");
        await("the bank is ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));
        int screens = user.screens().size();
        sub.handset().sendText(LabNetwork.SHORT_CODE, "REG DEMOBANK");
        await("asked again for nothing", () -> bank.log().contains("setup.request_already_on " + ACCOUNT));
        assertEquals(screens, user.screens().size());
    }

    @Test
    void strangersCannotUseTheRequestToPesterACustomer() {
        AtomicReference<Integer> given = new AtomicReference<>(0);
        bank.serveCustomerRequests((account, c, newSim) -> given.updateAndGet(n -> n + 1));
        for (int i = 0; i < 20; i++) sub.handset().sendText(LabNetwork.SHORT_CODE, "SECUREOTP DEMOBANK");
        for (String odd : new String[] {"SECUREOTP", "SECUREOTP NOBANK", "HELLO DEMOBANK", "SECUREOTP !!!"}) sub.handset().sendText(LabNetwork.SHORT_CODE, odd);
        await("requests passed on", () -> given.get() == 3);
        long asked = lab.platform.audit().stream().filter(l -> l.startsWith("registration.requested")).count();
        assertEquals(3, asked, "three in an hour");
        assertEquals(Platform.SlotState.WAITING_PROOF, lab.platform.slotState(MSISDN, 1001), "and nothing is set up by asking");
    }

    @Test
    void sharedShortCodeLeadsToTheBanksOwnSignIn() {
        UssdMenu menu = UssdMenu.shared(lab.platform, java.util.List.of(new UssdMenu.Bank(bank, (m, p) -> m.equals(MSISDN) && p.equals("9753"))));
        UssdMenu.Session wrong = menu.dial(MSISDN, UssdMenu.Language.EN);
        wrong.press("1");
        assertEquals("Cancelled. Nothing was changed.", wrong.press("0000"));
        assertTrue(wrong.ended());

        UssdMenu.Session s = menu.dial(MSISDN, UssdMenu.Language.EN);
        assertEquals("SecureOTP\nChoose your bank or wallet:\n1 Demo Bank", s.screen());
        assertEquals("Demo Bank: enter your Demo Bank USSD PIN to continue", s.press("1"));
        assertEquals("SecureOTP will show Demo Bank codes for account ending 4821 privately on this phone.\n1 Continue\n2 Cancel", s.press("9753"));
        user.typeWhenKnown(() -> s.ended() ? s.screen().substring(17, 24).replace(" ", "") : null).type(PIN).type(PIN);
        assertTrue(s.press("1").startsWith("Your setup code: "));
        assertTrue(s.ended());
        await("the bank is ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));

        UssdMenu.Session own = UssdMenu.ofBank(lab.platform, bank).dial(MSISDN, UssdMenu.Language.BN);
        assertTrue(own.screen().contains("৭ SecureOTP চালু করুন"));
        assertTrue(own.press("7").contains("অ্যাকাউন্ট শেষ ৪৮২১"));
        assertEquals("অ্যাকাউন্ট শেষ ৪৮২১-এর জন্য SecureOTP আগে থেকেই চালু।", own.press("1"));
    }
}
