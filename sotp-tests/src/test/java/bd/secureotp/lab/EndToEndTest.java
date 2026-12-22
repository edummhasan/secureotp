package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.DemoBank;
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
        byte[] proof = SotpCrypto.slotProof(k, "123456", simId, 1001, 1, keys);
        assertArrayEquals(k, bank.openSetup(simId, 1, keys, proof, "123456"));
        assertNull(bank.openSetup(simId, 1, Hex.concat(evil.pub(), evil.pub()), proof, "123456"), "other keys");
        assertNull(bank.openSetup(simId, 1, Hex.concat(evil.pub(), box.pub()), proof, "123456"), "another signing key");
        assertNull(bank.openSetup(simId, 1, Hex.concat(sign.pub(), evil.pub()), proof, "123456"), "another key for codes");
        assertNull(bank.openSetup(simId, 1, new byte[keys.length], proof, "123456"), "not a point of the curve");
        assertNull(bank.openSetup(simId, 1, keys, proof, "123457"), "another setup code");
        assertNull(bank.openSetup(simId, 2, keys, proof, "123456"), "another key version");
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
}
