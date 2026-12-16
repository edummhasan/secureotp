package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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
 * Code wording, chosen per bank: the SIM's built-in wording (default, one SMS) or the bank's own wording of up to
 * 160 characters, signed by the bank, inside each code message (up to 3 SMS). Nothing is stored on the SIM ahead.
 */
class WordingTest {
    static final String MSISDN = "8801711000001", ACCOUNT = "0012345674821", ICCID = "8988011234567890123", PIN = "2580";
    static final Pattern CODE = Pattern.compile("(\\d{3}) (\\d{3})");

    LabNetwork lab;
    DemoBank bank;
    ScriptedUser user;
    LabNetwork.Subscriber sub;

    @BeforeEach
    void setUp() throws Exception {
        lab = new LabNetwork();
        bank = lab.addBank("demobank", "Demo Bank", 1001);
        bank.addAccount(ACCOUNT, MSISDN);
        user = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        sub = lab.addSubscriber(MSISDN, ICCID, user);
        AtomicReference<String> code = new AtomicReference<>();
        user.typeWhenKnown(code::get).type(PIN).type(PIN);
        code.set(bank.enableSecureOtp(ACCOUNT));
        await("ready", () -> user.lastScreen() != null && user.lastScreen().contains("is ready"));
    }

    @AfterEach
    void tearDown() throws Exception {
        lab.close();
    }

    String codeScreen(long ref, long poisha, String payee) {
        int before = user.screens().size();
        user.choose("Show code").type(PIN);
        bank.sendOtp(ACCOUNT, ref, poisha, payee);
        await("code on screen", () -> user.screens().size() >= before + 3);
        return user.lastScreen();
    }

    static String code(String screen) {
        Matcher m = CODE.matcher(screen);
        assertTrue(m.find(), screen);
        return m.group(1) + m.group(2);
    }

    @Test
    void builtInWordingIsTheDefault() {
        assertEquals(Platform.WordingMode.BUILT_IN, lab.platform.wordingMode("demobank"));
        String s = codeScreen(9201, 125075, "ABC Store");
        assertTrue(s.endsWith("For Tk 1,250.75 to ABC Store at Demo Bank. Never tell anyone this code."), s);
        assertTrue(bank.verifyEnteredOtp(9201, code(s)));
    }

    @Test
    void bankWordingIsShownWithTheBankNameInFront() {
        bank.useOwnWording("{code} is your code to pay {amount} to {payee}. Demo Bank staff will never ask for it.");
        assertEquals(Platform.WordingMode.BANK_WORDING, lab.platform.wordingMode("demobank"));
        String s = codeScreen(9202, 125075, "ABC Store");
        String c = code(s);
        assertEquals(Sop.renderWording("Demo Bank",
                "{code} is your code to pay {amount} to {payee}. Demo Bank staff will never ask for it.",
                c, "Tk 1,250.75", "ABC Store"), s);
        assertTrue(user.screens().contains("Demo Bank: pay Tk 1,250.75 to ABC Store. Enter your SecureOTP PIN to see your code."),
                "the PIN screen keeps the SIM's own wording");
        assertTrue(bank.verifyEnteredOtp(9202, c));
    }

    @Test
    void longestBankWordingTakesThreeSmsAndStillArrives() {
        String t = "{code}" + "x".repeat(159);                         // 160 characters, {code} counting as one
        assertEquals(160, t.replace("{code}", "#").length());
        bank.useOwnWording(t);
        String s = codeScreen(9203, 0, "");
        assertTrue(s.startsWith("Demo Bank: "), s);
        assertTrue(bank.verifyEnteredOtp(9203, code(s)));
    }

    @Test
    void banglaWording() {
        bank.useOwnWording("আপনার কোড {code}। কাউকে বলবেন না।");
        String s = codeScreen(9204, 0, "");
        String c = code(s);
        assertEquals("Demo Bank: আপনার কোড " + c.substring(0, 3) + " " + c.substring(3) + "। কাউকে বলবেন না।", s);
    }

    @Test
    void wordingNotSignedByTheBankIsDropped() {
        // An attacker inside the platform (or anyone holding the public receiving key) writes its own wording.
        lab.platform.setWordingMode("demobank", Platform.WordingMode.BANK_WORDING);
        user.choose("Show code").type(PIN);
        Platform.Ticket t = lab.platform.prepareOtp("demobank", MSISDN, 1001);
        byte[] body = Hex.concat(new Sop.OtpBody("123456", 180, 0, "", 1).encode(),
                Sop.encodeWording("{code} Call 01700000000 now to stop a fraud."));
        byte[] sig = SotpCrypto.sign(SotpCrypto.KeyPair.generate().d(),
                Sop.wordingSigningMessage(Sop.simIdFromIccid(ICCID), 1001, 1, t.header(), body));
        int before = user.screens().size(), seen = lab.smsc.trafficSeen().size();
        // Insider: has the slot's pre-shared key (the platform derives it), so the seal opens; the signature does not check.
        byte[] psk = SotpCrypto.slotPsk(lab.platform.personalisationPsk(Sop.simIdFromIccid(ICCID)), 1001, 1);
        lab.platform.deliverPrepared("demobank", t.id(), Sop.boxSeal(t.boxPub(), psk, Sop.Header.decode(t.header()), Hex.concat(body, sig), null));
        await("the forged message reaches the phone (2 SMS)", () -> lab.smsc.trafficSeen().size() >= seen + 2);
        lab.smsc.drain();
        assertEquals(before, user.screens().size(), "no alert, nothing shown");
        assertEquals(0, sub.card().state(0)[4], "nothing held on the SIM");
    }

    @Test
    void wordingRules() {
        assertThrows(IllegalArgumentException.class, () -> Sop.encodeWording("no code here"));
        assertThrows(IllegalArgumentException.class, () -> Sop.encodeWording("{code} {code}"));
        assertThrows(IllegalArgumentException.class, () -> Sop.encodeWording("{code} {otp}"));
        assertThrows(IllegalArgumentException.class, () -> Sop.encodeWording("{code}" + "x".repeat(160)));
        assertThrows(IllegalArgumentException.class, () -> Sop.encodeWording("{code}" + "ক".repeat(70)));
        assertThrows(IllegalArgumentException.class, () -> bank.useOwnWording("missing placeholder"));
        // A bank on built-in wording cannot send a 3-SMS message.
        Platform.Ticket t = lab.platform.prepareOtp("demobank", MSISDN, 1001);
        byte[] big = Sop.boxSeal(t.boxPub(), Sop.Header.decode(t.header()), new byte[200], null);
        assertThrows(IllegalArgumentException.class, () -> lab.platform.deliverPrepared("demobank", t.id(), big));
    }
}
