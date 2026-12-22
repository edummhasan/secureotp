package bd.secureotp.applet;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The real applet in jCardSim, driven through a virtual handset exactly like a phone drives a SIM (ENVELOPE, FETCH,
 * TERMINAL RESPONSE). The bank and platform side is the host code (BouncyCastle), so every check here is two
 * independent implementations of protocol 3.0 agreeing.
 */
class AppletTest {
    static final byte[] SIM_ID = Hex.decode("0102030405060708");
    static final long SID = 1001;
    static final int VER = 1, SLOT = 3;
    static final long TS = 1796540400L;
    static final SotpCrypto.BankKeys BANK = SotpCrypto.BankKeys.generate(), WALLET = SotpCrypto.BankKeys.generate();
    static final String CODE = "48213977";
    static final byte[] SIM_PSK = SotpCrypto.sha256("lab SIM key".getBytes());
    static final byte[] PSK = SotpCrypto.slotPsk(SIM_PSK, SID, VER), PLATFORM_KEY = SotpCrypto.platformKey(SIM_PSK, SID, VER);
    static final Sop.Address TO = new Sop.Address(SIM_ID, SID, VER);

    LabCard card;
    /** The key the bank agreed with this card at setup. */
    byte[] bankKey;

    @BeforeEach
    void setUp() {
        card = new LabCard("+8801711000001", SIM_ID, SIM_PSK, List.of(entry("Demo Bank", BANK), entry("Demo Wallet", WALLET)));
    }

    // ------------------------------------------------------------------ helpers
    static Sop.CatalogEntry entry(String name, SotpCrypto.BankKeys k) {
        return new Sop.CatalogEntry(name, SotpCrypto.kemKeyHash(k.kem().pub()));
    }

    static byte[] activate(int nameIdx, long sid, int slot, long counter, String hint) {
        return Sop.withMac(SotpCrypto.slotPsk(SIM_PSK, sid, VER), SIM_ID, Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, slot, counter, TS, sid, VER),
                Sop.activateBody(nameIdx, hint, Sop.DEFAULT_POLICY)));
    }

    static byte[] keyPart(SotpCrypto.BankKeys bank, int nameIdx, long sid, int slot, int part) {
        return Sop.withMac(SotpCrypto.slotPsk(SIM_PSK, sid, VER), SIM_ID, Sop.plain(new Sop.Header(Sop.BANK_KEY, slot, 1, TS),
                Sop.bankKeyBody(sid, VER, nameIdx, part, bank.kem().pub())));
    }

    void deliverKey(SotpCrypto.BankKeys bank, int nameIdx, long sid, int slot) {
        for (int i = 0; i < 4; i++) card.deliver(keyPart(bank, nameIdx, sid, slot, i));
    }

    /** What the bank does with a SLOT_PROOF: the key it shares with this SIM. */
    static byte[] bankKeyFrom(byte[] proof, SotpCrypto.BankKeys bank, long sid) {
        byte[] ct = Hex.slice(proof, 11, 1099);
        return SotpCrypto.bankKey(bank.kem().decapsulate(ct), SotpCrypto.slotPsk(SIM_PSK, sid, VER), SIM_ID, sid, VER, bank.kem().pub(), ct);
    }

    static byte[] notice(long counter, int type, byte[] body) {
        return Sop.seal(PLATFORM_KEY, TO, new Sop.Header(type, SLOT, counter, TS + counter), body);
    }

    byte[] ready(long counter) {
        return notice(counter, Sop.SLOT_STATUS, Hex.concat(new byte[] {Sop.ST_READY}, SotpCrypto.confirmTag(bankKey, SIM_ID, SID, VER)));
    }

    byte[] otp(long counter, String code, long poisha, String payee) {
        return otp(counter, code, poisha, payee, null);
    }

    byte[] otp(long counter, String code, long poisha, String payee, String wording) {
        return Sop.seal(bankKey, TO, new Sop.Header(Sop.OTP_DELIVER, SLOT, counter, TS + counter),
                Sop.otpPlaintext(new Sop.OtpBody(code, 180, poisha, payee, 7001), wording));
    }

    /** Setup, PIN 1234, then the bank's confirmation. Returns the SLOT_PROOF. */
    byte[] setUpBank() {
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        List<byte[]> mo = card.takeMo();
        assertEquals(1, mo.size(), "one SLOT_PROOF (nine SMS joined)");
        bankKey = bankKeyFrom(mo.get(0), BANK, SID);
        card.deliver(ready(41));
        return mo.get(0);
    }

    // ------------------------------------------------------------------ setup
    @Test
    void setupAgreesAKeyWithTheBankAndProvesTheSetupCode() {
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        assertTrue(card.user.screens().isEmpty(), "nothing shown until ACTIVATE_SLOT");
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        List<String> s = card.user.screens();
        assertEquals("Set up SecureOTP for Demo Bank account ending 4821. Enter the setup code from Demo Bank. It is not your PIN.", s.get(0));
        assertEquals("Choose a 4-6 digit SecureOTP PIN. Keep it secret.", s.get(1));
        assertEquals("Enter the same PIN again", s.get(2));
        assertEquals("Setup sent. Waiting for Demo Bank to confirm. You can close this screen.", s.get(3));

        byte[] proof = card.takeMo().get(0);
        assertEquals(Sop.SLOT_PROOF_LEN + 16, proof.length);
        assertArrayEquals(Hex.decode("030203" + "00000028" + "6b1507f0"), Hex.slice(proof, 0, 11));
        byte[] k = bankKeyFrom(proof, BANK, SID);
        assertArrayEquals(SotpCrypto.slotProof(k, CODE, SIM_ID, SID, VER, Hex.slice(proof, 11, 1099)), Hex.slice(proof, 1099, 1131), "setup proof");
        assertNotNull(Sop.checkMac(PSK, SIM_ID, proof), "MO MAC under the slot's key");
        assertNull(Sop.checkMac(SotpCrypto.slotPsk(SIM_PSK, SID, 2), SIM_ID, proof));
        LabCard.State st = card.state(SLOT);
        assertEquals(1, st.status(), "pending until the bank confirms");
        assertTrue(st.pinSet());
    }

    @Test
    void messagesOfASetupMayArriveInAnyOrder() {
        card.user.type(CODE).type("1234").type("1234");
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        for (int part : new int[] {2, 0, 3}) card.deliver(keyPart(BANK, 0, SID, SLOT, part));
        assertTrue(card.user.screens().isEmpty(), "waits for the whole key");
        card.deliver(keyPart(BANK, 0, SID, SLOT, 1));
        assertEquals(1, card.takeMo().size());
    }

    @Test
    void aWrongSetupCodeGivesAWrongProof() {
        card.user.type("11111111").type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        byte[] proof = card.takeMo().get(0);
        byte[] k = bankKeyFrom(proof, BANK, SID);
        assertFalse(java.util.Arrays.equals(SotpCrypto.slotProof(k, CODE, SIM_ID, SID, VER, Hex.slice(proof, 11, 1099)), Hex.slice(proof, 1099, 1131)));
        card.deliver(notice(41, Sop.SLOT_STATUS, new byte[] {Sop.ST_FAILED}));
        assertEquals("The setup code did not match. Nothing was added. Ask Demo Bank for a new code.", card.user.lastScreen());
        assertEquals(4, card.state(SLOT).status(), "revoked");
    }

    @Test
    void aBankKeyOutsideTheCatalogIsIgnored() {
        card.user.type(CODE);
        deliverKey(SotpCrypto.BankKeys.generate(), 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        assertTrue(card.user.screens().isEmpty());
        assertEquals(0, card.state(SLOT).status());
        // the real key still works afterwards
        card.user.type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        assertEquals(1, card.takeMo().size());
    }

    byte[] entryMessage(byte[] key, long counter, int idx, Sop.CatalogEntry e) {
        return Sop.catalogEntryMessage(key, SIM_ID, counter, TS, idx, e);
    }

    @Test
    void theIssuerAddsABankToASimInUse() {
        byte[] issuer = SotpCrypto.issuerKey(LabCard.ISSUER_MASTER, SIM_ID);
        SotpCrypto.BankKeys late = SotpCrypto.BankKeys.generate();
        setUpBank();
        byte[] add = entryMessage(issuer, 5, 2, entry("Late Bank", late));
        assertTrue(bd.secureotp.protocol.Ota.commandPacket(bd.secureotp.protocol.Ota.SECUREOTP_TAR, 1, add).length <= 140 - 3, "one SMS");
        card.deliver(add);
        card.user.type(CODE);
        deliverKey(late, 2, 3003, 5);
        card.deliver(activate(2, 3003, 5, 1, ""));
        assertTrue(card.user.screens().contains("Add Late Bank to SecureOTP. Enter the setup code from Late Bank."), card.user.screens().toString());
        assertEquals(1, card.takeMo().size());
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "123456", 100, "Shop"));
        assertTrue(card.user.lastScreen().startsWith("123 456"), "the first bank still works");
    }

    @Test
    void theIssuerGivesABankANewKey() {
        byte[] issuer = SotpCrypto.issuerKey(LabCard.ISSUER_MASTER, SIM_ID);
        SotpCrypto.BankKeys next = SotpCrypto.BankKeys.generate();
        setUpBank();
        byte[] m = entryMessage(issuer, 5, 0, entry("Demo Bank", next));
        card.deliver(m);
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "123456", 100, "Shop"));
        assertTrue(card.user.lastScreen().startsWith("123 456"), "the agreed key does not change");
        int n = card.user.screens().size();
        card.user.type(CODE);
        deliverKey(BANK, 0, SID, SLOT);                                                 // the retired key
        card.deliver(activate(0, SID, SLOT, 60, ""));
        assertEquals(n, card.user.screens().size(), "refused");
        card.deliver(entryMessage(issuer, 6, 0, entry("Demo Bank", BANK)));             // back again: the issuer may
        card.deliver(m);                                                                // a replay: ignored
        deliverKey(BANK, 0, SID, SLOT);
        assertTrue(card.user.screens().size() > n);
    }

    @Test
    void nobodyButTheIssuerChangesTheCatalog() {
        SotpCrypto.BankKeys attacker = SotpCrypto.BankKeys.generate();
        for (byte[] key : new byte[][] {SIM_PSK, PSK, PLATFORM_KEY, new byte[32], SotpCrypto.issuerKey(LabCard.ISSUER_MASTER, new byte[8])}) {
            card.deliver(entryMessage(key, 9, 0, entry("Demo Bank", attacker)));
        }
        byte[] issuer = SotpCrypto.issuerKey(LabCard.ISSUER_MASTER, SIM_ID);
        card.deliver(entryMessage(issuer, 10, 0, entry("Demo Bamk", attacker)));        // a bank's name never changes
        card.deliver(entryMessage(issuer, 11, 9, entry("Far Bank", attacker)));         // no gaps
        card.user.type(CODE);
        deliverKey(attacker, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, ""));
        assertTrue(card.user.screens().isEmpty(), "the attacker's key is not the bank's");
        card.user.type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        assertEquals(1, card.takeMo().size(), "the real one still is");
    }

    @Test
    void aFullCatalogOf256BanksFits() {
        java.util.ArrayList<Sop.CatalogEntry> all = new java.util.ArrayList<>();
        for (int i = 0; i < 255; i++) all.add(new Sop.CatalogEntry(String.format("Bank No. %03d", i), new byte[32]));
        all.add(entry("Demo Bank", BANK));
        card = new LabCard("+8801711000005", SIM_ID, SIM_PSK, all);
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 255, SID, SLOT);
        card.deliver(activate(255, SID, SLOT, 40, "4821"));
        assertEquals(1, card.takeMo().size());
        assertTrue(card.user.screens().get(0).startsWith("Set up SecureOTP for Demo Bank"));
    }

    @Test
    void setupMessagesWithoutThePlatformMacAreIgnored() {
        card.user.type(CODE);
        deliverKey(BANK, 0, SID, SLOT);
        byte[] m = activate(0, SID, SLOT, 40, "4821");
        m[m.length - 1] ^= 1;
        card.deliver(m);
        assertTrue(card.user.screens().isEmpty());
        LabCard other = new LabCard("+8801711000002", SIM_ID, SotpCrypto.sha256("other".getBytes()), List.of(entry("Demo Bank", BANK)));
        other.deliver(activate(0, SID, SLOT, 40, "4821"));
        for (int i = 0; i < 4; i++) other.deliver(keyPart(BANK, 0, SID, SLOT, i));
        assertTrue(other.user.screens().isEmpty(), "messages for another SIM's key");
    }

    @Test
    void theSimSaysReadyOnlyWithTheBanksConfirmation() {
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        card.takeMo();
        int n = card.user.screens().size();
        card.deliver(notice(41, Sop.SLOT_STATUS, new byte[] {Sop.ST_READY}));                               // platform alone
        card.deliver(notice(42, Sop.SLOT_STATUS, Hex.concat(new byte[] {Sop.ST_READY}, new byte[16])));
        assertEquals(n, card.user.screens().size());
        assertEquals(1, card.state(SLOT).status(), "still pending");
    }

    @Test
    void secondBankAsksOnlyForTheCodeNotANewPin() {
        setUpBank();
        card.user.type("123456");
        deliverKey(WALLET, 1, 2002, 4);
        card.deliver(activate(1, 2002, 4, 1, ""));
        List<String> s = card.user.screens();
        assertEquals("Add Demo Wallet to SecureOTP. Enter the setup code from Demo Wallet.", s.get(s.size() - 2));
        assertEquals("Setup sent. Waiting for Demo Wallet to confirm. You can close this screen.", s.get(s.size() - 1));
        assertEquals(1, card.takeMo().size());
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "482615", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("482 615"), "the first bank still works");
    }

    @Test
    void everySetupMakesAFreshKey() {
        byte[] first = setUpBank(), k1 = bankKey;
        card.user.type(CODE);
        card.deliver(activate(0, SID, SLOT, 60, "4821"));
        byte[] second = card.takeMo().get(0);
        assertFalse(java.util.Arrays.equals(Hex.slice(first, 11, 1099), Hex.slice(second, 11, 1099)));
        assertFalse(java.util.Arrays.equals(k1, bankKeyFrom(second, BANK, SID)));
    }

    // ------------------------------------------------------------------ codes
    @Test
    void readyThenAnOtpIsShownAfterThePin() {
        setUpBank();
        assertEquals("Demo Bank is ready. Codes from Demo Bank will now come here.", card.user.lastScreen());
        assertEquals(2, card.state(SLOT).status());
        card.user.choose("Show code").type("1234");
        byte[] m = otp(42, "004817", 500_000, "ABC Store");
        assertEquals(Sop.OTP_LEN_BUILT_IN, m.length);
        assertEquals(1, bd.secureotp.protocol.Tpdu.commandPacketSegments(bd.secureotp.protocol.Ota.commandPacket(bd.secureotp.protocol.Ota.SECUREOTP_TAR, 1, m)).size(), "one SMS");
        card.deliver(m);
        List<String> s = card.user.screens();
        assertEquals("SecureOTP: Demo Bank payment code [Show code, Later, I didn't request this]", s.get(s.size() - 3));
        assertEquals("Demo Bank: pay Tk 5,000.00 to ABC Store. Enter your SecureOTP PIN to see your code.", s.get(s.size() - 2));
        assertEquals("004 817\nFor Tk 5,000.00 to ABC Store at Demo Bank. Never tell anyone this code.", s.get(s.size() - 1));
        assertEquals(42, card.state(SLOT).counter());
    }

    @Test
    void bankWordingFitsTwoSmsAndEveryCodeMessageHasOneOfTwoLengths() {
        setUpBank();
        String w = "{code}" + "x".repeat(159);
        byte[] m = otp(42, "004817", 500_000, "ABC Store", w);
        assertEquals(m.length, otp(43, "1234", 0, "", "{code}").length, "length says nothing about the text");
        assertEquals(otp(43, "1234", 0, "").length, otp(43, "12345678", 99_999_999, "A long shop name").length);
        assertEquals(2, bd.secureotp.protocol.Tpdu.commandPacketSegments(bd.secureotp.protocol.Ota.commandPacket(bd.secureotp.protocol.Ota.SECUREOTP_TAR, 1, m)).size());
        card.user.choose("Show code").type("1234");
        card.deliver(m);
        assertTrue(card.user.lastScreen().startsWith("Demo Bank: 004 817xxx"));
    }

    @Test
    void signInCodeAndExactAmounts() {
        setUpBank();
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "482615", 0, ""));
        assertEquals("482 615\nEnter this code on the Demo Bank screen. Never tell anyone this code.", card.user.lastScreen());
        card.user.choose("Show code").type("1234");
        card.deliver(otp(51, "12345678", 125075, "X"));
        assertEquals("1234 5678\nFor Tk 1,250.75 to X at Demo Bank. Never tell anyone this code.", card.user.lastScreen());
        card.user.choose("Show code").type("1234");
        card.deliver(otp(52, "1234", 5, "Y"));
        assertEquals("1234\nFor Tk 0.05 to Y at Demo Bank. Never tell anyone this code.", card.user.lastScreen());
        card.user.choose("Show code").type("1234");
        card.deliver(otp(53, "111111", 4_294_967_295L, "Z"));
        assertEquals("111 111\nFor Tk 42,949,672.95 to Z at Demo Bank. Never tell anyone this code.", card.user.lastScreen());
    }

    @Test
    void banglaPayeeIsShownInUcs2() {
        setUpBank();
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "482615", 10000, "ঢাকা"));
        assertEquals("482 615\nFor Tk 100.00 to ঢাকা at Demo Bank. Never tell anyone this code.", card.user.lastScreen());
    }

    @Test
    void replayedAndTamperedMessagesAreDropped() {
        setUpBank();
        byte[] m = otp(50, "482615", 0, "");
        card.user.choose("Later");
        card.deliver(m);
        int n = card.user.screens().size();
        card.deliver(m);                                           // replay
        byte[] t = otp(51, "482615", 0, "");
        t[t.length - 1] ^= 1;                                      // tampered tag
        card.deliver(t);
        assertEquals(n, card.user.screens().size());
        assertEquals(50, card.state(SLOT).counter());
    }

    @Test
    void cancellingThePinScreenCostsNoTry() {
        setUpBank();
        card.user.choose("Show code").cancel();
        card.deliver(otp(50, "482615", 0, ""));
        assertEquals(3, card.state(SLOT).pinTries());
    }

    @Test
    void threeWrongPinsLockAndTheBankUnlocks() {
        setUpBank();
        card.user.choose("Show code").type("0000").type("0000").type("0000");
        card.deliver(otp(50, "482615", 0, ""));
        assertEquals("SecureOTP locked. Contact your bank.", card.user.lastScreen());
        assertEquals(0, card.state(SLOT).pinTries());
        assertTrue(card.user.screens().contains("Wrong PIN. 2 tries left."));

        // The bank re-verifies the customer in person and sends UNLOCK sealed with its key.
        card.user.type("5678").type("5678");
        card.deliver(Sop.seal(bankKey, TO, new Sop.Header(Sop.UNLOCK, SLOT, 51, TS), new byte[] {1}));
        assertEquals("PIN changed.", card.user.lastScreen());
        assertEquals(3, card.state(SLOT).pinTries());

        card.user.choose("Show code").type("5678");
        card.deliver(otp(52, "998877", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("998 877"));
    }

    @Test
    void unlockFromThePlatformIsRefused() {
        setUpBank();
        card.user.type("5678").type("5678");
        card.deliver(notice(51, Sop.UNLOCK, new byte[] {1}));
        assertNotEquals("PIN changed.", card.user.lastScreen());
        assertEquals(2, card.user.pendingAnswers());
    }

    @Test
    void codesAreWipedFiveMinutesAfterArrivalShownOrNot() {
        setUpBank();
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 0, ""));
        card.user.choose("Show code").type("1234");
        card.deliver(otp(51, "123456", 0, ""));
        assertEquals(2, card.state(SLOT).codesHeld());
        card.handset.advance(299);
        assertEquals(2, card.state(SLOT).codesHeld());
        card.handset.advance(1);
        assertEquals(0, card.state(SLOT).codesHeld());
        card.user.choose("Pending requests");
        card.handset.openSimMenu();
        assertEquals("No requests.", card.user.lastScreen());
    }

    @Test
    void customerCanKeepCodesTenMinutes() {
        setUpBank();
        card.user.choose("Settings").type("1234").choose("10 minutes");
        card.handset.openSimMenu();
        assertEquals("Saved.", card.user.lastScreen());
        assertEquals(10, card.state(SLOT).keepMinutes());
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 0, ""));
        card.handset.advance(301);
        assertEquals(1, card.state(SLOT).codesHeld());
        card.handset.advance(299);
        assertEquals(0, card.state(SLOT).codesHeld());
    }

    @Test
    void pendingRequestsShowStateAndExpiredCodesAreNotShown() {
        setUpBank();
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 0, ""));
        // menu, then the list; choose the code, then PIN
        card.user.choose("Pending requests").choose("Demo Bank sign-in: waiting for you").type("1234");
        card.handset.openSimMenu();
        assertTrue(card.user.lastScreen().startsWith("482 615"));
        card.handset.advance(181);                                 // TTL 180 s, keep time 5 min
        card.user.choose("Pending requests").choose("Demo Bank sign-in: expired");
        card.handset.openSimMenu();
        assertEquals("This code request expired. Ask Demo Bank for a new code.", card.user.lastScreen());
    }

    @Test
    void notMeSendsAReportOnlyTheBankCanCheckWithoutAPin() {
        setUpBank();
        card.user.choose("I didn't request this");
        card.deliver(otp(42, "004817", 0, "ABC Store"));
        assertEquals("Reported to Demo Bank. Do not share any code.", card.user.lastScreen());
        byte[] r = Sop.checkMac(PSK, SIM_ID, card.takeMo().get(0));
        assertNotNull(r, "MO MAC under the slot's pre-shared key");
        assertEquals(Sop.FRAUD_REPORT_LEN, r.length);
        assertEquals(1, r[11]);
        assertEquals(7001, Hex.readU32(r, 12));
        assertArrayEquals(SotpCrypto.moTag(bankKey, SIM_ID, SID, VER, Hex.slice(r, 0, 16)), Hex.slice(r, 16, 48));
        assertEquals(3, card.state(SLOT).pinTries());
    }

    @Test
    void revokeRemovesTheBankAndItsCodes() {
        setUpBank();
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 0, ""));
        card.deliver(notice(51, Sop.REVOKE_SLOT, new byte[] {1}));
        assertEquals("Demo Bank was removed from SecureOTP.", card.user.lastScreen());
        assertEquals(4, card.state(SLOT).status());
        assertEquals(0, card.state(SLOT).codesHeld());
    }

    // ------------------------------------------------------------------ who can do what
    @Test
    void thePlatformsKeyCannotShowACode() {
        setUpBank();
        int before = card.user.screens().size();
        byte[] body = Sop.otpPlaintext(new Sop.OtpBody("482615", 180, 0, "", 1), null);
        for (byte[] k : new byte[][] {PLATFORM_KEY, PSK, SIM_PSK}) {
            card.deliver(Sop.seal(k, TO, new Sop.Header(Sop.OTP_DELIVER, SLOT, 50, TS), body));
        }
        assertEquals(before, card.user.screens().size(), "nothing shown");
        assertEquals(0, card.state(SLOT).codesHeld());
        assertEquals(41, card.state(SLOT).counter(), "counter not advanced by forged messages");
    }

    @Test
    void breakingMlKemAloneOpensNothing() {
        // An attacker who has the ML-KEM secret (a future break, or the bank's stolen key) but not this SIM's key.
        byte[] proof = setUpBank(), ct = Hex.slice(proof, 11, 1099);
        byte[] guess = SotpCrypto.bankKey(BANK.kem().decapsulate(ct), new byte[32], SIM_ID, SID, VER, BANK.kem().pub(), ct);
        byte[] m = otp(50, "482615", 0, "");
        assertNull(Sop.open(guess, TO, m));
        assertNotNull(Sop.open(bankKey, TO, m));
    }

    @Test
    void oldProtocolMessagesAreIgnored() {
        setUpBank();
        int before = card.user.screens().size();
        byte[] m = otp(50, "482615", 0, "");
        m[0] = 2;
        card.deliver(m);
        assertEquals(before, card.user.screens().size());
    }

    @Test
    void aCatalogNotMadeForThisSimIsRefused() {
        assertThrows(IllegalStateException.class, () -> new LabCard("+8801711000004", SIM_ID, SIM_PSK, List.of()) {
            @Override
            byte[] catalogMac(byte[] psk, byte[] cat) {
                return SotpCrypto.catalogMac(SotpCrypto.sha256(psk), cat);
            }
        });
    }
}
