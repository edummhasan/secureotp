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
 * independent implementations of protocol 3.1 agreeing.
 */
class AppletTest {
    static final byte[] SIM_ID = Hex.decode("0102030405060708");
    static final long SID = 1001;
    static final int VER = 1, SLOT = 3;
    static final long TS = 1796540400L;
    static final SotpCrypto.BankKeys BANK = SotpCrypto.BankKeys.generate(), WALLET = SotpCrypto.BankKeys.generate();
    static final String CODE = "48213977";
    static final int CT_END = 11 + SotpCrypto.KEM_CT_LEN, PROOF_END = CT_END + 32;
    static final Sop.Address TO = new Sop.Address(SIM_ID, SID, VER);

    LabCard card;
    /** The key the bank agreed with this card at setup. */
    byte[] bankKey;

    @BeforeEach
    void setUp() {
        card = new LabCard("+8801711000001", SIM_ID, List.of(entry("Demo Bank", BANK), entry("Demo Wallet", WALLET)));
    }

    // ------------------------------------------------------------------ helpers
    static Sop.CatalogEntry entry(String name, SotpCrypto.BankKeys k) {
        return new Sop.CatalogEntry(name, SotpCrypto.kemKeyHash(k.kem().pub()));
    }

    static byte[] activate(int nameIdx, long sid, int slot, long counter, String hint) {
        return Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, slot, counter, TS, sid, VER), Sop.activateBody(nameIdx, hint, Sop.DEFAULT_POLICY));
    }

    static byte[] keyPart(SotpCrypto.BankKeys bank, int nameIdx, long sid, int slot, int part) {
        return Sop.plain(new Sop.Header(Sop.BANK_KEY, slot, 1, TS), Sop.bankKeyBody(sid, VER, nameIdx, part, bank.kem().pub()));
    }

    void deliverKey(SotpCrypto.BankKeys bank, int nameIdx, long sid, int slot) {
        for (int i = 0; i < 4; i++) card.deliver(keyPart(bank, nameIdx, sid, slot, i));
    }

    /** What the bank does with a SLOT_PROOF: the key it shares with this SIM. */
    static byte[] bankKeyFrom(byte[] proof, SotpCrypto.BankKeys bank, long sid) {
        byte[] ct = Hex.slice(proof, 11, CT_END);
        return SotpCrypto.bankKey(bank.kem().decapsulate(ct), SIM_ID, sid, VER, bank.kem().pub(), ct);
    }

    /** The bank's word on a setup under this key: SLOT_STATUS, or REVOKE_SLOT. */
    static byte[] notice(byte[] key, long counter, int status) {
        byte[] tag = status <= Sop.ST_WAITING_OLD ? SotpCrypto.confirmTag(key, SIM_ID, SID, VER) : SotpCrypto.noticeTag(key, SIM_ID, SID, VER, status);
        return Sop.plain(new Sop.Header(status == Sop.REVOKE_SLOT ? Sop.REVOKE_SLOT : Sop.SLOT_STATUS, SLOT, counter, TS + counter), Sop.statusBody(status, tag));
    }

    byte[] ready(long counter) {
        return notice(bankKey, counter, Sop.ST_READY);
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
        assertEquals(Sop.SLOT_PROOF_LEN, proof.length);
        assertArrayEquals(Hex.decode("030203" + "00000028" + "6b1507f0"), Hex.slice(proof, 0, 11));
        byte[] k = bankKeyFrom(proof, BANK, SID);
        assertArrayEquals(SotpCrypto.slotProof(k, CODE, SIM_ID, SID, VER, Hex.slice(proof, 11, CT_END), "4821", Sop.DEFAULT_POLICY), Hex.slice(proof, CT_END, PROOF_END), "setup proof");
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

    /** A setup proof is 9 SMS and useless with one missing, so the SIM sends a part again when the phone could not. */
    @Test
    void aPartOfTheProofThatThePhoneCouldNotSendGoesAgain() {
        for (int refused : new int[] {1, 9}) {
            setUp();
            card.handset.refuseSms(refused);
            setUpBank();
            assertEquals("Demo Bank is ready. Codes from Demo Bank will now come here.", card.user.lastScreen(), refused + " refused");
        }
        setUp();                                                       // only the last part, when nothing else is left to send
        int[] sent = {0};
        card.handset.connect(t -> {
            card.onMo(t);
            if (++sent[0] == 8) card.handset.refuseSms(1);
        });
        setUpBank();
        assertEquals("Demo Bank is ready. Codes from Demo Bank will now come here.", card.user.lastScreen());
        assertEquals(9, sent[0], "nothing twice");
    }

    @Test
    void withoutANetworkTheSimStopsTryingAndTheNextSetupWorks() {
        card.handset.refuseSms(18);                                    // 9 parts and 9 more tries
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        assertTrue(card.takeMo().isEmpty());
        card.user.type(CODE);
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 42, "4821"));
        assertEquals(1, card.takeMo().size());
    }

    @Test
    void aWrongSetupCodeGivesAWrongProof() {
        card.user.type("11111111").type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        byte[] proof = card.takeMo().get(0);
        byte[] k = bankKeyFrom(proof, BANK, SID);
        assertFalse(java.util.Arrays.equals(SotpCrypto.slotProof(k, CODE, SIM_ID, SID, VER, Hex.slice(proof, 11, CT_END), "4821", Sop.DEFAULT_POLICY), Hex.slice(proof, CT_END, PROOF_END)));
        card.deliver(notice(k, 41, Sop.ST_FAILED));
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

    /** Replaces the card by one whose issuer can extend its list of banks, and returns the issuer's key for it. */
    byte[] extensible() {
        byte[] key = SotpCrypto.issuerKey(new byte[48], SIM_ID);
        card = new LabCard("+8801711000001", SIM_ID, List.of(entry("Demo Bank", BANK), entry("Demo Wallet", WALLET)), key);
        return key;
    }

    @Test
    void theListOfBanksOnAnOrdinarySimNeverChanges() {
        SotpCrypto.BankKeys other = SotpCrypto.BankKeys.generate();
        for (byte[] key : new byte[][] {new byte[32], SotpCrypto.issuerKey(new byte[48], SIM_ID)}) {
            card.deliver(entryMessage(key, 9, 0, entry("Demo Bank", other)));
            card.deliver(entryMessage(key, 10, 2, entry("Late Bank", other)));
        }
        card.user.type(CODE);
        deliverKey(other, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, ""));
        deliverKey(other, 2, 3003, 5);
        card.deliver(activate(2, 3003, 5, 1, ""));
        assertTrue(card.user.screens().isEmpty());
    }

    byte[] entryMessage(byte[] key, long counter, int idx, Sop.CatalogEntry e) {
        return Sop.catalogEntryMessage(key, SIM_ID, counter, TS, idx, e);
    }

    @Test
    void theIssuerAddsABankToASimInUse() {
        byte[] issuer = extensible();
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
        byte[] issuer = extensible();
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
        byte[] issuer = extensible();
        SotpCrypto.BankKeys attacker = SotpCrypto.BankKeys.generate();
        for (byte[] key : new byte[][] {new byte[32], SotpCrypto.issuerKey(new byte[48], new byte[8])}) {
            card.deliver(entryMessage(key, 9, 0, entry("Demo Bank", attacker)));
        }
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
        card = new LabCard("+8801711000005", SIM_ID, all);
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 255, SID, SLOT);
        card.deliver(activate(255, SID, SLOT, 40, "4821"));
        assertEquals(1, card.takeMo().size());
        assertTrue(card.user.screens().get(0).startsWith("Set up SecureOTP for Demo Bank"));
    }

    @Test
    void theSimSaysReadyOnlyWithTheBanksConfirmation() {
        card.user.type(CODE).type("1234").type("1234");
        deliverKey(BANK, 0, SID, SLOT);
        card.deliver(activate(0, SID, SLOT, 40, "4821"));
        card.takeMo();
        int n = card.user.screens().size();
        for (int status = 0; status <= 8; status++) card.deliver(notice(new byte[32], 41 + status, status));
        assertEquals(n, card.user.screens().size());
        assertEquals(1, card.state(SLOT).status(), "still pending");
    }

    /** Whoever can send messages to the SIM, the platform included. */
    @Test
    void nobodyButTheBankRemovesMovesOrBlocksIt() {
        setUpBank();
        int n = card.user.screens().size();
        byte[] other = SotpCrypto.random(32);
        for (int status : new int[] {Sop.ST_BLOCKED, Sop.ST_FAILED, Sop.ST_MOVED, Sop.REVOKE_SLOT}) card.deliver(notice(other, 50, status));
        card.deliver(Sop.plain(new Sop.Header(Sop.REVOKE_SLOT, SLOT, 51, TS), Sop.statusBody(Sop.REVOKE_SLOT, SotpCrypto.confirmTag(bankKey, SIM_ID, SID, VER))));
        card.deliver(Sop.plain(new Sop.Header(Sop.SLOT_STATUS, SLOT, 51, TS), Sop.statusBody(Sop.REVOKE_SLOT, SotpCrypto.noticeTag(bankKey, SIM_ID, SID, VER, Sop.REVOKE_SLOT))));
        card.deliver(ready(52));                                       // a repeat of a true one says nothing new
        assertEquals(n, card.user.screens().size());
        assertEquals(2, card.state(SLOT).status());
        card.deliver(notice(bankKey, 53, Sop.ST_MOVED));
        assertEquals(4, card.state(SLOT).status());
    }

    @Test
    void aFalseSetupDoesNotDisturbAWorkingBank() {
        setUpBank();
        card.user.type(CODE);                                          // the customer is even talked into answering it
        card.deliver(activate(0, SID, SLOT, 0xFFFFFFF0L, "4821"));
        assertEquals(1, card.takeMo().size());
        assertEquals(2, card.state(SLOT).status(), "the bank stays");
        assertEquals(40, card.state(SLOT).counter(), "and so does its counter");
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "482615", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("482 615"));
        // a true setup afterwards replaces the key once the bank has accepted it
        card.user.type(CODE);
        card.deliver(activate(0, SID, SLOT, 60, "4821"));
        byte[] old = bankKey, neu = bankKeyFrom(card.takeMo().get(0), BANK, SID);
        card.user.choose("Show code").type("1234");
        card.deliver(otp(61, "111222", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("111 222"), "the old key until then");
        bankKey = neu;
        card.deliver(ready(62));
        int n = card.user.screens().size();
        bankKey = old;
        card.deliver(otp(63, "333444", 0, ""));
        assertEquals(n, card.user.screens().size(), "the old key is gone");
        bankKey = neu;
        card.user.choose("Show code").type("1234");
        card.deliver(otp(64, "555666", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("555 666"));
    }

    @Test
    void aRejectedSetupLeavesTheWorkingKey() {
        setUpBank();
        card.user.type(CODE);
        card.deliver(activate(0, SID, SLOT, 60, "4821"));
        card.deliver(notice(bankKeyFrom(card.takeMo().get(0), BANK, SID), 61, Sop.ST_FAILED));
        assertTrue(card.user.lastScreen().startsWith("The setup code did not match."));
        assertEquals(2, card.state(SLOT).status());
        card.user.choose("Show code").type("1234");
        card.deliver(otp(62, "482615", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("482 615"));
    }

    @Test
    void afterThreeUnansweredSetupQuestionsTheCustomerHasToAsk() {
        deliverKey(BANK, 0, SID, SLOT);
        for (int i = 0; i < 10; i++) card.deliver(activate(0, SID, SLOT, 40 + i, "4821"));         // nobody answers
        assertEquals(3, card.user.screens().size(), card.user.screens().toString());
        card.user.cancel().type(CODE).type("1234").type("1234");       // opens the SIM menu and leaves it: the waiting setup is shown
        card.handset.openSimMenu();
        byte[] proof = card.takeMo().get(0);
        bankKey = bankKeyFrom(proof, BANK, SID);
        card.deliver(ready(60));
        assertEquals("Demo Bank is ready. Codes from Demo Bank will now come here.", card.user.lastScreen());
        int n = card.user.screens().size();
        deliverKey(WALLET, 1, 2002, 4);
        card.deliver(activate(1, 2002, 4, 1, ""));
        assertTrue(card.user.screens().size() > n, "a setup the bank accepted starts the count again");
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
        assertFalse(java.util.Arrays.equals(Hex.slice(first, 11, CT_END), Hex.slice(second, 11, CT_END)));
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
    void unlockFromAnyoneButTheBankIsRefused() {
        setUpBank();
        card.user.type("5678").type("5678");
        card.deliver(Sop.seal(SotpCrypto.random(32), TO, new Sop.Header(Sop.UNLOCK, SLOT, 51, TS), new byte[] {1}));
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
        card.user.choose("Settings").type("1234").choose("When codes are deleted").choose("10 minutes");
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
        card.user.choose("Pending requests").choose("Demo Bank sign-in: waiting for you").choose("Show code").type("1234");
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
        byte[] r = card.takeMo().get(0);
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
        card.deliver(notice(bankKey, 51, Sop.REVOKE_SLOT));
        assertEquals("Demo Bank was removed from SecureOTP.", card.user.lastScreen());
        assertEquals(4, card.state(SLOT).status());
        assertEquals(0, card.state(SLOT).codesHeld());
    }

    // ------------------------------------------------------------------ settings, as in the finalized v0.5.1
    /** SecureOTP > Settings > setting > value. */
    private void set(String setting, String value) {
        card.user.choose("Settings").type("1234").choose(setting).choose(value);
        card.handset.openSimMenu();
        assertEquals("Saved.", card.user.lastScreen());
    }

    @Test
    void alertStyleStraightToThePinScreen() {
        setUpBank();
        set("How requests appear", "Go straight to the PIN screen");
        int before = card.user.screens().size();
        card.user.type("1234");
        card.deliver(otp(50, "482615", 125075, "ABC Store"));
        assertEquals("Demo Bank: pay Tk 1,250.75 to ABC Store. Enter your SecureOTP PIN to see your code.", card.user.screens().get(before));
        assertEquals(before + 2, card.user.screens().size(), "one action");
        // closing the PIN screen brings up what the alert would have offered
        card.user.cancel().choose("I didn't request this");
        card.deliver(otp(51, "482615", 0, ""));
        assertEquals("Reported to Demo Bank. Do not share any code.", card.user.lastScreen());
        assertEquals(3, card.state(SLOT).pinTries());
        assertEquals(1, card.takeMo().size());
        card.user.cancel().choose("Later");
        card.deliver(otp(52, "482615", 0, ""));
        assertEquals("SecureOTP: 1 waiting", card.user.idleText());
    }

    @Test
    void alertStyleWithDetailsOnlyIfTheBankAllowsIt() {
        setUpBank();
        set("How requests appear", "Show bank, amount and payee");
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 125075, "ABC Store"));
        assertTrue(card.user.lastScreen().startsWith("SecureOTP: Demo Bank, pay Tk 1,250.75 to ABC Store ["), card.user.lastScreen());
        // the same bank sets up again, this time without the permission
        card.user.type(CODE);
        card.deliver(Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, SLOT, 60, TS, SID, VER), Sop.activateBody(0, "4821", 0)));
        byte[] proof = card.takeMo().get(0);
        bankKey = bankKeyFrom(proof, BANK, SID);
        assertArrayEquals(SotpCrypto.slotProof(bankKey, CODE, SIM_ID, SID, VER, Hex.slice(proof, 11, CT_END), "4821", 0), Hex.slice(proof, CT_END, PROOF_END),
                "the bank sees which permission the SIM was told");
        card.deliver(ready(61));
        card.user.choose("Later");
        card.deliver(otp(62, "482615", 125075, "ABC Store"));
        assertTrue(card.user.lastScreen().startsWith("SecureOTP: Demo Bank payment code ["), card.user.lastScreen());
    }

    @Test
    void alertStyleSilentOnlyShowsTheNumberWaiting() {
        setUpBank();
        set("How requests appear", "Silently");
        int screens = card.user.screens().size(), tones = card.user.tones();
        card.deliver(otp(50, "482615", 0, ""));
        card.deliver(otp(51, "123456", 0, ""));
        assertEquals(screens, card.user.screens().size(), "nothing pops up");
        assertEquals(tones, card.user.tones(), "and nothing sounds");
        assertEquals("SecureOTP: 2 waiting", card.user.idleText());
        card.user.choose("Pending requests").choose("Demo Bank sign-in").choose("Show code").type("1234");
        card.handset.openSimMenu();
        assertEquals("SecureOTP: 1 waiting", card.user.idleText());
        card.handset.advance(300);
        assertNull(card.user.idleText(), "gone with the codes");
    }

    @Test
    void timeOnScreenAndCodeFormat() {
        setUpBank();
        card.user.choose("Show code").type("1234");
        card.deliver(otp(50, "482615", 0, ""));
        assertEquals(0, card.user.lastSeconds(), "until the customer closes it");
        set("How long codes stay", "30 seconds");
        set("Code format", "482615");
        card.user.choose("Show code").type("1234");
        card.deliver(otp(51, "482615", 0, ""));
        assertEquals("482615\nEnter this code on the Demo Bank screen. Never tell anyone this code.", card.user.lastScreen());
        assertEquals(30, card.user.lastSeconds());
    }

    @Test
    void customerChangesThePin() {
        setUpBank();
        card.user.choose("Settings").type("1234").choose("Change PIN").type("5678").type("5679");
        card.handset.openSimMenu();
        assertEquals("The PINs did not match. Nothing was set up. Start again from SecureOTP.", card.user.lastScreen());
        card.user.choose("Settings").type("1234").choose("Change PIN").type("5678").type("5678");
        card.handset.openSimMenu();
        assertEquals("PIN changed.", card.user.lastScreen());
        card.user.choose("Show code").type("5678");
        card.deliver(otp(50, "482615", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("482 615"));
    }

    @Test
    void everyScreenInBangla() {
        // before the first bank there is no PIN yet, and the customer can already choose the language
        card.user.choose("Settings").choose("Language").choose("বাংলা");
        card.handset.openSimMenu();
        assertEquals("সংরক্ষিত হয়েছে।", card.user.lastScreen());
        int at = card.user.screens().size();
        setUpBank();
        assertEquals("Demo Bank (অ্যাকাউন্ট শেষ ৪৮২১)-এর জন্য SecureOTP চালু করুন। Demo Bank-এর দেওয়া সেটআপ কোড দিন। এটি আপনার পিন নয়।", card.user.screens().get(at));
        assertEquals("৪-৬ অঙ্কের একটি SecureOTP পিন বেছে নিন। কাউকে বলবেন না।", card.user.screens().get(at + 1));
        assertEquals("Demo Bank প্রস্তুত। এখন থেকে Demo Bank-এর কোড এখানে আসবে।", card.user.lastScreen());
        at = card.user.screens().size();
        card.user.choose("কোড দেখুন").type("9999").type("1234");
        card.deliver(otp(50, "482615", 125075, "ABC Store"));
        assertEquals("SecureOTP: Demo Bank পেমেন্ট কোড [কোড দেখুন, পরে, আমি চাইনি]", card.user.screens().get(at));
        assertEquals("Demo Bank: ABC Store-কে ১,২৫০.৭৫ টাকা। কোড দেখতে আপনার SecureOTP পিন দিন।", card.user.screens().get(at + 1));
        assertEquals("ভুল পিন। আর ২ বার চেষ্টা করা যাবে।", card.user.screens().get(at + 2));
        assertEquals("482 615\nDemo Bank-এ ABC Store-কে ১,২৫০.৭৫ টাকা-এর জন্য। এই কোড কাউকে বলবেন না।", card.user.lastScreen());
        card.user.choose("পরে");
        card.deliver(otp(51, "482615", 0, ""));
        assertEquals("SecureOTP: ১টি অপেক্ষমাণ", card.user.idleText());
        card.user.choose("অপেক্ষমাণ").cancel();
        card.handset.openSimMenu();
        assertTrue(card.user.lastScreen().startsWith("SecureOTP: অপেক্ষমাণ অনুরোধ [Demo Bank সাইন-ইন: আপনার অপেক্ষায়, Demo Bank পেমেন্ট ১,২৫০.৭৫ টাকা: কোড দেখানো হয়েছে]"), card.user.lastScreen());
        card.user.choose("সেটিংস").type("1234").choose("অনুরোধ").choose("নীরবে");
        card.handset.openSimMenu();
        assertEquals("সংরক্ষিত হয়েছে।", card.user.lastScreen());
        // the bank's own English wording is shown as the bank wrote it
        card.user.choose("সেটিংস").type("1234").choose("অনুরোধ").choose("আগে");
        card.handset.openSimMenu();
        card.user.choose("কোড দেখুন").type("1234");
        card.deliver(otp(52, "482615", 125075, "ABC Store", "{code} is your code to pay {amount} to {payee}."));
        assertEquals("Demo Bank: 482 615 is your code to pay Tk 1,250.75 to ABC Store.", card.user.lastScreen());
        card.user.choose("সেটিংস").type("1234").choose("Language").choose("English");
        card.handset.openSimMenu();
        assertEquals("Saved.", card.user.lastScreen());
    }

    @Test
    void aTextTooLongForOneScreenGoesOnWhereASentenceEnds() {
        String bank = "Bangladesh Commerce and Industry Bank";
        card = new LabCard("+8801711000001", SIM_ID, List.of(entry(bank, BANK), entry("Demo Wallet", WALLET)));
        card.user.choose("Settings").choose("Language").choose("বাংলা");
        card.handset.openSimMenu();
        int at = card.user.screens().size();
        setUpBank();
        List<String> s = card.user.screens();
        assertEquals(bank + " (অ্যাকাউন্ট শেষ ৪৮২১)-এর জন্য SecureOTP চালু করুন।", s.get(at));
        assertEquals(bank + "-এর দেওয়া সেটআপ কোড দিন।", s.get(at + 1));
        assertEquals("এটি আপনার পিন নয়।", s.get(at + 2), "with the setup code asked for here");
    }

    /** RAM for the queue is short: nothing may be dropped where one event brings the most text (Bangla, a long bank name) and an SMS. */
    @Test
    void theLongestTextsAllReachTheScreen() {
        String bank = "Bangladesh Commerce and Industry Bank PL", payee = "ABCDEFGH IJKLMNOP QRSTUV";
        card = new LabCard("+8801711000001", SIM_ID, List.of(entry(bank, BANK), entry("Demo Wallet", WALLET)));
        card.user.choose("Settings").choose("Language").choose("বাংলা");
        card.handset.openSimMenu();
        setUpBank();
        // wrong PIN, then the prompt again
        int at = card.user.screens().size();
        card.user.choose("কোড দেখুন").type("9999").type("1234");
        card.deliver(otp(50, "482615", 4_294_967_295L, payee));
        List<String> s = card.user.screens().subList(at, card.user.screens().size());
        assertTrue(s.get(s.size() - 1).endsWith("এই কোড কাউকে বলবেন না।"), s.toString());
        assertEquals(2, s.stream().filter(x -> x.endsWith("কোড দেখতে আপনার SecureOTP পিন দিন।")).count(), s.toString());
        // the report, its screen and its SMS
        card.takeMo();
        card.user.choose("আমি চাইনি");
        card.deliver(otp(51, "482615", 4_294_967_295L, payee));
        assertTrue(card.user.lastScreen().endsWith("কোনো কোড কাউকে দেবেন না।"), card.user.lastScreen());
        assertEquals(Sop.FRAUD_REPORT_LEN, card.takeMo().get(0).length);
        // the longest text with an SMS
        card.user.choose("ব্যাংক বা সেবা যোগ করুন").choose(bank);
        card.handset.openSimMenu();
        assertTrue(card.user.lastScreen().endsWith("সেটআপ কোড দেবে।"), card.user.lastScreen());
        assertEquals(1, card.takeMo().size());
        assertEquals(0, card.user.pendingAnswers());
    }

    /** Counted on the applet itself. The card's own SHA-384 and AES take about 250 bytes more; the smallest J3R180 has 3,208. */
    @Test
    void theAppletReservesNoMoreRamThanTheCardGuideSays() throws Exception {
        new com.licel.jcardsim.base.Simulator();
        java.util.Set<Object> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        java.util.ArrayDeque<Object> next = new java.util.ArrayDeque<>(List.of(new SecureOtpApplet()));
        int bytes = 32;                                                          // the message key, AES-256 in RAM
        while (!next.isEmpty()) {
            Object o = next.pop();
            if (!seen.add(o)) continue;
            if (o.getClass().isArray()) {
                if (javacard.framework.JCSystem.isTransient(o) != javacard.framework.JCSystem.NOT_A_TRANSIENT_OBJECT) {
                    bytes += java.lang.reflect.Array.getLength(o) * (o instanceof short[] ? 2 : 1);
                }
                continue;
            }
            for (var f : o.getClass().getDeclaredFields()) {
                if (f.getType().isPrimitive() || java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
                f.setAccessible(true);
                Object x = f.get(o);
                if (x != null && (x.getClass().isArray() || x.getClass().getPackageName().equals("bd.secureotp.applet"))) next.add(x);
            }
        }
        assertEquals(bd.secureotp.lab.CardProbe.RAM_RESERVED, bytes);
    }

    /** The key agreement of a setup borrows the memory of the screens: a code already waiting must come through it unharmed. */
    @Test
    void aWaitingCodeSurvivesTheSetupOfAnotherBank() {
        setUpBank();
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 125075, "ABC Store"));
        card.user.type("73918264");
        deliverKey(WALLET, 1, 9, 5);
        card.deliver(activate(1, 9, 5, 40, ""));
        assertEquals(Sop.SLOT_PROOF_LEN, card.takeMo().get(0).length);
        card.user.choose("Pending requests").choose("Demo Bank payment Tk 1,250.75: waiting for you").choose("Show code").type("1234");
        card.handset.openSimMenu();
        assertTrue(card.user.screens().stream().anyMatch(x -> x.contains("482 615") && x.contains("ABC Store")), card.user.screens().toString());
    }

    @Test
    void aFullListOfCodesGoesOnToTheNextScreen() {
        setUpBank();
        set("How requests appear", "Silently");
        for (int i = 0; i < 16; i++) card.deliver(otp(50 + i, "482615", 125075 + i * 100, "ABC Store"));
        assertEquals("SecureOTP: 16 waiting", card.user.idleText());
        card.user.choose("Pending requests").choose("More").choose("More").choose("More").choose("Demo Bank payment Tk 1,265.75").choose("Later");
        card.handset.openSimMenu();
        assertEquals(0, card.user.pendingAnswers());
        assertTrue(card.user.lastScreen().startsWith("SecureOTP: Demo Bank payment code"));
    }

    // ------------------------------------------------------------------ route R5
    @Test
    void theCustomerAsksABankFromTheSimMenu() {
        card.user.choose("Add a bank").choose("Demo Wallet");
        card.handset.openSimMenu();
        assertEquals("Request sent to Demo Wallet. Demo Wallet will give you a setup code in its app, by a call to your registered number, or at a branch.",
                card.user.lastScreen());
        assertArrayEquals(Sop.registerRequest(1, Sop.CH_SIM_MENU), card.takeMo().get(0), "no account number and no secret");
    }

    @Test
    void aLongListOfBanksGoesOnToTheNextScreen() {
        List<Sop.CatalogEntry> many = new java.util.ArrayList<>();
        for (int i = 0; i < 256; i++) many.add(entry("Bank " + i, BANK));
        card = new LabCard("+8801711000001", SIM_ID, many);
        card.user.choose("Add a bank").choose("More").choose("More").choose("Bank 50");
        card.handset.openSimMenu();
        assertArrayEquals(Sop.registerRequest(50, Sop.CH_SIM_MENU), card.takeMo().get(0));
        assertEquals("Request sent to Bank 50.", card.user.lastScreen().substring(0, 24));
    }

    // ------------------------------------------------------------------ who can do what
    @Test
    void aForgedCodeIsNotShown() {
        setUpBank();
        int before = card.user.screens().size();
        byte[] body = Sop.otpPlaintext(new Sop.OtpBody("482615", 180, 0, "", 1), null);
        for (byte[] k : new byte[][] {new byte[32], SotpCrypto.sha256(SIM_ID), SotpCrypto.random(32)}) {
            card.deliver(Sop.seal(k, TO, new Sop.Header(Sop.OTP_DELIVER, SLOT, 50, TS), body));
        }
        assertEquals(before, card.user.screens().size(), "nothing shown");
        assertEquals(0, card.state(SLOT).codesHeld());
        assertEquals(40, card.state(SLOT).counter(), "counter not advanced by forged messages");
    }

    @Test
    void breakingOneOfTheTwoLocksOpensNothing() {
        byte[] ct = Hex.slice(setUpBank(), 11, CT_END), both = BANK.kem().decapsulate(ct), m = otp(50, "482615", 0, "");
        for (int broken = 0; broken < 2; broken++) {                   // 0: ML-KEM is broken, 1: P-256 is broken
            byte[] known = new byte[64];
            System.arraycopy(both, broken * 32, known, broken * 32, 32);
            assertNull(Sop.open(SotpCrypto.bankKey(known, SIM_ID, SID, VER, BANK.kem().pub(), ct), TO, m));
        }
        assertNotNull(Sop.open(SotpCrypto.bankKey(both, SIM_ID, SID, VER, BANK.kem().pub(), ct), TO, m));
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
    void aCatalogThatArrivedDamagedIsRefused() {
        assertThrows(IllegalStateException.class, () -> new LabCard("+8801711000004", SIM_ID, List.of()) {
            @Override
            byte[] catalogHash(byte[] cat) {
                return new byte[32];
            }
        });
    }
}
