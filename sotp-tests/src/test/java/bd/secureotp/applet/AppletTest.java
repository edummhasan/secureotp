package bd.secureotp.applet;

import static bd.secureotp.protocol.Vectors.hex;
import static org.junit.jupiter.api.Assertions.*;

import java.math.BigInteger;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.protocol.Vectors;

/**
 * The real applet in jCardSim, driven through a virtual handset exactly like a phone drives a SIM
 * (ENVELOPE, FETCH, TERMINAL RESPONSE). Card secret, SIM id and bank key are the test vectors', so the
 * applet's SLOT_PROOF must match the Python reference byte for byte (porting steps 1 to 6).
 */
class AppletTest {
    static final byte[] CARD_SECRET = hex("inputs.card_secret");
    static final byte[] SIM_ID = hex("inputs.sim_id");
    static final long SID = 1001;
    static final int VER = 1, SLOT = 3;
    static final long TS = 1796540400L;
    static final SotpCrypto.KeyPair BANK = SotpCrypto.KeyPair.of(hex("v20_sim_only.slot_proof.institution_priv"));
    static final byte[] BOX_PUB = hex("v20_sim_only.box_pub");
    static final byte[] SIGN_PUB = hex("v20_sim_only.sign_pub");
    static final String CODE = Vectors.text("v20_sim_only.slot_proof.setup_code");
    /** Hybrid 2.1: the SIM's pre-shared key (lab value) and the slot's share of it. */
    /** The Python reference's 2.1 test SIM key (v21_hybrid.sim_psk), so its sealed vectors open on this card. */
    static final byte[] SIM_PSK = hex("v21_hybrid.sim_psk");
    static final byte[] PSK = SotpCrypto.slotPsk(SIM_PSK, SID, VER);

    final SotpCrypto.KeyPair root = SotpCrypto.KeyPair.generate();
    LabCard card;

    @BeforeEach
    void setUp() {
        card = new LabCard("+8801711000001", SIM_ID, CARD_SECRET, SIM_PSK, root,
                List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.h16(BANK.pub())),
                        new Sop.CatalogEntry("Demo Wallet", SotpCrypto.h16(SotpCrypto.KeyPair.generate().pub()))));
    }

    // ------------------------------------------------------------------ helpers
    static byte[] activate(SotpCrypto.KeyPair bank, int nameIdx, int slot, long counter, String hint) {
        byte[] sig = SotpCrypto.sign(bank.d(), Sop.activationSigningMessage(SIM_ID, SID, VER, nameIdx, slot, hint, Sop.DEFAULT_POLICY));
        return Sop.withMac(PSK, SIM_ID, Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, slot, counter, TS, SID, VER),
                Sop.activateBody(nameIdx, bank.pub(), sig, hint, Sop.DEFAULT_POLICY)));
    }

    static byte[] sealed(int type, long counter, byte[] body) {
        return Sop.boxSeal(BOX_PUB, PSK, new Sop.Header(type, SLOT, counter, TS + counter), body, null);
    }

    static byte[] otpWithEph(long counter, byte[] ephScalar) {
        return Sop.boxSeal(hex("v20_sim_only.box_pub"), PSK, new Sop.Header(Sop.OTP_DELIVER, SLOT, counter, 1796540400L),
                new Sop.OtpBody("004817", 180, 500_000, "ABC Store", 7001).encode(), SotpCrypto.KeyPair.of(ephScalar));
    }

    static byte[] otp(long counter, String code, long poisha, String payee) {
        return sealed(Sop.OTP_DELIVER, counter, new Sop.OtpBody(code, 180, poisha, payee, 7001).encode());
    }

    /** Setup with the vector inputs, PIN 1234, then the bank's SLOT_STATUS ready. Returns the SLOT_PROOF. */
    byte[] setUpBank() {
        card.user.type(CODE).type("1234").type("1234");
        card.deliver(activate(BANK, 0, SLOT, 40, "4821"));
        List<byte[]> mo = card.takeMo();
        assertEquals(1, mo.size(), "one SLOT_PROOF (two SMS joined)");
        card.deliver(sealed(Sop.SLOT_STATUS, 41, new byte[] {Sop.ST_READY}));
        return mo.get(0);
    }

    // ------------------------------------------------------------------ setup
    @Test
    void setupSendsTheVectorSlotProof() {
        card.user.type(CODE).type("1234").type("1234");
        card.deliver(activate(BANK, 0, SLOT, 40, "4821"));
        List<String> s = card.user.screens();
        assertEquals("Set up SecureOTP for Demo Bank account ending 4821. Enter the setup code from Demo Bank. It is not your PIN.", s.get(0));
        assertEquals("Choose a 4-6 digit SecureOTP PIN. Keep it secret.", s.get(1));
        assertEquals("Enter the same PIN again", s.get(2));
        assertEquals("Setup sent. Waiting for Demo Bank to confirm. You can close this screen.", s.get(3));

        byte[] proof = card.takeMo().get(0);
        assertEquals(173, proof.length);
        assertArrayEquals(Hex.decode("020203" + "00000028" + "6b1507f0"), Hex.slice(proof, 0, 11));
        assertArrayEquals(SIGN_PUB, Hex.slice(proof, 11, 76), "K_sign public key from the card secret (reference vector)");
        assertArrayEquals(BOX_PUB, Hex.slice(proof, 76, 141), "K_box public key from the card secret (reference vector)");
        // Hybrid 2.1: the tag needs the bank's ECDH, the setup code AND the slot's pre-shared key (HKDF-SHA-384).
        byte[] k = SotpCrypto.slotProofKey3(SotpCrypto.ecdh(BANK.d(), BOX_PUB), PSK, CODE);
        assertArrayEquals(SotpCrypto.proof3(k, Sop.slotProofMessage(SIM_ID, SID, VER, SIGN_PUB, BOX_PUB)),
                Hex.slice(proof, 141, 157), "setup proof tag");
        assertNotNull(Sop.checkMac(PSK, SIM_ID, proof), "MO MAC under the slot's pre-shared key");
        assertNull(Sop.checkMac(SotpCrypto.slotPsk(SIM_PSK, SID, 2), SIM_ID, proof));

        LabCard.State st = card.state(SLOT);
        assertEquals(1, st.status(), "pending until the bank confirms");
        assertTrue(st.pinSet());
    }

    @Test
    void bankChecksTheProofAndAWrongCodeFails() {
        card.user.type("11111111").type("1234").type("1234");
        card.deliver(activate(BANK, 0, SLOT, 40, "4821"));
        byte[] proof = card.takeMo().get(0);
        // The bank recomputes the tag with its own key and the code it issued.
        byte[] k = SotpCrypto.slotProofKey3(SotpCrypto.ecdh(BANK.d(), Hex.slice(proof, 76, 141)), PSK, CODE);
        byte[] expected = SotpCrypto.proof3(k, Sop.slotProofMessage(SIM_ID, SID, VER, Hex.slice(proof, 11, 76), Hex.slice(proof, 76, 141)));
        assertFalse(java.util.Arrays.equals(expected, Hex.slice(proof, 141, 157)));
        card.deliver(sealed(Sop.SLOT_STATUS, 41, new byte[] {Sop.ST_FAILED}));
        assertEquals("The setup code did not match. Nothing was added. Ask Demo Bank for a new code.", card.user.lastScreen());
        assertEquals(4, card.state(SLOT).status(), "revoked");
    }

    @Test
    void activationFromAKeyOutsideTheCatalogIsIgnored() {
        SotpCrypto.KeyPair rogue = SotpCrypto.KeyPair.generate();
        card.user.type(CODE);
        card.deliver(activate(rogue, 0, SLOT, 40, "4821"));
        assertTrue(card.user.screens().isEmpty());
        assertEquals(0, card.state(SLOT).status());
    }

    @Test
    void activationWithABadSignatureIsIgnored() {
        byte[] m = activate(BANK, 0, SLOT, 40, "4821");
        m[m.length - 10] ^= 1;        // inside the signature
        card.deliver(m);
        assertTrue(card.user.screens().isEmpty());
    }

    @Test
    void secondBankAsksOnlyForTheCodeNotANewPin() {
        setUpBank();
        SotpCrypto.KeyPair wallet = SotpCrypto.KeyPair.generate();
        LabCard c2 = new LabCard("+8801711000002", SIM_ID, CARD_SECRET, SIM_PSK, root,
                List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.h16(BANK.pub())),
                        new Sop.CatalogEntry("Demo Wallet", SotpCrypto.h16(wallet.pub()))));
        c2.user.type(CODE).type("1234").type("1234");
        c2.deliver(activate(BANK, 0, SLOT, 40, ""));
        c2.takeMo();
        c2.user.type("123456");
        byte[] sig = SotpCrypto.sign(wallet.d(), Sop.activationSigningMessage(SIM_ID, 2002, 1, 1, 4, "", Sop.DEFAULT_POLICY));
        c2.deliver(Sop.withMac(SotpCrypto.slotPsk(SIM_PSK, 2002, 1), SIM_ID,
                Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, 4, 1, TS, 2002, 1), Sop.activateBody(1, wallet.pub(), sig, "", Sop.DEFAULT_POLICY))));
        List<String> s = c2.user.screens();
        assertEquals("Add Demo Wallet to SecureOTP. Enter the setup code from Demo Wallet.", s.get(s.size() - 2));
        assertEquals("Setup sent. Waiting for Demo Wallet to confirm. You can close this screen.", s.get(s.size() - 1));
        assertEquals(1, c2.takeMo().size());
    }

    // ------------------------------------------------------------------ codes
    @Test
    void readyThenAnOtpIsShownAfterThePin() {
        setUpBank();
        assertEquals("Demo Bank is ready. Codes from Demo Bank will now come here.", card.user.lastScreen());
        assertEquals(2, card.state(SLOT).status());

        card.user.choose("Show code").type("1234");
        // The Python reference's 2.1 hybrid-sealed vector, byte for byte (the 2.0 one no longer opens).
        byte[] vector = hex("v21_hybrid.otp_deliver.message");
        assertArrayEquals(otpWithEph(42, hex("v20_sim_only.otp_deliver.mt_eph_priv")), vector);
        card.deliver(vector);
        List<String> s = card.user.screens();
        assertEquals("SecureOTP: Demo Bank payment code [Show code, Later, I didn't request this]", s.get(s.size() - 3));
        assertEquals("Demo Bank: pay Tk 5,000.00 to ABC Store. Enter your SecureOTP PIN to see your code.", s.get(s.size() - 2));
        assertEquals("004 817\nFor Tk 5,000.00 to ABC Store at Demo Bank. Never tell anyone this code.", s.get(s.size() - 1));
        assertEquals(42, card.state(SLOT).counter());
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

        // The bank re-verifies the customer in person and sends a signed UNLOCK.
        long ctr = 51;
        byte[] sig = SotpCrypto.sign(BANK.d(), Sop.unlockSigningMessage(SIM_ID, SLOT, ctr));
        card.user.type("5678").type("5678");
        card.deliver(Sop.withMac(PSK, SIM_ID, Sop.plain(new Sop.Header(Sop.UNLOCK, SLOT, ctr, TS), Hex.concat(BANK.pub(), sig))));
        assertEquals("PIN changed.", card.user.lastScreen());
        assertEquals(3, card.state(SLOT).pinTries());

        card.user.choose("Show code").type("5678");
        card.deliver(otp(52, "998877", 0, ""));
        assertTrue(card.user.lastScreen().startsWith("998 877"));
    }

    @Test
    void unlockFromAnotherKeyIsRefused() {
        setUpBank();
        SotpCrypto.KeyPair other = SotpCrypto.KeyPair.generate();
        byte[] sig = SotpCrypto.sign(other.d(), Sop.unlockSigningMessage(SIM_ID, SLOT, 51));
        card.user.type("5678").type("5678");
        card.deliver(Sop.withMac(PSK, SIM_ID, Sop.plain(new Sop.Header(Sop.UNLOCK, SLOT, 51, TS), Hex.concat(other.pub(), sig))));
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
    void notMeSendsASignedReportWithoutAPin() {
        setUpBank();
        card.user.choose("I didn't request this");
        card.deliver(otp(42, "004817", 0, "ABC Store"));
        assertEquals("Reported to Demo Bank. Do not share any code.", card.user.lastScreen());
        byte[] r = Sop.checkMac(PSK, SIM_ID, card.takeMo().get(0));
        assertNotNull(r, "MO MAC under the slot's pre-shared key");
        assertEquals(80, r.length);
        byte[] hdr = Hex.slice(r, 0, 11), body = Hex.slice(r, 11, 16), sig = Hex.slice(r, 16, 80);
        byte[] signed = Sop.moSigningMessage(SIM_ID, SID, VER, hdr, body);
        assertArrayEquals(hex("v20_sim_only.fraud_report_signing_message"), signed);
        assertTrue(SotpCrypto.verify(SIGN_PUB, signed, sig), "signed by the slot's K_sign");
        assertEquals(3, card.state(SLOT).pinTries());
    }

    @Test
    void revokeRemovesTheBankAndItsCodes() {
        setUpBank();
        card.user.choose("Later");
        card.deliver(otp(50, "482615", 0, ""));
        card.deliver(sealed(Sop.REVOKE_SLOT, 51, new byte[] {1}));
        assertEquals("Demo Bank was removed from SecureOTP.", card.user.lastScreen());
        assertEquals(4, card.state(SLOT).status());
        assertEquals(0, card.state(SLOT).codesHeld());
    }

    @Test
    void cardSecretIsNotTheVectorWhenNotSet() {
        LabCard fresh = new LabCard("+8801711000003", SIM_ID, null, SIM_PSK, root,
                List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.h16(BANK.pub()))));
        fresh.user.type(CODE).type("1234").type("1234");
        fresh.deliver(activate(BANK, 0, SLOT, 40, "4821"));
        byte[] proof = fresh.takeMo().get(0);
        assertFalse(java.util.Arrays.equals(SIGN_PUB, Hex.slice(proof, 11, 76)), "random card secret at install");
        // and the bank's own check still passes with the right code
        byte[] box = Hex.slice(proof, 76, 141);
        byte[] k = SotpCrypto.slotProofKey3(SotpCrypto.ecdh(BANK.d(), box), PSK, CODE);
        assertArrayEquals(SotpCrypto.proof3(k, Sop.slotProofMessage(SIM_ID, SID, VER, Hex.slice(proof, 11, 76), box)),
                Hex.slice(proof, 141, 157));
        assertNotNull(new BigInteger(1, box));
    }
    // ------------------------------------------------------------------ hybrid 2.1
    @Test
    void codeSealedWithoutTheSimsPreSharedKeyIsDropped() {
        // An attacker who breaks P-256 (a quantum computer on recorded SMS) knows box_pub's ECDH but not the PSK.
        setUpBank();
        int before = card.user.screens().size();
        byte[] wrongPsk = SotpCrypto.slotPsk(SotpCrypto.sha256("another SIM".getBytes()), SID, VER);
        card.deliver(Sop.boxSeal(BOX_PUB, wrongPsk, new Sop.Header(Sop.OTP_DELIVER, SLOT, 50, TS),
                new Sop.OtpBody("482615", 180, 0, "", 1).encode(), null));
        card.deliver(Sop.boxSeal(BOX_PUB, new Sop.Header(Sop.OTP_DELIVER, SLOT, 51, TS),
                new Sop.OtpBody("482615", 180, 0, "", 1).encode(), null));        // protocol 2.0 seal, no PSK
        assertEquals(before, card.user.screens().size(), "nothing shown");
        assertEquals(0, card.state(SLOT).codesHeld());
        assertEquals(41, card.state(SLOT).counter(), "counter not advanced by forged messages");
    }

    @Test
    void activationWithoutThePlatformMacIsIgnored() {
        byte[] m = activate(BANK, 0, SLOT, 40, "4821");
        m[m.length - 1] ^= 1;          // inside the MAC: the bank's signature alone is not enough
        card.user.type(CODE);
        card.deliver(m);
        assertTrue(card.user.screens().isEmpty());
    }
}
