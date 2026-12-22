package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.*;
import bd.secureotp.protocol.*;
import bd.secureotp.smppsim.ScriptedUser;

/** Someone who controls the platform program itself. Each test asserts the SAFE outcome, so a failure is a working attack. */
class InsiderTest {
    static final String MSISDN = "8801711000001", ACCOUNT = "0012345674821", ICCID = "8988011234567890123", PIN = "2580";
    static final byte[] SIM = Sop.simIdFromIccid(ICCID);
    LabNetwork lab;
    DemoBank bank;
    ScriptedUser user;

    @BeforeEach
    void setUp() throws Exception {
        start(new LabNetwork());
    }

    private void start(LabNetwork l) {
        lab = l;
        bank = lab.addBank("demobank", "Demo Bank", 1001);
        bank.addAccount(ACCOUNT, MSISDN);
        user = new ScriptedUser(false);
        lab.addSubscriber(MSISDN, ICCID, user);
    }

    @AfterEach
    void tearDown() throws Exception { lab.close(); }

    void setup(DemoBank b, boolean first) {
        AtomicReference<String> code = new AtomicReference<>();
        int n = user.screens().size();
        user.typeWhenKnown(code::get);
        if (first) user.type(PIN).type(PIN);
        code.set(b.enableSecureOtp(ACCOUNT));
        await("set up", () -> user.screens().size() > n && user.lastScreen().contains(b.name + " is ready"));
        await("bank has the key", () -> b.hasKeys(ACCOUNT));
    }

    /**
     * Before: the platform's own signature was all the card issuer checked. An insider put a key of their own under a bank's
     * name before SIMs were made, sat in the middle of each setup, and tried the million setup codes offline.
     */
    @Test
    void e1_anotherKeyUnderABanksNameNeverReachesASim() {
        PlatformKeys insider = PlatformKeys.random();                // the attacker runs the whole platform, signing key included
        var issuer = new bd.secureotp.issuer.CardIssuer(insider.rootPublicKey());
        SotpCrypto.KeyPair real = SotpCrypto.KeyPair.generate(), evil = SotpCrypto.KeyPair.generate();
        issuer.trustBank("Demo Bank", real.pub());
        var entry = new Sop.CatalogEntry("Demo Bank", SotpCrypto.bankKeyHash(evil.pub()));
        byte[] cat = Sop.encodeCatalog(List.of(entry)), sig = insider.signCatalog(cat);
        byte[] byEvil = evil.sign(Sop.entrySigningMessage(entry));
        byte[] forRealKey = real.sign(Sop.entrySigningMessage("Demo Bank", real.pub()));
        for (byte[] s : new byte[][] {byEvil, forRealKey, sig}) {
            assertThrows(SecurityException.class, () -> issuer.personalise(cat, sig, List.of(s)));
        }
        assertThrows(SecurityException.class, () -> issuer.personalise(cat, sig, List.of()));
        assertThrows(IllegalArgumentException.class, () -> issuer.trustBank("Demo Bank", evil.pub()), "nor by onboarding the bank again");
        // the honest one is accepted, and only with the platform's signature
        byte[] good = Sop.encodeCatalog(List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.bankKeyHash(real.pub()))));
        issuer.personalise(good, insider.signCatalog(good), List.of(forRealKey));
        assertThrows(SecurityException.class, () -> issuer.personalise(good, evil.sign(Sop.catalogSigningMessage(good)), List.of(forRealKey)));
    }

    /** The list of banks on a SIM is fixed when the SIM is made: a key put into the platform's list later opens no setup there. */
    @Test
    void e2_aKeySwappedOnThePlatformLaterIsRefusedByTheSim() {
        SotpCrypto.KeyPair evil = SotpCrypto.KeyPair.generate();
        user.type("123456").type(PIN).type(PIN);
        byte[] m = Sop.activationSigningMessage(SIM, 1001, 1, 0, 0, "4821", Sop.DEFAULT_POLICY);
        toSim(Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, 0, 1, 1, 1001, 1), Sop.activateBody(0, evil.pub(), evil.sign(m), "4821", Sop.DEFAULT_POLICY)));
        toSim(Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, 0, 2, 1, 1001, 1), Sop.activateBody(0, bank.publicKey(), evil.sign(m), "4821", Sop.DEFAULT_POLICY)));
        assertTrue(user.screens().isEmpty(), user.screens().toString());
    }

    /** The insider sends what they like to the SIM, and answers the bank as they like. They have every key the platform has: none. */
    @Test
    void e4_thePlatformCannotSpeakForTheBank() {
        setup(bank, true);
        int n = user.screens().size();
        byte[] none = new byte[Sop.TAG_LEN];
        lab.platform.revoke("demobank", MSISDN, 1001, none);
        lab.smsc.drain();
        for (int status = 1; status <= 6; status++) toSim(Sop.plain(new Sop.Header(Sop.SLOT_STATUS, 0, 900 + status, 1), Sop.statusBody(status, none)));
        toSim(Sop.seal(SotpCrypto.random(32), SotpCrypto.KeyPair.generate().pub(), new Sop.Address(SIM, 1001, 1), new Sop.Header(Sop.HANDOVER_REQUEST, 0, 950, 1),
                Sop.handoverRequestBody(new byte[8], new byte[16], "a new SIM")));
        assertEquals(n, user.screens().size(), user.screens().toString());
    }

    /**
     * A setup question nobody asked for: the insider cannot write one, only send a true one again. The customer sees at most three
     * (AppletTest covers an answered one), and the bank keeps working.
     */
    @Test
    void e5_oldSetupsSentAgainChangeNothingAndStopAfterThree() {
        setup(bank, true);
        byte[] activation = null;
        List<byte[]> seen = lab.smsc.trafficSeen();                 // user data header, then payload
        for (int i = 0; i + 1 < seen.size(); i++) {
            byte[] a = seen.get(i), b = seen.get(i + 1);
            if (a[0] != 0 || a[3] != 2 || a[4] != 1 || a[5] != 0x70) continue;          // the first of two SMS to the SIM
            byte[] sop = Ota.parse(Hex.concat(Hex.slice(a, 7, a.length), Hex.slice(b, 5, b.length)))[1];
            if (sop[1] == Sop.ACTIVATE_SLOT) activation = sop;
        }
        assertNotNull(activation, "the insider has seen the bank's true activation");
        for (int i = 0; i < 8; i++) {
            byte[] again = activation.clone();
            again[5] = (byte) 0x40;                                 // a newer counter: the header is not the bank's word
            again[6] = (byte) i;
            toSim(again);
        }
        long asked = user.screens().stream().filter(x -> x.contains("setup code from Demo Bank")).count();
        assertTrue(asked >= 1 && asked <= 1 + 3, asked + " questions: " + user.screens());
        user.choose("Show code").type(PIN);
        bank.sendOtp(ACCOUNT, 1, 0, "");
        await("code", () -> user.lastScreen() != null && user.lastScreen().contains("Never tell"));
    }

    private void toSim(byte[] sop) {
        lab.gateway.sendDataDownload(LabNetwork.SHORT_CODE, MSISDN, Tpdu.commandPacketSegments(Ota.commandPacket(Ota.SECUREOTP_TAR, 77, sop)));
        lab.smsc.drain();
    }

    /** Everything the platform keeps and passes on, against the key the bank and the SIM made. */
    @Test
    void e6_thePlatformNeverHasTheKey() throws Exception {
        List<Platform.Event> seen = new ArrayList<>();
        try (LabNetwork l = new LabNetwork()) {
            SotpCrypto.KeyPair mine = SotpCrypto.KeyPair.generate();
            l.platform.registerSender("own", "Own Bank", mine.pub(), mine.sign(Sop.entrySigningMessage("Own Bank", mine.pub())), List.of(8001L),
                    seen::add);
            l.issuer.trustBank("Own Bank", mine.pub());
            ScriptedUser u = new ScriptedUser(false).type("123456").type(PIN).type(PIN);
            l.addSubscriber(MSISDN, ICCID, u);
            long reg = l.platform.startRegistration("own", MSISDN, 8001);
            l.platform.institutionConfirm("own", reg, mine.sign(l.platform.activationToSign("own", reg, "", Sop.DEFAULT_POLICY)), "", Sop.DEFAULT_POLICY);
            await("event", () -> !seen.isEmpty());
            Platform.Event e = seen.get(0);
            byte[] key = SotpCrypto.bankKey(mine.ecdh(SotpCrypto.boxPubOf(e.simKeys())), SIM, 8001, 1, mine.pub(), e.simKeys());
            assertArrayEquals(SotpCrypto.slotProof(key, "123456", SIM, 8001, 1, e.simKeys(), "", Sop.DEFAULT_POLICY), e.proof(), "the bank has it");
            l.platform.confirmSlot("own", SIM, 8001, SotpCrypto.confirmTag(key, SIM, 8001, 1));
            var state = new java.io.ByteArrayOutputStream();
            l.platform.writeState(new java.io.DataOutputStream(state));
            assertFalse(Hex.encode(state.toByteArray()).contains(Hex.encode(key)));
            for (byte[] sms : l.smsc.trafficSeen()) assertFalse(Hex.encode(sms).contains(Hex.encode(key)));
        }
    }
}
