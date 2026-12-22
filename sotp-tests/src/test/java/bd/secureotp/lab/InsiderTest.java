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

    /** The same again with SIMs whose issuer can add banks. */
    void extensible() throws Exception {
        lab.close();
        start(new LabNetwork(true));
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
        var issuer = new bd.secureotp.issuer.CardIssuer(new byte[48], insider.rootPublicKey());
        SotpCrypto.BankKeys real = SotpCrypto.BankKeys.generate(), evil = SotpCrypto.BankKeys.generate();
        issuer.trustBank("Demo Bank", real.dsa().pub());
        var entry = new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(evil.kem().pub()));
        byte[] cat = Sop.encodeCatalog(List.of(entry)), sig = insider.signCatalog(cat);
        byte[] byEvil = evil.dsa().sign(Sop.entrySigningMessage(entry));
        byte[] forRealKey = real.dsa().sign(Sop.entrySigningMessage("Demo Bank", real.kem().pub()));
        for (byte[] s : new byte[][] {byEvil, forRealKey, sig}) {
            assertThrows(SecurityException.class, () -> issuer.personalise(SIM, cat, sig, List.of(s)));
            assertThrows(SecurityException.class, () -> issuer.entryFor(SIM, 0, entry, s), "nor later, to a SIM in use");
        }
        assertThrows(SecurityException.class, () -> issuer.personalise(SIM, cat, sig, List.of()));
        // the honest one is accepted, and once the bank has moved to a new key the old entry is not
        byte[] good = Sop.encodeCatalog(List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(real.kem().pub()))));
        issuer.personalise(SIM, good, insider.signCatalog(good), List.of(forRealKey));
        var next = new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(SotpCrypto.KemKeyPair.generate().pub()));
        issuer.entryFor(SIM, 0, next, real.dsa().sign(Sop.entrySigningMessage(next)));
        assertThrows(SecurityException.class, () -> issuer.personalise(SIM, good, insider.signCatalog(good), List.of(forRealKey)));
    }

    @Test
    void e2_thePlatformCannotWriteToTheCatalogOfASimInUse() throws Exception {
        extensible();
        SotpCrypto.BankKeys evil = SotpCrypto.BankKeys.generate();
        byte[] m = Sop.catalogEntryMessage(SotpCrypto.random(32), SIM, 0xFFFFFFF0L, 1, 0, new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(evil.kem().pub())));
        lab.platform.sendCatalogEntry(MSISDN, m);
        setup(bank, true);                                      // the bank's own key is still the one the SIM accepts
    }

    @Test
    void e3_aBankThatJoinsLaterAndANewKeyReachSimsInUse() throws Exception {
        extensible();
        setup(bank, true);
        DemoBank late = lab.addBank("latebank", "Late Bank", 5001);
        late.addAccount(ACCOUNT, MSISDN);
        lab.sendCatalogEntry(MSISDN, late);
        setup(late, false);
        bank.changeKemKey();
        lab.sendCatalogEntry(MSISDN, bank);
        setup(bank, false);
        byte[] stolen = SotpCrypto.BankKeys.generate().pub();
        assertThrows(IllegalArgumentException.class, () -> lab.platform.rekeySender("demobank", stolen, new byte[SotpCrypto.DSA_SIG_LEN]));
        byte[] sameSigner = Hex.concat(SotpCrypto.KemKeyPair.generate().pub(), bank.signingPublicKey());
        assertThrows(IllegalArgumentException.class, () -> lab.platform.rekeySender("demobank", sameSigner, bank.entrySignature()));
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
        toSim(Sop.seal(SotpCrypto.random(32), new Sop.Address(SIM, 1001, 1), new Sop.Header(Sop.HANDOVER_REQUEST, 0, 950, 1),
                Sop.handoverRequestBody(new byte[8], new byte[16], "a new SIM")));
        assertEquals(n, user.screens().size(), user.screens().toString());
    }

    /** A setup question nobody asked for, answered by a careless customer: the bank keeps working and learns no wrong key. */
    @Test
    void e5_aFalseSetupChangesNothingAndStopsAfterThree() {
        setup(bank, true);
        user.type("999999");
        toSim(Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, 0, 5000, 1, 1001, 9), Sop.activateBody(0, "4821", Sop.DEFAULT_POLICY)));
        assertTrue(user.lastScreen().startsWith("Setup sent."), user.lastScreen());
        for (int i = 1; i < 8; i++) {
            toSim(Sop.plain(new Sop.Header(Sop.ACTIVATE_SLOT, 0, 5000 + i, 1, 1001, 9), Sop.activateBody(0, "4821", Sop.DEFAULT_POLICY)));
        }
        assertEquals(1 + 3, user.screens().stream().filter(x -> x.contains("setup code from Demo Bank")).count(), "one true, three false");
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
            SotpCrypto.BankKeys mine = SotpCrypto.BankKeys.generate();
            l.platform.registerSender("own", "Own Bank", mine.pub(), mine.dsa().sign(Sop.entrySigningMessage("Own Bank", mine.kem().pub())), List.of(8001L),
                    seen::add);
            l.issuer.trustBank("Own Bank", mine.dsa().pub());
            ScriptedUser u = new ScriptedUser(false).type("123456").type(PIN).type(PIN);
            l.addSubscriber(MSISDN, ICCID, u);
            long reg = l.platform.startRegistration("own", MSISDN, 8001);
            l.platform.institutionConfirm("own", reg, mine.dsa().sign(l.platform.activationToSign("own", reg, "", Sop.DEFAULT_POLICY)), "", Sop.DEFAULT_POLICY);
            await("event", () -> !seen.isEmpty());
            Platform.Event e = seen.get(0);
            byte[] key = SotpCrypto.bankKey(mine.kem().decapsulate(e.kemCt()), SIM, 8001, 1, mine.kem().pub(), e.kemCt());
            assertArrayEquals(SotpCrypto.slotProof(key, "123456", SIM, 8001, 1, e.kemCt(), "", Sop.DEFAULT_POLICY), e.tag(), "the bank has it");
            l.platform.confirmSlot("own", SIM, 8001, SotpCrypto.confirmTag(key, SIM, 8001, 1));
            var state = new java.io.ByteArrayOutputStream();
            l.platform.writeState(new java.io.DataOutputStream(state));
            assertFalse(Hex.encode(state.toByteArray()).contains(Hex.encode(key)));
            for (byte[] sms : l.smsc.trafficSeen()) assertFalse(Hex.encode(sms).contains(Hex.encode(key)));
        }
    }
}
