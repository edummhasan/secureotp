package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
        lab = new LabNetwork();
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
        Hsm insider = new SoftHsm();                            // the attacker runs the whole platform, signing key included
        var issuer = new bd.secureotp.issuer.CardIssuer(new byte[48], insider.rootPublicKey());
        SotpCrypto.BankKeys real = SotpCrypto.BankKeys.generate(), evil = SotpCrypto.BankKeys.generate();
        issuer.trustBank("Demo Bank", real.dsa().pub());
        var entry = new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(evil.kem().pub()));
        byte[] cat = Sop.encodeCatalog(List.of(entry)), sig = insider.signWithRoot(Sop.catalogSigningMessage(cat)), psk = insider.simPsk(SIM);
        byte[] byEvil = evil.dsa().sign(Sop.entrySigningMessage(entry));
        byte[] forRealKey = real.dsa().sign(Sop.entrySigningMessage("Demo Bank", real.kem().pub()));
        for (byte[] s : new byte[][] {byEvil, forRealKey, sig}) {
            assertThrows(SecurityException.class, () -> issuer.personalise(SIM, psk, cat, sig, List.of(s)));
            assertThrows(SecurityException.class, () -> issuer.entryFor(SIM, 0, entry, s), "nor later, to a SIM in use");
        }
        assertThrows(SecurityException.class, () -> issuer.personalise(SIM, psk, cat, sig, List.of()));
        // the honest one is accepted, and once the bank has moved to a new key the old entry is not
        byte[] good = Sop.encodeCatalog(List.of(new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(real.kem().pub()))));
        issuer.personalise(SIM, psk, good, insider.signWithRoot(Sop.catalogSigningMessage(good)), List.of(forRealKey));
        var next = new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(SotpCrypto.KemKeyPair.generate().pub()));
        issuer.entryFor(SIM, 0, next, real.dsa().sign(Sop.entrySigningMessage(next)));
        assertThrows(SecurityException.class, () -> issuer.personalise(SIM, psk, good, insider.signWithRoot(Sop.catalogSigningMessage(good)), List.of(forRealKey)));
    }

    @Test
    void e2_thePlatformCannotWriteToTheCatalogOfASimInUse() {
        SotpCrypto.BankKeys evil = SotpCrypto.BankKeys.generate();
        byte[] m = Sop.catalogEntryMessage(lab.simPsk(SIM), SIM, 0xFFFFFFF0L, 1, 0, new Sop.CatalogEntry("Demo Bank", SotpCrypto.kemKeyHash(evil.kem().pub())));
        lab.platform.sendCatalogEntry(MSISDN, m);
        setup(bank, true);                                      // the bank's own key is still the one the SIM accepts
    }

    @Test
    void e3_aBankThatJoinsLaterAndANewKeyReachSimsInUse() {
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

    /** What an intruder inside the platform process can ask of the key service: not a code, not a key, not a signature of choice. */
    @Test
    void e4_theKeyServiceGivesAnIntruderNoKeyAndNoCode(@TempDir Path dir) throws Exception {
        SoftHsm hsm = new SoftHsm();
        Path sock = dir.resolve("keys.sock"), file = dir.resolve("banks");
        SotpCrypto.BankKeys b = SotpCrypto.BankKeys.generate(), evil = SotpCrypto.BankKeys.generate();
        byte[] slotKey = SotpCrypto.slotPsk(hsm.simPsk(SIM), 1001, 1);
        try (KeyService s = new KeyService(new HsmKeys(hsm, file), sock, null);
                KeyServiceClient c = new KeyServiceClient(sock, Duration.ofSeconds(1), () -> {})) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(sock)));
            byte[] otp = Sop.otpPlaintext(new Sop.OtpBody("123456", 180, 100, "Attacker", 1), null);
            for (int type : new int[] {Sop.OTP_DELIVER, Sop.UNLOCK, Sop.CATALOG_ENTRY, Sop.ACTIVATE_SLOT}) {
                assertThrows(IllegalArgumentException.class, () -> c.sealNotice(SIM, 1001, 1, new Sop.Header(type, 0, 1, 1), otp));
            }
            assertThrows(IllegalArgumentException.class, () -> c.macToSim(SIM, 1001, 1, Sop.plain(new Sop.Header(Sop.OTP_DELIVER, 0, 1, 1), otp)));
            assertThrows(IllegalArgumentException.class, () -> c.signWebhook("anything".getBytes()));
            assertThrows(IllegalArgumentException.class, () -> c.wrapSlotKey(SIM, 1001, 1), "no bank known");

            c.bank(1001, "Demo Bank", b.pub(), new byte[0]);
            assertThrows(IllegalArgumentException.class, () -> c.bank(1001, "Demo Bank", evil.pub(), evil.dsa().sign(Sop.entrySigningMessage("Demo Bank", evil.kem().pub()))));
            byte[] wrapped = c.wrapSlotKey(SIM, 1001, 1);
            assertArrayEquals(slotKey, SotpCrypto.unwrapSlotKey(b.kem(), SIM, 1001, 1, wrapped), "the bank opens it");
            assertNull(SotpCrypto.unwrapSlotKey(evil.kem(), SIM, 1001, 1, wrapped), "nobody else does");
            assertArrayEquals(wrapped, c.wrapSlotKey(SIM, 1001, 1), "the same bytes on every node");
            assertFalse(Hex.encode(wrapped).contains(Hex.encode(slotKey)));
            assertNull(c.checkFromSim(SIM, 1001, 1, new byte[60]), "a forged MAC");
            assertArrayEquals(hsm.rootPublicKey(), c.rootPublicKey());

            // the bank itself can move to a new ML-KEM key, once, and nobody can take it back to the old one
            SotpCrypto.BankKeys next = new SotpCrypto.BankKeys(SotpCrypto.KemKeyPair.generate(), b.dsa());
            c.bank(1001, "Demo Bank", next.pub(), next.dsa().sign(Sop.entrySigningMessage("Demo Bank", next.kem().pub())));
            c.bank(1001, "Demo Bank", b.pub(), b.dsa().sign(Sop.entrySigningMessage("Demo Bank", b.kem().pub())));
            assertArrayEquals(slotKey, SotpCrypto.unwrapSlotKey(next.kem(), SIM, 1001, 1, new HsmKeys(hsm, file).wrapSlotKey(SIM, 1001, 1)), "remembered across a restart");
        }
    }

    @Test
    void e5_aPlatformWithoutItsKeyServiceStops(@TempDir Path dir) throws Exception {
        Path sock = dir.resolve("keys.sock");
        AtomicBoolean stopped = new AtomicBoolean();
        KeyServiceClient c = new KeyServiceClient(sock, Duration.ofMillis(1500), () -> stopped.set(true));
        KeyService one = new KeyService(new HsmKeys(new SoftHsm()), sock, null);
        assertThrows(java.io.IOException.class, () -> new KeyService(new HsmKeys(new SoftHsm()), sock, null), "one per socket");
        byte[] before = c.storageKey();
        one.close();
        AtomicReference<byte[]> after = new AtomicReference<>();
        Thread t = new Thread(() -> after.set(c.storageKey()));
        t.start();
        Thread.sleep(300);
        SoftHsm hsm = new SoftHsm();
        try (KeyService two = new KeyService(new HsmKeys(hsm), sock, null)) {                 // a restart is waited for
            t.join(3000);
            assertNotNull(after.get());
            assertNotEquals(Hex.encode(before), Hex.encode(after.get()));
        }
        assertFalse(stopped.get());
        assertThrows(IllegalStateException.class, c::storageKey);
        assertTrue(stopped.get());
    }

    /** The slot key a bank needs is closed for the platform that carries it: it is nowhere in the platform's events. */
    @Test
    void e6_noEventCarriesASimKey() throws Exception {
        SoftHsm hsm = new SoftHsm();
        List<byte[]> seen = new ArrayList<>();
        try (LabNetwork l = new LabNetwork(hsm)) {
            DemoBank b = new DemoBank("spied", "Spied Bank", 7001, l.clock);
            l.issuer.trustBank(b.name, b.signingPublicKey());
            SotpCrypto.BankKeys mine = SotpCrypto.BankKeys.generate();
            l.platform.registerSender("own", "Own Bank", mine.pub(), mine.dsa().sign(Sop.entrySigningMessage("Own Bank", mine.kem().pub())), List.of(8001L),
                    e -> seen.add(e.slotKey()));
            l.issuer.trustBank("Own Bank", mine.dsa().pub());
            ScriptedUser u = new ScriptedUser(false).type("123456").type(PIN).type(PIN);
            l.addSubscriber(MSISDN, ICCID, u);
            long reg = l.platform.startRegistration("own", MSISDN, 8001);
            l.platform.institutionConfirm("own", reg, mine.dsa().sign(l.platform.activationToSign("own", reg, "", Sop.DEFAULT_POLICY)), "", Sop.DEFAULT_POLICY);
            await("event", () -> !seen.isEmpty());
            byte[] psk = SotpCrypto.slotPsk(hsm.simPsk(SIM), 8001, 1);
            assertFalse(Hex.encode(seen.get(0)).contains(Hex.encode(psk)));
            assertArrayEquals(psk, SotpCrypto.unwrapSlotKey(mine.kem(), SIM, 8001, 1, seen.get(0)));
        }
    }
}
