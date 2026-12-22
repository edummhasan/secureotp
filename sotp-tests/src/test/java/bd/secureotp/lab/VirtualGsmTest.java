package bd.secureotp.lab;

import static bd.secureotp.lab.FieldLab.await;
import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.Tpdu;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * The journeys over a real GSM core (lab/virtual-gsm): OsmoMSC's SMPP port, the A interface, OsmoBSC, a virtual
 * BTS and OsmocomBB phones, with the applet as the SIM. Runs only when the network is up and SOTP_VGSM=1:
 * <pre>
 *   lab/virtual-gsm/run-lab.sh 2
 *   SOTP_VGSM=1 mvn -pl sotp-tests test -Dtest=VirtualGsmTest      (add -Dsotp.card=pcsc for a real card)
 * </pre>
 * Each test uses its own account number and a fresh SIM, so the tests can share one running network.
 */
@EnabledIfEnvironmentVariable(named = "SOTP_VGSM", matches = "1")
class VirtualGsmTest {
    static final String PIN = "2580", NEW_PIN = "1357";
    static final long SID = 1001;

    FieldLab lab;
    DemoBank bank;

    @BeforeEach
    void setUp() throws Exception {
        lab = new FieldLab();
        bank = lab.addBank("demobank", "Demo Bank", SID);
    }

    @AfterEach
    void tearDown() throws Exception {
        lab.close();
    }

    void register(String account, ScriptedUser u, String pin) {
        AtomicReference<String> code = new AtomicReference<>();
        u.typeWhenKnown(code::get).type(pin).type(pin);
        int before = bank.log().size();
        code.set(bank.enableSecureOtp(account));
        await("bank decides on the setup", FieldLab.SETUP_SECONDS, () -> bank.log().stream().skip(before)
                .anyMatch(l -> l.startsWith("setup.confirmed") || l.startsWith("setup.rejected")));
    }

    @Test
    void setupCodeAndReceiptOverTheGsmNetwork() throws Exception {
        String account = "0012345670001";
        bank.addAccount(account, FieldLab.msisdn(1));
        ScriptedUser user = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        LabNetwork.Subscriber sub = lab.addSubscriber(1, "8988011234567890123", user);

        register(account, user, PIN);
        await("SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(user.lastScreen()));
        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(sub.msisdn(), SID));

        user.choose("Show code").type(PIN);
        int before = user.screens().size();
        bank.sendOtp(account, 9001, 125075, "ABC Store");
        await("code on screen", () -> user.screens().size() >= before + 3 && user.lastScreen().contains("Never tell"));
        String screen = user.lastScreen();
        assertTrue(screen.contains("Tk 1,250.75 to ABC Store"), screen);
        String otp = screen.substring(0, screen.indexOf('\n')).replace(" ", "");
        assertTrue(bank.verifyEnteredOtp(9001, otp));
        await("receipt in the inbox", () -> !sub.handset().inbox().isEmpty());
        assertEquals("Demo Bank: code used for Tk 1,250.75 to ABC Store. Not you? Call your bank.", sub.handset().inbox().get(0));

        // What the real MSC delivered over the air, byte for byte the platform's choice:
        boolean sawData = false, sawText = false, sawCpi = false;
        for (byte[] t : lab.mtSeen) {
            Tpdu.Deliver d = Tpdu.parseDeliver(t);
            if (d.pid() == Tpdu.PID_USIM_DATA_DOWNLOAD) {
                sawData = true;
                assertEquals(Tpdu.DCS_8BIT_CLASS2, d.dcs(), "class 2 8-bit, so the phone hands it to the SIM");
                assertEquals(FieldLab.SHORT_CODE, d.originator());
                String udh = Hex.encode(d.udh());
                // single SMS: 70 00 (command packet IE); concatenated: 00 03 ref n i, with 70 00 in part 1 only
                assertTrue(udh.equals("7000") || udh.startsWith("0003") && (udh.endsWith("7000") || !udh.substring(10).contains("7000")),
                        "user data header kept by the MSC: " + udh);
                if (udh.contains("7000")) sawCpi = true;
                assertFalse(new String(d.payload(), java.nio.charset.StandardCharsets.ISO_8859_1).contains(otp), "the code never travels in clear");
            } else {
                sawText = true;
                // OsmoMSC upper-cases sender IDs; operator SMSCs differ, so the case is not relied on anywhere
                assertEquals("DEMOBANK", d.originator().toUpperCase(), "alphanumeric sender ID kept by the MSC");
                assertEquals(0x00, d.dcs(), "receipt as GSM 7-bit text");
            }
        }
        assertTrue(sawData && sawText && sawCpi);
        // The setup proof (with the SIM's two public keys) is 2 concatenated MO SMS from the SIM, reassembled by the platform after the MSC's SMPP deliver_sm.
        assertTrue(lab.moSeen.stream().map(Tpdu::parseSubmit).anyMatch(s -> s.concat() != null && s.concat()[1] == 2));
        assertTrue(lab.moSeen.stream().map(Tpdu::parseSubmit).allMatch(s -> FieldLab.SHORT_CODE.equals(s.destination())));
    }

    @Test
    void moveToASecondSimOnASecondPhone() throws Exception {
        String account = "0012345670002";
        bank.addAccount(account, FieldLab.msisdn(1));
        ScriptedUser oldUser = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        ScriptedUser newUser = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
        LabNetwork.Subscriber oldSub = lab.addSubscriber(1, "8988011234567890124", oldUser);
        register(account, oldUser, PIN);
        await("old SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(oldUser.lastScreen()));

        oldUser.choose("Approve move").type(PIN);
        lab.addSubscriber(2, "8988011234567890999", newUser);
        bank.changeNumber(account, FieldLab.msisdn(2));
        register(account, newUser, NEW_PIN);
        await("bank checked the old SIM's approval", () -> bank.log().contains("move.approved " + account));
        await("new SIM ready", () -> "Demo Bank is ready. Codes from Demo Bank will now come here.".equals(newUser.lastScreen()));
        await("old SIM told", () -> oldUser.lastScreen().startsWith("Demo Bank has moved to your new phone."));

        assertEquals(Platform.SlotState.ACTIVE, lab.platform.slotState(FieldLab.msisdn(2), SID));
        assertEquals(Platform.SlotState.MOVED, lab.platform.slotState(FieldLab.msisdn(1), SID));
        assertArrayEquals(Sop.simIdFromIccid("8988011234567890999"), bank.simInUse(account));
        assertEquals(4, oldSub.card().state(0)[0], "the old SIM dropped the bank (REVOKED)");
    }
}
