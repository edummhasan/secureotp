package bd.secureotp.lab;

import static bd.secureotp.lab.LabNetwork.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * The SIM Toolkit applet (uicc.toolkit shell) in the simulated UICC, next to the lab applet: the same journey must
 * give the phone the same proactive commands and the person the same screens. The rest of the suite runs on the
 * toolkit applet too with {@code -Dsotp.card=uicc} (CI does both).
 */
class ToolkitAppletTest {
    static final String MSISDN = "8801711000001", ACCOUNT = "0012345674821", PIN = "2580";

    record Run(List<Integer> commands, List<String> screens, List<String> menu, int timerStarts, long heldAfter) {}

    @Test
    void toolkitAppletBehavesLikeTheLabApplet() throws Exception {
        Run lab = journey("jcardsim");
        Run stk = journey("uicc");
        assertEquals(lab.screens(), stk.screens(), "same screens");
        assertEquals(withoutTimers(stk.commands()), lab.commands(), "same proactive commands, apart from the toolkit timer");
        assertTrue(stk.commands().containsAll(List.of(0x21, 0x23, 0x24, 0x13)), "DISPLAY TEXT, GET INPUT, SELECT ITEM, SEND SHORT MESSAGE");
        assertEquals(0L, lab.heldAfter());
        assertEquals(0L, stk.heldAfter());
    }

    @Test
    void toolkitAppletUsesSetUpMenuAndTerminalTimers() throws Exception {
        Run stk = journey("uicc");
        assertEquals(List.of("SecureOTP"), stk.menu(), "SET UP MENU after TERMINAL PROFILE");
        assertTrue(stk.timerStarts() >= 5, "a 60 s TIMER MANAGEMENT runs while a code is held: " + stk.timerStarts());
        assertTrue(stk.commands().contains(0x27));
    }

    private static List<Integer> withoutTimers(List<Integer> c) {
        List<Integer> r = new ArrayList<>(c);
        r.removeIf(t -> t == 0x25 || t == 0x27);
        return r;
    }

    /** Registration, a code read with the PIN, a code left for later and wiped after 5 minutes. */
    private static Run journey(String card) throws Exception {
        String before = System.getProperty("sotp.card");
        System.setProperty("sotp.card", card);
        try (LabNetwork lab = new LabNetwork()) {
            DemoBank bank = lab.addBank("demobank", "Demo Bank", 1001);
            bank.addAccount(ACCOUNT, MSISDN);
            ScriptedUser user = new ScriptedUser();
            LabNetwork.Subscriber sub = lab.addSubscriber(MSISDN, "8988011234567890123", user);
            List<Integer> commands = new ArrayList<>();
            sub.handset().traceCommands(c -> {
                int p = (c[1] & 0xFF) == 0x81 ? 3 : 2;
                synchronized (commands) {
                    commands.add(c[p + 3] & 0xFF);
                }
            });
            sub.handset().powerOn();
            List<String> menu = new ArrayList<>(sub.handset().simMenu().values());

            AtomicReference<String> code = new AtomicReference<>();
            user.typeWhenKnown(code::get).type(PIN).type(PIN);
            code.set(bank.enableSecureOtp(ACCOUNT));
            await("SIM ready", () -> String.valueOf(user.lastScreen()).contains("is ready"));

            int n = user.screens().size();
            user.choose("Show code").type(PIN);
            bank.sendOtp(ACCOUNT, 9001, 125075, "ABC Store");
            await("code on screen", () -> user.screens().size() >= n + 3);
            String shown = user.lastScreen();
            assertTrue(bank.verifyEnteredOtp(9001, shown.substring(0, shown.indexOf('\n')).replace(" ", "")));

            user.choose("Later");
            bank.sendOtp(ACCOUNT, 9002, 0, "");
            await("code held", () -> { lab.smsc.drain(); return sub.card().state(0)[4] >= 1; });
            lab.advance(181);
            lab.advance(120);
            lab.smsc.drain();
            long held = sub.card().state(0)[4];
            int timers;
            synchronized (commands) {
                timers = (int) commands.stream().filter(t -> t == 0x27).count();
            }
            List<String> screens = new ArrayList<>();
            for (String s : user.screens()) screens.add(s.replaceAll("[0-9]{3} [0-9]{3}", "### ###").replaceAll("\\b[0-9]{6}\\b", "######"));
            synchronized (commands) {
                return new Run(new ArrayList<>(commands), screens, menu, timers, held);
            }
        } finally {
            if (before == null) System.clearProperty("sotp.card");
            else System.setProperty("sotp.card", before);
        }
    }
}
