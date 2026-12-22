package bd.secureotp.lab;

import java.util.concurrent.atomic.AtomicReference;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Tpdu;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * LabDemo on a real GSM core: start the virtual network first (lab/virtual-gsm, see docs/FIELD_LAB.md), then run
 * this from Eclipse (Run As > Java Application) or with
 *   mvn -q -pl sotp-tests exec:java -Dexec.mainClass=bd.secureotp.lab.FieldLabDemo
 * Add -Dsotp.card=pcsc to use a real card in a USB reader as the SIM of phone 1.
 */
public final class FieldLabDemo {
    public static void main(String[] args) throws Exception {
        String account = "0012345674821", pin = "2580";
        try (FieldLab lab = new FieldLab()) {
            System.out.println("== Platform bound to OsmoMSC over SMPP at " + lab.host + ":2775");
            DemoBank bank = lab.addBank("demobank", "Demo Bank", 1001);
            bank.addAccount(account, FieldLab.msisdn(1));
            ScriptedUser user = new ScriptedUser(true);
            LabNetwork.Subscriber sub = lab.addSubscriber(1, "8988011234567890123", user);
            System.out.println("== Phone 1 (" + sub.msisdn() + ") registered; SIM: " + Cards.spec());

            System.out.println("\n== 1. Setup: the bank's setup code goes over the GSM network to the SIM");
            AtomicReference<String> code = new AtomicReference<>();
            user.typeWhenKnown(code::get).type(pin).type(pin);
            code.set(bank.enableSecureOtp(account));
            System.out.println("  [bank USSD screen] setup code " + code.get());
            FieldLab.await("setup", FieldLab.SETUP_SECONDS, () -> user.lastScreen() != null && user.lastScreen().contains("is ready"));

            System.out.println("\n== 2. A sealed code for Tk 1,250.75 to ABC Store");
            user.choose("Show code").type(pin);
            int before = user.screens().size();
            long t0 = System.nanoTime();
            bank.sendOtp(account, 9001, 125075, "ABC Store");
            FieldLab.await("code", () -> user.screens().size() >= before + 3);
            System.out.printf("  bank -> SIM screen in %d ms over the virtual network%n", (System.nanoTime() - t0) / 1_000_000);
            String shown = user.lastScreen();
            String otp = shown.substring(0, shown.indexOf('\n')).replace(" ", "");
            System.out.println("  [bank] code accepted: " + bank.verifyEnteredOtp(9001, otp));
            FieldLab.await("receipt", () -> !sub.handset().inbox().isEmpty());
            System.out.println("  [Messages inbox] " + sub.handset().inbox().get(0));

            System.out.println("\n== What went over the air");
            for (byte[] t : lab.mtSeen) {
                Tpdu.Deliver d = Tpdu.parseDeliver(t);
                System.out.printf("  MT  from %-6s PID %02X DCS %02X UDH %s  %d bytes%n", d.originator(), d.pid(), d.dcs(),
                        Hex.encode(d.udh()), t.length);
            }
            for (byte[] t : lab.moSeen) {
                Tpdu.Submit s = Tpdu.parseSubmit(t);
                System.out.printf("  MO  to   %-6s UDH %s  %d bytes%n", s.destination(), Hex.encode(s.udh()), t.length);
            }
        }
    }
}
