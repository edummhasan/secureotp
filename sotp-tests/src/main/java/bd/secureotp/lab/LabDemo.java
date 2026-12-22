package bd.secureotp.lab;

import java.util.concurrent.atomic.AtomicReference;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * The whole story on one laptop, printed as it happens. Run it from Eclipse (Run As > Java Application) or
 * with:  mvn -q -pl sotp-tests exec:java
 */
public final class LabDemo {
    public static void main(String[] args) throws Exception {
        String msisdn = "8801711000001", account = "0012345674821", pin = "2580";
        try (LabNetwork lab = new LabNetwork()) {
            System.out.println("== Lab network up: platform <-SMPP-> lab SMSC <-SMS-PP-> phone <-APDU-> SecureOTP applet (jCardSim)");
            DemoBank bank = lab.addBank("demobank", "Demo Bank", 1001);
            bank.addAccount(account, msisdn);
            ScriptedUser user = new ScriptedUser(true);
            LabNetwork.Subscriber sub = lab.addSubscriber(msisdn, "8988011234567890123", user);

            System.out.println("\n== 1. Customer chooses 'Enable SecureOTP' in Demo Bank's USSD menu. The bank shows a setup code there.");
            AtomicReference<String> code = new AtomicReference<>();
            user.typeWhenKnown(code::get).type(pin).type(pin);
            code.set(bank.enableSecureOtp(account));
            System.out.println("  [bank USSD screen] Your SecureOTP setup code is " + code.get() + ". Enter it on your SIM, not here.");
            LabNetwork.await("setup", () -> user.lastScreen() != null && user.lastScreen().contains("is ready"));

            System.out.println("\n== 2. Customer pays Tk 1,250.75 to ABC Store on the bank's website. The bank sends an OTP end to end.");
            user.choose("Show code").type(pin);
            int before = user.screens().size();
            bank.sendOtp(account, 9001, 125075, "ABC Store");
            LabNetwork.await("code", () -> user.screens().size() >= before + 3);
            String shown = user.lastScreen();
            String otp = shown.substring(0, shown.indexOf('\n')).replace(" ", "");

            System.out.println("\n== 3. Customer types the code on the bank's page.");
            System.out.println("  [bank] code accepted: " + bank.verifyEnteredOtp(9001, otp));
            System.out.println("  [bank] same code again: " + bank.verifyEnteredOtp(9001, otp));
            LabNetwork.await("receipt", () -> !sub.handset().inbox().isEmpty());
            System.out.println("  [Messages inbox] " + sub.handset().inbox().get(0));

            System.out.println("\n== 4. Five minutes later the code is gone from the SIM.");
            lab.advance(300);
            System.out.println("  [SIM] codes held: " + sub.card().state(0)[4]);

            System.out.println("\n== What the SMSC carried (" + lab.smsc.trafficSeen().size() + " messages) never contains the code "
                    + otp + ", the amount text or the payee: they are sealed with a key only the bank and the SIM have.");
            System.out.println("== Platform audit: " + lab.platform.audit());
        }
    }
}
