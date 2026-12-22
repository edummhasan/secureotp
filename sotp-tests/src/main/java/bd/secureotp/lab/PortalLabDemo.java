package bd.secureotp.lab;

import java.util.LinkedHashMap;

import bd.secureotp.mockbank.BankPortal;
import bd.secureotp.mockbank.CustomerSignIn;
import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.mockbank.PortalServer;
import bd.secureotp.smppsim.HandsetUser;

/**
 * Route R8 in a browser: a foreign resident (passport, no USSD banking) turns SecureOTP on from the bank's web page.
 * Run it from Eclipse (Run As > Java Application), then open http://127.0.0.1:8088 and sign in with the account
 * number already filled in, the password and the code printed here (a new one every 30 seconds). The virtual phone's SIM screens print here. LAB SHORTCUT: the virtual customer "reads" the
 * setup code off the page (BankPortal.lastCodeShown) and types it with PIN 4826 on the SIM screen, as a person would.
 *
 * Optional argument: the port (default 8088). Stop with Ctrl+C or the red square in Eclipse.
 */
public final class PortalLabDemo {
    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8088;
        String msisdn = "8801911000045", account = "7001000045821", pin = "4826";
        LabNetwork lab = new LabNetwork();
        DemoBank bank = lab.addBank("demobank", "Demo Bank", 1001);
        bank.addAccount(account, msisdn, DemoBank.IdDocument.PASSPORT);
        BankPortal portal = new BankPortal(bank, lab.platform, lab.clock).withLabHook();

        HandsetUser user = new HandsetUser() {     // a person at the phone
            @Override
            public void display(String text) {
                System.out.println("  [SIM screen] " + text.replace("\n", " / "));
            }

            @Override
            public String getInput(String prompt, boolean hidden, int min, int max) {
                display(prompt);
                String v = prompt.contains("setup code") ? portal.lastCodeShown() : pin;
                System.out.println("  [customer types] " + (hidden ? "*".repeat(v.length()) : v));
                return v;
            }

            @Override
            public Integer selectItem(String title, LinkedHashMap<Integer, String> items) {
                display(title + " " + items.values());
                return null;
            }
        };
        lab.addSubscriber(msisdn, "8988011234567845821", user);
        String password = "lab password 2026";
        byte[] app = portal.enrol(account, password);
        PortalServer server = new PortalServer(portal, port);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.close();
            try {
                lab.close();
            } catch (Exception ignored) {
                // shutting down
            }
        }));
        System.out.println("== Demo Bank web app: http://127.0.0.1:" + server.port());
        System.out.println("   Customer: foreign resident, passport, account " + account + ", phone +" + msisdn);
        System.out.println("   Press 'Turn on SecureOTP' and watch the SIM screens below.");
        System.out.println("   Password: " + password);
        String last = "";
        while (true) {                              // the customer's authenticator app
            String now = CustomerSignIn.codeAt(app, lab.clock.millis() / 1000);
            if (!now.equals(last)) System.out.println("  [authenticator app] " + now);
            last = now;
            Thread.sleep(1000);
        }
    }
}
