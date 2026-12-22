package bd.secureotp.lab;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import bd.secureotp.mockbank.DemoBank;
import bd.secureotp.smppsim.ScriptedUser;

/**
 * Open issue #18 on a real card: how long the SIM takes to open a sealed code. Load a fresh SecureOtpClassic384Lab.cap
 * (or set -Dsotp.gp and -Dsotp.cap to reinstall it automatically), then run
 * <pre>
 *   java -Dsotp.card=pcsc ... bd.secureotp.lab.CardBenchmark [codes]
 * </pre>
 * It sets up one bank on the card and sends it sealed codes (default 10) over the in-memory lab network, and prints
 * the time spent inside the card per code: every APDU from the ENVELOPE that brings the code to the screen that
 * shows it, with the PIN typed instantly. Without -Dsotp.card it runs on jCardSim, which shows the method only.
 */
public final class CardBenchmark {
    public static void main(String[] args) throws Exception {
        int codes = args.length > 0 ? Integer.parseInt(args[0]) : 10;
        String msisdn = "8801711000001", account = "0012345674821", pin = "2580";
        try (LabNetwork lab = new LabNetwork()) {
            DemoBank bank = lab.addBank("demobank", "Demo Bank", 1001);
            bank.addAccount(account, msisdn);
            ScriptedUser user = new ScriptedUser(false);
            lab.addSubscriber(msisdn, "8988011234567890123", user);
            AtomicReference<String> code = new AtomicReference<>();
            user.typeWhenKnown(code::get).type(pin).type(pin);
            Cards.CARD_NANOS.reset();
            code.set(bank.enableSecureOtp(account));
            LabNetwork.await("setup", () -> user.lastScreen() != null && user.lastScreen().contains("is ready"));
            System.out.printf("Card: %s. Setup (activation, PIN, setup proof): %d ms of card time%n", Cards.spec(),
                    Cards.CARD_NANOS.sum() / 1_000_000);

            List<Long> ms = new ArrayList<>();
            for (int i = 0; i < codes; i++) {
                user.choose("Show code").type(pin);
                int before = user.screens().size();
                Cards.CARD_NANOS.reset();
                Cards.CARD_APDUS.reset();
                bank.sendOtp(account, 9000 + i, 125075, "ABC Store");
                LabNetwork.await("code", () -> user.screens().size() >= before + 3 && user.lastScreen().contains("Never tell"));
                ms.add(Cards.CARD_NANOS.sum() / 1_000_000);
                System.out.printf("  code %2d: %4d ms in the card, %d APDUs%n", i + 1, ms.get(i), Cards.CARD_APDUS.sum());
            }
            Collections.sort(ms);
            System.out.printf("Open a sealed code: median %d ms, worst %d ms (target under 1,000 ms)%n", ms.get(ms.size() / 2), ms.get(ms.size() - 1));
        }
    }
}
