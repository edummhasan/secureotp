package bd.secureotp.lab;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

import bd.secureotp.protocol.Hex;
import bd.secureotp.smppsim.ApduChannel;
import bd.secureotp.smppsim.PcscChannel;

/**
 * Where a lab SIM comes from, chosen without changing code:
 * <pre>
 *   -Dsotp.card=jcardsim            the applet in jCardSim (default)
 *   -Dsotp.card=uicc                the SIM Toolkit applet in the simulated UICC (uicc.toolkit, ENVELOPE/FETCH)
 *   -Dsotp.card=pcsc                the first PC/SC reader with a card
 *   -Dsotp.card=pcsc:Identiv        the reader whose name contains "Identiv"
 * </pre>
 * A real card must hold a freshly installed lab CAP, because personalisation works once per install. Set
 * {@code -Dsotp.gp=/path/gp.jar -Dsotp.cap=/path/SecureOtpClassic384Lab.cap} (and {@code -Dsotp.gp.args="--key ..."} if the
 * card's keys are not the default) and the CAP is reinstalled with GlobalPlatformPro before every card is opened.
 */
public final class Cards {
    private Cards() {}

    public static final byte[] AID = Hex.decode(SimCard.AID_HEX);

    /** Time spent inside the card opened by {@link #open()} (all APDUs), for CardBenchmark (open issue #18). */
    public static final LongAdder CARD_NANOS = new LongAdder();
    public static final LongAdder CARD_APDUS = new LongAdder();

    public static String spec() {
        return System.getProperty("sotp.card", "jcardsim");
    }

    public static boolean real() {
        return spec().startsWith("pcsc");
    }

    /** A card for further subscribers: one real card is enough, the rest are simulated (uicc stays uicc). */
    public static ApduChannel virtual() {
        return spec().equals("uicc") ? SimCard.uicc() : SimCard.jcardsim();
    }

    /** Opens the card named by {@code -Dsotp.card}, with the SecureOTP applet selected. */
    public static ApduChannel open() {
        ApduChannel c = openRaw();
        return apdu -> {
            long t0 = System.nanoTime();
            try {
                return c.transmit(apdu);
            } finally {
                CARD_NANOS.add(System.nanoTime() - t0);
                CARD_APDUS.increment();
            }
        };
    }

    private static ApduChannel openRaw() {
        String spec = spec();
        if (spec.equals("jcardsim")) return SimCard.jcardsim();
        if (spec.equals("uicc")) return SimCard.uicc();
        if (!spec.startsWith("pcsc")) throw new IllegalArgumentException("sotp.card must be jcardsim, uicc, pcsc or pcsc:<reader name part>");
        String reader = spec.startsWith("pcsc:") ? spec.substring(5) : null;
        reinstallIfConfigured();
        try {
            return new PcscChannel(reader, AID);
        } catch (Exception e) {
            throw new IllegalStateException("cannot open the card in reader " + (reader == null ? "(any)" : reader) + ": " + e.getMessage(), e);
        }
    }

    /** Runs {@code java -jar gp.jar --reinstall SecureOtpClassic384Lab.cap} when -Dsotp.gp and -Dsotp.cap are set. */
    public static void reinstallIfConfigured() {
        String gp = System.getProperty("sotp.gp"), cap = System.getProperty("sotp.cap");
        if (gp == null || cap == null) return;
        List<String> cmd = new ArrayList<>(List.of(javaBin(), "-jar", gp));
        String extra = System.getProperty("sotp.gp.args", "").trim();
        if (!extra.isEmpty()) cmd.addAll(List.of(extra.split("\\s+")));
        cmd.addAll(List.of("--reinstall", cap));
        try {
            Process p = new ProcessBuilder(cmd).inheritIO().start();
            if (!p.waitFor(120, TimeUnit.SECONDS) || p.exitValue() != 0) throw new IllegalStateException("gp failed: " + cmd);
        } catch (Exception e) {
            throw new IllegalStateException("reinstalling the lab CAP failed: " + e.getMessage(), e);
        }
    }

    private static String javaBin() {
        return System.getProperty("java.home") + "/bin/java";
    }
}
