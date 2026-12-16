package bd.secureotp.lab;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.function.Supplier;

import javax.smartcardio.CommandAPDU;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import bd.secureotp.probe.SotpProbeApplet;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.smppsim.ApduChannel;
import bd.secureotp.smppsim.PcscChannel;

/**
 * Card compatibility report: run it against a card you are thinking of buying in bulk, after loading
 * SotpProbe.cap (ant probe-cap; java -jar gp.jar --install build/SotpProbe.cap).
 * <pre>
 *   java ... bd.secureotp.lab.CardProbe              the first PC/SC reader
 *   java ... bd.secureotp.lab.CardProbe Identiv      the reader whose name contains "Identiv"
 *   java ... bd.secureotp.lab.CardProbe jcardsim     the simulator (to see what a report looks like)
 * </pre>
 * It checks every algorithm the SecureOTP applet uses, checks P-256 key agreement against BouncyCastle (open
 * issue #19), reads free memory, and times the operations behind opening a code (open issue #18). The report is
 * printed and written to card-report-*.md in the working directory.
 */
public final class CardProbe {
    public static final String PROBE_AID = "F0534F54509901";

    /** Must match SotpProbeApplet.algs() order. Needed = the SecureOTP applet cannot run without it. */
    static final String[][] ALGS = {
            {"SHA-256", "needed"}, {"SHA-384", "needed (hybrid 2.1)"}, {"SHA-512", "optional"},
            {"AES-128 ECB (also used for AES-256 with a 256-bit key)", "needed"}, {"AES-256 key", "needed (hybrid 2.1)"},
            {"AES-256 transient key", "needed"}, {"EC P-256 private key", "needed"}, {"EC P-256 key pair generation", "needed"},
            {"ECDH plain (X only)", "needed"}, {"ECDH plain XY (issue #19)", "needed, or store 2 public keys per slot"},
            {"ECDSA with SHA-256", "needed"}, {"Secure random", "needed"}, {"HMAC-SHA-256 (native)", "optional (applet builds HMAC itself)"},
            {"EC private key, transient (deselect)", "optional, spares EEPROM writes"}, {"AES-CMAC-128", "optional"}};

    public static void main(String[] args) throws Exception {
        String target = args.length > 0 ? args[0] : null;
        ApduChannel card;
        String name;
        if ("jcardsim".equals(target)) {
            CardSimulator sim = new CardSimulator();
            byte[] aid = Hex.decode(PROBE_AID);
            byte[] params = Hex.concat(new byte[] {(byte) aid.length}, aid, new byte[] {0, 0});
            sim.installApplet(AIDUtil.create(PROBE_AID), SotpProbeApplet.class, params, (short) 0, (byte) params.length);
            sim.selectApplet(AIDUtil.create(PROBE_AID));
            card = a -> sim.transmitCommand(new CommandAPDU(a)).getBytes();
            name = "jCardSim (simulator: timings mean nothing)";
        } else {
            PcscChannel pc = new PcscChannel(target, Hex.decode(PROBE_AID));
            card = pc;
            name = "PC/SC reader " + (target == null ? "(first)" : "matching '" + target + "'") + ", ATR " + pc.atr();
        }
        String report = run(card, name);
        System.out.println(report);
        Path out = Path.of("card-report-" + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + ".md");
        Files.writeString(out, report, StandardCharsets.UTF_8);
        System.out.println("written to " + out.toAbsolutePath());
    }

    public static String run(ApduChannel card, String name) {
        StringBuilder r = new StringBuilder("# SecureOTP card compatibility report\n\n");
        r.append("Card: ").append(name).append("  \nDate: ").append(LocalDateTime.now().withNano(0)).append("\n\n");
        int problems = 0;

        byte[] info = ok(card.transmit(apdu(0x01, 0, 0, null)), "INFO");
        int ver = Hex.readU16(info, 0);
        r.append("## Platform\n\n");
        boolean simulator = name.startsWith("jCardSim");
        r.append(String.format("- Java Card version: %d.%d%s%n", ver >> 8, ver & 0xFF,
                ver >= 0x0305 || simulator ? "" : "  **(SecureOTP needs 3.0.5)**"));
        if (ver < 0x0305 && !simulator) problems++;
        r.append(String.format("- Free persistent memory: %,d bytes (the SecureOTP CAP is about 48 KB plus about 12 KB of data)%n", Hex.readU32(info, 2)));
        r.append(String.format("- Free transient memory: %,d bytes clear-on-reset, %,d bytes clear-on-deselect (the applet needs about 2.5 KB)%n%n",
                Hex.readU32(info, 6), Hex.readU32(info, 10)));

        byte[] algs = ok(card.transmit(apdu(0x02, 0, 0, null)), "ALGS");
        r.append("## Algorithms\n\n| Algorithm | Result | SecureOTP |\n|---|---|---|\n");
        for (int i = 0; i < ALGS.length; i++) {
            String res = algs[i] == 0 ? "yes" : algs[i] == 1 ? "**not supported**" : "**error**";
            if (algs[i] != 0 && ALGS[i][1].startsWith("needed")) problems++;
            r.append("| ").append(ALGS[i][0]).append(" | ").append(res).append(" | ").append(ALGS[i][1]).append(" |\n");
        }

        r.append("\n## Correctness against BouncyCastle (issue #19)\n\n");
        for (int xy = 1; xy >= 0; xy--) {
            String what = xy == 1 ? "ECDH plain XY" : "ECDH plain (X)";
            if (algs[xy == 1 ? 9 : 8] != 0) {
                r.append("- ").append(what).append(": skipped (not supported)\n");
                continue;
            }
            SotpCrypto.KeyPair host = SotpCrypto.KeyPair.generate();
            byte[] resp = ok(card.transmit(apdu(0x03, xy, 0, host.pub())), "ECDH");
            byte[] cardPub = Hex.slice(resp, 0, 65);
            byte[] secret = Hex.slice(resp, 65, resp.length);
            org.bouncycastle.math.ec.ECPoint s = SotpCrypto.decodePoint(cardPub).multiply(host.d()).normalize();
            byte[] expected = xy == 1 ? s.getEncoded(false) : SotpCrypto.ecdh(host.d(), cardPub);
            boolean match = java.util.Arrays.equals(secret, expected)
                    || xy == 1 && secret.length == 64 && java.util.Arrays.equals(secret, Hex.slice(expected, 1, 65));
            if (!match) problems++;
            r.append("- ").append(what).append(": ").append(match ? "correct" : "**WRONG** (card " + Hex.encode(secret) + ")")
                    .append(xy == 1 && match ? " (" + secret.length + "-byte output)" : "").append('\n');
        }
        if (algs[10] == 0) {
            byte[] msg = "SecureOTP probe".getBytes(StandardCharsets.US_ASCII);
            byte[] resp = ok(card.transmit(apdu(0x04, 0, 0, msg)), "SIGN");
            boolean good = SotpCrypto.verify(Hex.slice(resp, 0, 65), msg, derToRaw(Hex.slice(resp, 65, resp.length)));
            if (!good) problems++;
            r.append("- ECDSA-SHA256 signature: ").append(good ? "verifies" : "**does not verify**").append('\n');
        }

        r.append("\n## Timing (issue #18)\n\nEach operation repeated on the card in one APDU; the APDU round trip is subtracted.\n\n");
        r.append("| Operation | ms per operation |\n|---|---|\n");
        double base = time(() -> card.transmit(apdu(0x05, 3, 0, null)), 5);
        String[] ops = {"ECDH plain XY", "ECDH plain (X)", "ECDSA sign", "SHA-256, 128 bytes", "AES-256, 128 bytes", "P-256 key pair"};
        int[] reps = {5, 5, 5, 20, 20, 3};
        int[] need = {9, 8, 10, 0, 3, 7};
        double[] msOf = new double[ops.length];
        for (int op = 0; op < ops.length; op++) {
            if (algs[need[op]] != 0) {
                r.append("| ").append(ops[op]).append(" | not supported |\n");
                continue;
            }
            final int o = op, n = reps[op];
            double ms = (time(() -> card.transmit(apdu(0x05, o, n, null)), 3) - base) / n;
            msOf[op] = Math.max(ms, 0);
            r.append(String.format("| %s | %.1f |%n", ops[op], Math.max(ms, 0)));
        }
        if (algs[9] == 0) {
            // Rough: opening a sealed code costs about 2 P-256 point multiplications (slot key, box ECDH) plus a few
            // hash and AES blocks. CardBenchmark measures the real applet.
            double estimate = 2 * msOf[0] + 6 * msOf[3] + 2 * msOf[4];
            r.append(String.format("%nRough estimate for opening a sealed code: %.0f ms of card time (target under 1,000 ms). "
                    + "CardBenchmark measures it on the real SecureOTP applet.%n", estimate));
            if (estimate > 1000) problems++;
        }

        r.append("\n## Verdict\n\n").append(problems == 0
                ? "No problem found: load SecureOtpLab.cap and run CardBenchmark and the journeys (-Dsotp.card=pcsc).\n"
                : problems + " problem(s) above. Ask the vendor before buying this card in quantity.\n");
        return r.toString();
    }

    private static byte[] apdu(int ins, int p1, int p2, byte[] data) {
        if (data == null) return new byte[] {(byte) 0x80, (byte) ins, (byte) p1, (byte) p2, 0};
        return Hex.concat(new byte[] {(byte) 0x80, (byte) ins, (byte) p1, (byte) p2, (byte) data.length}, data);
    }

    private static byte[] ok(byte[] r, String what) {
        int sw = ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
        if (sw != 0x9000) throw new IllegalStateException(String.format("%s failed: %04X", what, sw));
        return Hex.slice(r, 0, r.length - 2);
    }

    /** Median wall time in ms of the call. */
    private static double time(Supplier<byte[]> call, int runs) {
        double[] t = new double[runs];
        for (int i = 0; i < runs; i++) {
            long t0 = System.nanoTime();
            ok(call.get(), "LOOP");
            t[i] = (System.nanoTime() - t0) / 1e6;
        }
        java.util.Arrays.sort(t);
        return t[runs / 2];
    }

    /** DER ECDSA signature to raw r||s. */
    static byte[] derToRaw(byte[] der) {
        int p = 2;
        if ((der[1] & 0x80) != 0) p += der[1] & 0x7F;
        int rl = der[p + 1];
        BigInteger rr = new BigInteger(1, Hex.slice(der, p + 2, p + 2 + rl));
        p = p + 2 + rl;
        int sl = der[p + 1];
        BigInteger ss = new BigInteger(1, Hex.slice(der, p + 2, p + 2 + sl));
        return Hex.concat(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, rr),
                org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, ss));
    }
}
