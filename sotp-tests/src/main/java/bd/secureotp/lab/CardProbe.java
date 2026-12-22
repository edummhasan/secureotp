package bd.secureotp.lab;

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
 * SotpClassic384Probe.cap (ant probe-cap; java -jar gp.jar --install build/SotpClassic384Probe.cap).
 * <pre>
 *   java ... bd.secureotp.lab.CardProbe              the first PC/SC reader
 *   java ... bd.secureotp.lab.CardProbe Identiv      the reader whose name contains "Identiv"
 *   java ... bd.secureotp.lab.CardProbe jcardsim     the simulator (to see what a report looks like)
 * </pre>
 * It checks every algorithm the SecureOTP applet uses, checks SHA-384, AES-256 and P-384 answers against this computer, reads free
 * memory, and times the operations behind opening a code and behind setting up a bank (open issue #18). The report is
 * printed and written to card-report-*.md in the working directory.
 */
public final class CardProbe {
    public static final String PROBE_AID = "F0534F54389901";

    /** Must match SotpProbeApplet.algs() order. Needed = the SecureOTP applet cannot run without it. */
    static final String[][] ALGS = {
            {"SHA-384", "needed"}, {"AES-128 block cipher, ECB (also used with a 256-bit key)", "needed"}, {"AES-256 key", "needed"},
            {"AES-256 key in RAM", "needed"}, {"Secure random", "needed"}, {"P-384 private and public keys", "needed"},
            {"ECDH, plain X coordinate", "needed"}, {"ECDH, plain X and Y (Java Card 3.0.5: a public key from a private one)", "needed"},
            {"ECDSA with SHA-384", "needed"}};

    /**
     * The applet reserves 2,262 bytes of clear-on-reset RAM at install (counted from the source). The SHA-384, ECDSA and AES objects of a
     * J3R180 take about 460 more (public JCAlgTest results); the rest is a margin.
     */
    static final int RAM_NEEDED = 2_900;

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
        boolean simulator = name.startsWith("jCardSim");        // it reports no memory figures
        // Cards answer with two digits only: a 3.0.5 card and a 3.0.4 card both say 3.0.
        r.append(String.format("- Java Card version: %d.%d%s%n", ver >> 8, ver & 0xFF, ver < 0x0300 ? "  **(SecureOTP needs 3.0.5)**"
                : ver == 0x0300 ? " (SecureOTP needs 3.0.5; the card cannot say the third digit, so ask the maker)" : ""));
        if (ver < 0x0300) problems++;
        r.append(String.format("- Free persistent memory: %,d bytes (the SecureOTP CAP is about 18 KB on the card plus about 30 KB of records, bank list and buffers)%n", Hex.readU32(info, 2)));
        long ram = Hex.readU32(info, 6);
        boolean enoughRam = simulator || ram >= RAM_NEEDED;
        r.append(String.format("- Free transient memory: %,d bytes clear-on-reset, %,d bytes clear-on-deselect%s%n%n",
                ram, Hex.readU32(info, 10), enoughRam ? "" : String.format("  **(SecureOTP needs %,d clear-on-reset)**", RAM_NEEDED)));
        if (!enoughRam) problems++;

        byte[] algs = ok(card.transmit(apdu(0x02, 0, 0, null)), "ALGS");
        r.append("## Algorithms\n\n| Algorithm | Result | SecureOTP |\n|---|---|---|\n");
        for (int i = 0; i < ALGS.length; i++) {
            String res = algs[i] == 0 ? "yes" : algs[i] == 1 ? "**not supported**" : "**error**";
            if (algs[i] != 0 && ALGS[i][1].startsWith("needed")) problems++;
            r.append("| ").append(ALGS[i][0]).append(" | ").append(res).append(" | ").append(ALGS[i][1]).append(" |\n");
        }

        r.append("\n## Correctness\n\n");
        byte[] msg = "SecureOTP probe".getBytes(StandardCharsets.US_ASCII);
        if (algs[0] == 0) problems += check(r, "SHA-384", ok(card.transmit(apdu(0x03, 0, 0, msg)), "SHA384"), SotpCrypto.sha384(msg));
        if (algs[1] == 0 && algs[3] == 0) {
            byte[] key = SotpCrypto.random(32), block = SotpCrypto.random(16);
            problems += check(r, "AES-256", ok(card.transmit(apdu(0x04, 0, 0, Hex.concat(key, block))), "AES256"), aes(key, block));
        }

        boolean ec = algs[5] == 0 && algs[6] == 0 && algs[7] == 0, sign = algs[5] == 0 && algs[8] == 0;
        SotpCrypto.KeyPair own = SotpCrypto.KeyPair.generate(), peer = SotpCrypto.KeyPair.generate();
        if (ec) {
            problems += check(r, "P-384 public key and ECDH", card.transmit(apdu(0x06, 0, 0, Hex.concat(own.secret(), peer.pub()))),
                    Hex.concat(own.pub(), own.ecdh(peer.pub()), new byte[] {(byte) 0x90, 0}));
        }
        if (sign) {
            byte[] der = card.transmit(apdu(0x07, 0, 0, Hex.concat(own.secret(), msg)));
            boolean good = verifies(own.pub(), msg, der);
            r.append("- P-384 signature: ").append(good ? "correct" : "**WRONG** (card " + Hex.encode(der) + ")").append('\n');
            if (!good) problems++;
        }

        r.append("\n## Timing (issue #18)\n\nEach operation repeated on the card in one APDU; the APDU round trip is subtracted.\n\n");
        r.append("| Operation | ms per operation |\n|---|---|\n");
        double base = time(() -> card.transmit(apdu(0x05, 3, 0, null)), 5);
        String[] ops = {"SHA-384, 128 bytes", "AES-256, 128 bytes", "ECDH on P-384", "Public key from a private one, P-384", "ECDSA sign, P-384",
                "ECDSA verify, P-384"};
        int[] reps = {20, 20, 2, 2, 2, 2}, code = {0, 1, 2, 4, 5, 6};
        boolean[] can = {algs[0] == 0, algs[1] == 0 && algs[3] == 0, algs[5] == 0 && algs[6] == 0, algs[5] == 0 && algs[7] == 0, sign, ec && sign};
        double[] ms = new double[ops.length];
        for (int op = 0; op < ops.length; op++) {
            if (!can[op]) {
                r.append("| ").append(ops[op]).append(" | not supported |\n");
                continue;
            }
            final int o = code[op], n = reps[op];
            ms[op] = Math.max((time(() -> card.transmit(apdu(0x05, o, n, null)), 3) - base) / n, 0);
            r.append(String.format("| %s | %.1f |%n", ops[op], ms[op]));
        }
        // Rough: a code costs one ECDH, two key derivations (about 16 hash calls) and about 24 AES blocks; a setup one signature
        // check, two public keys, one ECDH and about 60 hash calls.
        double open = ms[2] + 16 * ms[0] + 3 * ms[1], setup = ms[5] + 2 * ms[3] + ms[2] + 60 * ms[0];
        r.append(String.format("%nRough estimates: opening a sealed code %.0f ms of card time (target under 1,000 ms); the key agreement when a bank is "
                + "set up, once per bank, %.0f ms (target under 3,000 ms). CardBenchmark measures both on the real applet.%n", open, setup));
        if (open > 1000 || setup > 3000) problems++;

        r.append("\n## Verdict\n\n").append(problems == 0
                ? "No problem found: load SecureOtpClassic384Lab.cap and run CardBenchmark and the journeys (-Dsotp.card=pcsc).\n"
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

    private static int check(StringBuilder r, String what, byte[] card, byte[] expected) {
        boolean good = java.util.Arrays.equals(card, expected);
        r.append("- ").append(what).append(": ").append(good ? "correct" : "**WRONG** (card " + Hex.encode(card) + ")").append('\n');
        return good ? 0 : 1;
    }

    /** A DER signature and status word from the card, checked with this computer's own ECDSA. */
    private static boolean verifies(byte[] pub, byte[] message, byte[] response) {
        try {
            byte[] der = ok(response, "SIGN");
            var params = java.security.AlgorithmParameters.getInstance("EC");
            params.init(new java.security.spec.ECGenParameterSpec("secp384r1"));
            var point = new java.security.spec.ECPoint(new java.math.BigInteger(1, Hex.slice(pub, 1, 49)), new java.math.BigInteger(1, Hex.slice(pub, 49, 97)));
            var key = java.security.KeyFactory.getInstance("EC").generatePublic(new java.security.spec.ECPublicKeySpec(point,
                    params.getParameterSpec(java.security.spec.ECParameterSpec.class)));
            var v = java.security.Signature.getInstance("SHA384withECDSA");
            v.initVerify(key);
            v.update(message);
            return v.verify(der);
        } catch (java.security.GeneralSecurityException | IllegalStateException e) {
            return false;
        }
    }

    private static byte[] aes(byte[] key, byte[] block) {
        try {
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"));
            return c.doFinal(block);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
