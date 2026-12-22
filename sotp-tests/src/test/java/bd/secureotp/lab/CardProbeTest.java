package bd.secureotp.lab;

import static org.junit.jupiter.api.Assertions.*;

import javax.smartcardio.CommandAPDU;

import org.junit.jupiter.api.Test;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import bd.secureotp.probe.SotpProbeApplet;
import bd.secureotp.protocol.Hex;

/** The card probe applet and its report, on jCardSim (on a real card: CardProbe main with a reader). */
class CardProbeTest {
    @Test
    void probeReportsEveryNeededAlgorithmAndCorrectAnswers() {
        CardSimulator sim = new CardSimulator();
        byte[] aid = Hex.decode(CardProbe.PROBE_AID);
        byte[] params = Hex.concat(new byte[] {(byte) aid.length}, aid, new byte[] {0, 0});
        sim.installApplet(AIDUtil.create(CardProbe.PROBE_AID), SotpProbeApplet.class, params, (short) 0, (byte) params.length);
        sim.selectApplet(AIDUtil.create(CardProbe.PROBE_AID));
        String report = CardProbe.run(a -> sim.transmitCommand(new CommandAPDU(a)).getBytes(), "jCardSim (test)");
        assertTrue(report.contains("- SHA-384: correct"), report);
        assertTrue(report.contains("- AES-256: correct"), report);
        assertTrue(report.contains("No problem found"), report);
    }

    /** An NXP J3R180 has every algorithm but about 4 KB of RAM: the report must say so before anyone buys it. */
    @Test
    void probeRejectsACardWithTooLittleRam() {
        CardSimulator sim = new CardSimulator();
        byte[] aid = Hex.decode(CardProbe.PROBE_AID);
        byte[] params = Hex.concat(new byte[] {(byte) aid.length}, aid, new byte[] {0, 0});
        sim.installApplet(AIDUtil.create(CardProbe.PROBE_AID), SotpProbeApplet.class, params, (short) 0, (byte) params.length);
        sim.selectApplet(AIDUtil.create(CardProbe.PROBE_AID));
        String report = CardProbe.run(a -> {
            byte[] r = sim.transmitCommand(new CommandAPDU(a)).getBytes();
            if (a[1] == 0x01) System.arraycopy(Hex.decode("00000F96"), 0, r, 6, 4);        // 3,990 bytes clear-on-reset
            return r;
        }, "test card with 3,990 bytes of RAM");
        assertTrue(report.contains("3,990 bytes clear-on-reset"), report);
        assertTrue(report.contains("1 problem(s) above"), report);
    }
}
