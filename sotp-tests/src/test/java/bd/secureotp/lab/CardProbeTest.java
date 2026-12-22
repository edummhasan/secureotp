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
        assertTrue(report.contains("- P-384 public key and ECDH: correct"), report);
        assertTrue(report.contains("- P-384 signature: correct"), report);
        assertTrue(report.contains("No problem found"), report);
    }
}
