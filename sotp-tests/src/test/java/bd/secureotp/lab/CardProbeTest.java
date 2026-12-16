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
    void probeReportsEveryNeededAlgorithmAndCorrectP256() {
        CardSimulator sim = new CardSimulator();
        byte[] aid = Hex.decode(CardProbe.PROBE_AID);
        byte[] params = Hex.concat(new byte[] {(byte) aid.length}, aid, new byte[] {0, 0});
        sim.installApplet(AIDUtil.create(CardProbe.PROBE_AID), SotpProbeApplet.class, params, (short) 0, (byte) params.length);
        sim.selectApplet(AIDUtil.create(CardProbe.PROBE_AID));
        String report = CardProbe.run(a -> sim.transmitCommand(new CommandAPDU(a)).getBytes(), "jCardSim (test)");
        assertTrue(report.contains("- ECDH plain XY: correct"), report);
        assertTrue(report.contains("- ECDH plain (X): correct"), report);
        assertTrue(report.contains("- ECDSA-SHA256 signature: verifies"), report);
        assertTrue(report.contains("No problem found"), report);
    }

    @Test
    void derSignatureConvertsToRaw() {
        byte[] der = Hex.decode("3006020101020102");
        assertEquals(64, CardProbe.derToRaw(der).length);
        assertEquals(1, CardProbe.derToRaw(der)[31]);
        assertEquals(2, CardProbe.derToRaw(der)[63]);
    }
}
