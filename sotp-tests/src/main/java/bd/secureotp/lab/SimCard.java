package bd.secureotp.lab;

import javax.smartcardio.CommandAPDU;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import bd.secureotp.applet.SecureOtpApplet;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Tpdu;
import bd.secureotp.smppsim.ApduChannel;
import javacard.framework.AID;

/**
 * A test SIM: the real SecureOTP applet in jCardSim, personalised like a SIM vendor would (sim_id, the platform's
 * root key, the signed catalog, the short code, the SIM's pre-shared key). Each card gets its own random card secret at install.
 */
public final class SimCard implements ApduChannel {
    public static final String AID_HEX = "F0534F545001";
    private final CardSimulator sim = new CardSimulator();

    public SimCard(byte[] simId, byte[] simPsk, byte[] rootPub, byte[] catalog, byte[] catalogSig, String shortCode) {
        AID aid = AIDUtil.create(AID_HEX);
        byte[] a = Hex.decode(AID_HEX);
        byte[] params = Hex.concat(new byte[] {(byte) a.length}, a, new byte[] {0, 0});
        sim.installApplet(aid, SecureOtpApplet.class, params, (short) 0, (byte) params.length);
        sim.selectApplet(aid);
        put(1, 0, simId);
        put(2, 0, rootPub);
        put(3, 0, Tpdu.encodeAddress(shortCode));
        put(7, 0, simPsk);                       // hybrid 2.1: the SIM's AES-256 pre-shared key from the platform HSM
        for (int i = 0, chunk = 0; i < catalog.length; i += 200, chunk++) {
            put(5, chunk, Hex.slice(catalog, i, Math.min(catalog.length, i + 200)));
        }
        put(6, 0, catalogSig);
    }

    private void put(int p1, int p2, byte[] data) {
        byte[] r = transmit(Hex.concat(new byte[] {(byte) 0x80, 0x20, (byte) p1, (byte) p2, (byte) data.length}, data));
        if (r[r.length - 2] != (byte) 0x90) throw new IllegalStateException("personalisation step " + p1 + " failed");
    }

    @Override
    public synchronized byte[] transmit(byte[] apdu) {
        return sim.transmitCommand(new CommandAPDU(apdu)).getBytes();
    }

    /** Lab state of a slot: {status, counter, pinTries, pinSet, codesHeld, keepMinutes}. Never a secret. */
    public synchronized long[] state(int slot) {
        byte[] r = transmit(new byte[] {(byte) 0x80, 0x30, (byte) slot, 0, 0});
        return new long[] {r[0], Hex.readU32(r, 1), r[5], r[6], r[7], r[8]};
    }
}
