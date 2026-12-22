package bd.secureotp.applet;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.smartcardio.CommandAPDU;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Ota;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.protocol.Tpdu;
import bd.secureotp.smppsim.Handset;
import bd.secureotp.smppsim.ScriptedUser;
import javacard.framework.AID;

/**
 * One SIM with the SecureOTP applet in jCardSim, in a virtual handset. MO messages the card sends are collected
 * (reassembled from concatenated SMS) instead of going to a network.
 */
public class LabCard {
    public static final String AID_HEX = "F0534F543801";
    public static final String SHORT_CODE = "16999";

    public final CardSimulator sim = new CardSimulator();
    public final ScriptedUser user = new ScriptedUser(Boolean.getBoolean("sotp.echo"));
    public final Handset handset;
    public final byte[] simId;
    private final List<byte[]> mo = new ArrayList<>();
    private final Map<Integer, byte[][]> parts = new HashMap<>();
    private long otaCounter = 1;

    /** The platform's signing key in these tests. */
    static final SotpCrypto.KeyPair PLATFORM = SotpCrypto.KeyPair.generate();

    /** Installs and personalises a card, with nothing secret on it but what it makes itself. */
    public LabCard(String msisdn, byte[] simId, List<Sop.CatalogEntry> catalog) {
        this.simId = simId;
        AID aid = AIDUtil.create(AID_HEX);
        // GlobalPlatform-style install parameters: AID length || AID || control info (none) || applet data (none)
        byte[] aidBytes = Hex.decode(AID_HEX);
        byte[] params = Hex.concat(new byte[] {(byte) aidBytes.length}, aidBytes, new byte[] {0, 0});
        sim.installApplet(aid, SecureOtpApplet.class, params, (short) 0, (byte) params.length);
        sim.selectApplet(aid);
        put(1, simId);
        put(3, Tpdu.encodeAddress(SHORT_CODE));
        put(2, PLATFORM.pub());
        byte[] cat = Sop.encodeCatalog(catalog);
        for (int i = 0, chunk = 0; i < cat.length; i += 200, chunk++) {
            put(5, chunk, Hex.slice(cat, i, Math.min(cat.length, i + 200)));
        }
        put(6, catalogSignature(cat));
        handset = new Handset(msisdn, this::transmit, user);
        handset.connect(this::onMo);
    }

    byte[] catalogSignature(byte[] cat) {
        return PLATFORM.sign(Sop.catalogSigningMessage(cat));
    }

    public byte[] transmit(byte[] apdu) {
        return sim.transmitCommand(new CommandAPDU(apdu)).getBytes();
    }

    private void put(int p1, byte[] data) {
        put(p1, 0, data);
    }

    private void put(int p1, int p2, byte[] data) {
        byte[] r = transmit(Hex.concat(new byte[] {(byte) 0x80, 0x20, (byte) p1, (byte) p2, (byte) data.length}, data));
        int sw = ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
        if (sw != 0x9000) throw new IllegalStateException(String.format("personalise %d failed: %04X", p1, sw));
    }

    /** What the OTA platform and the network do with one SOP message: command packet, SMS-DELIVER, to the phone. */
    public void deliver(byte[] sopMessage) {
        deliver(Tpdu.commandPacketSegments(Ota.commandPacket(Ota.SECUREOTP_TAR, otaCounter++, sopMessage)));
    }

    /** The network may deliver the SMS of one message in any order. */
    void deliverReversed(byte[] sopMessage) {
        List<Tpdu.Segment> segments = new ArrayList<>(Tpdu.commandPacketSegments(Ota.commandPacket(Ota.SECUREOTP_TAR, otaCounter++, sopMessage)));
        java.util.Collections.reverse(segments);
        deliver(segments);
    }

    private void deliver(List<Tpdu.Segment> segments) {
        for (Tpdu.Segment s : segments) {
            handset.receiveSms(Tpdu.deliver(SHORT_CODE, s, Tpdu.PID_USIM_DATA_DOWNLOAD, Tpdu.DCS_8BIT_CLASS2));
        }
    }

    private void onMo(byte[] submitTpdu) {
        Tpdu.Submit s = Tpdu.parseSubmit(submitTpdu);
        if (!SHORT_CODE.equals(s.destination())) throw new IllegalStateException("MO to " + s.destination());
        int[] c = s.concat();
        if (c == null) {
            mo.add(s.payload());
            return;
        }
        byte[][] p = parts.computeIfAbsent(c[0], k -> new byte[c[1]][]);
        p[c[2] - 1] = s.payload();
        for (byte[] x : p) if (x == null) return;
        parts.remove(c[0]);
        mo.add(Hex.concat(p));
    }

    /** MO SOP messages sent since the last call. */
    public List<byte[]> takeMo() {
        List<byte[]> out = new ArrayList<>(mo);
        mo.clear();
        return out;
    }

    /** status, counter, PIN tries left, PIN set, codes held, keep minutes. */
    public record State(int status, long counter, int pinTries, boolean pinSet, int codesHeld, int keepMinutes) {}

    public State state(int slot) {
        byte[] r = transmit(new byte[] {(byte) 0x80, 0x30, (byte) slot, 0, 0});
        return new State(r[0], Hex.readU32(r, 1), r[5], r[6] == 1, r[7], r[8]);
    }
}
