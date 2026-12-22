package bd.secureotp.lab;

import javax.smartcardio.CommandAPDU;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import bd.secureotp.applet.SecureOtpApplet;
import bd.secureotp.applet.SecureOtpToolkitApplet;
import bd.secureotp.uiccsim.UiccSimulator;
import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;
import bd.secureotp.protocol.Tpdu;
import bd.secureotp.smppsim.ApduChannel;
import javacard.framework.AID;

/**
 * A test SIM: the real SecureOTP applet, personalised like a SIM vendor would (sim_id, the short code, the SIM's
 * AES-256 key, the bank catalog). The personalisation system checks the platform's ML-DSA-65 signature on the catalog and
 * hands it to the SIM under a tag made with the SIM's own key, so the SIM needs no signature check of its own. By default the applet runs in jCardSim, with its own
 * random card secret; give a {@link bd.secureotp.smppsim.PcscChannel} instead to use a real card in a USB reader
 * (the lab CAP freshly installed, see docs/LAB_SETUP.md).
 */
public final class SimCard implements ApduChannel {
    public static final String AID_HEX = "F0534F545001";
    /** The SIM Toolkit applet's AID and TAR, as in build.xml (ant cap) and the OTA command packets. */
    public static final String TOOLKIT_AID_HEX = "F0534F545002", TAR_HEX = "534F54";
    private final ApduChannel card;

    /** The applet in jCardSim. */
    public SimCard(byte[] simId, byte[] simPsk, byte[] rootPub, byte[] catalog, byte[] catalogSig, String shortCode) {
        this(jcardsim(), simId, simPsk, rootPub, catalog, catalogSig, shortCode);
    }

    /** The applet on any card: jCardSim, or a real card over PC/SC with the lab CAP installed and selected. */
    public SimCard(ApduChannel card, byte[] simId, byte[] simPsk, byte[] rootPub, byte[] catalog, byte[] catalogSig, String shortCode) {
        this.card = card;
        if (!SotpCrypto.verify(rootPub, Sop.catalogSigningMessage(catalog), catalogSig)) {
            throw new SecurityException("the bank catalog is not signed by the platform's root key");
        }
        put(1, 0, simId);
        put(3, 0, Tpdu.encodeAddress(shortCode));
        put(7, 0, simPsk);
        for (int i = 0, chunk = 0; i < catalog.length; i += 200, chunk++) {
            put(5, chunk, Hex.slice(catalog, i, Math.min(catalog.length, i + 200)));
        }
        put(6, 0, SotpCrypto.catalogMac(simPsk, catalog));     // the SIM checks it with its own key, then locks
    }

    /** A fresh jCardSim card with the applet installed and selected. */
    public static ApduChannel jcardsim() {
        CardSimulator sim = new CardSimulator();
        AID aid = AIDUtil.create(AID_HEX);
        byte[] a = Hex.decode(AID_HEX);
        byte[] params = Hex.concat(new byte[] {(byte) a.length}, a, new byte[] {0, 0});
        sim.installApplet(aid, SecureOtpApplet.class, params, (short) 0, (byte) params.length);
        sim.selectApplet(aid);
        return apdu -> sim.transmitCommand(new CommandAPDU(apdu)).getBytes();
    }

    /**
     * A fresh simulated UICC with the SIM Toolkit applet (the toolkit shell around the same applet logic): the phone
     * talks to it only through ENVELOPE, FETCH and TERMINAL RESPONSE, and the applet answers through uicc.toolkit,
     * as on a real SIM. The lab personalisation APDUs still go to the applet's process().
     */
    public static ApduChannel uicc() {
        UiccSimulator u = new UiccSimulator();
        AID aid = u.install(TOOLKIT_AID_HEX, SecureOtpToolkitApplet.class, TAR_HEX);
        u.select(aid);
        return u::transmit;
    }

    private void put(int p1, int p2, byte[] data) {
        byte[] r = transmit(Hex.concat(new byte[] {(byte) 0x80, 0x20, (byte) p1, (byte) p2, (byte) data.length}, data));
        if (r[r.length - 2] != (byte) 0x90) {
            throw new IllegalStateException(String.format("personalisation step %d failed: %02X%02X%s", p1, r[r.length - 2], r[r.length - 1],
                    r[r.length - 2] == 0x69 && r[r.length - 1] == (byte) 0x86 ? " (card already personalised: reinstall the lab CAP)" : ""));
        }
    }

    @Override
    public synchronized byte[] transmit(byte[] apdu) {
        return card.transmit(apdu);
    }

    /** Lab state of a slot: {status, counter, pinTries, pinSet, codesHeld, keepMinutes}. Never a secret. */
    public synchronized long[] state(int slot) {
        byte[] r = transmit(new byte[] {(byte) 0x80, 0x30, (byte) slot, 0, 0});
        return new long[] {r[0], Hex.readU32(r, 1), r[5], r[6], r[7], r[8]};
    }
}
