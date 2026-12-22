/*
 * ETSI TS 102 241 (uicc.toolkit) shell for a real SIM. Maven compiles it against the uicc.toolkit API subset in
 * sotp-uicc-sim, and the tests run it in the toolkit simulator (UiccSimulator, -Dsotp.card=uicc). build.xml (target
 * "cap") builds it into the CAP file against the official toolkit export files from ETSI or the SIM vendor. The
 * simulator follows TS 102 241, but check every call on the target card before the first field load.
 *
 * It turns toolkit events into the applet's events and plays the queued proactive commands with ProactiveHandler.
 * The logic, the crypto and the proactive command bytes are the ones tested in jCardSim.
 */
package bd.secureotp.applet;

import javacard.framework.AID;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.toolkit.EnvelopeHandler;
import uicc.toolkit.EnvelopeHandlerSystem;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveHandlerSystem;
import uicc.toolkit.ProactiveResponseHandler;
import uicc.toolkit.ProactiveResponseHandlerSystem;
import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;

public final class SecureOtpToolkitApplet extends SecureOtpApplet implements ToolkitInterface, ToolkitConstants {
    static final byte[] MENU_TITLE = {'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P'};
    private static final short TICK_SECONDS = 60;

    private final byte[] buf = javacard.framework.JCSystem.makeTransientByteArray((short) 300,
            javacard.framework.JCSystem.CLEAR_ON_RESET);
    private byte timerId;
    private boolean timerRunning;

    private SecureOtpToolkitApplet() {
        super();
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        SecureOtpToolkitApplet a = new SecureOtpToolkitApplet();
        a.register(bArray, (short) (bOffset + 1), bArray[bOffset]);
        ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
        reg.setEvent(EVENT_FORMATTED_SMS_PP_ENV);           // SMS-PP for our TAR, after the card OS checked SPI/KIc/KID
        reg.initMenuEntry(MENU_TITLE, (short) 0, (short) MENU_TITLE.length, (byte) 0, false, (byte) 0, (short) 0);
        a.timerId = reg.allocateTimer();
    }

    public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
        return (clientAID == null) ? (Shareable) this : null;
    }

    public void processToolkit(short event) {
        if (event == EVENT_FORMATTED_SMS_PP_ENV) {
            EnvelopeHandler env = EnvelopeHandlerSystem.getTheHandler();
            short len = env.getSecuredDataLength();
            short off = env.getSecuredDataOffset();
            // TS 102 241: the offset is "in the first SMS TPDU TLV", i.e. relative to its value (copyValue). The card
            // OS has already joined a concatenated SMS-PP (up to 3 parts).
            byte[] m = messageBuffer();
            if (len <= (short) m.length && env.findTLV(TAG_SMS_TPDU, (byte) 1) != TLV_NOT_FOUND) {
                env.copyValue(off, m, (short) 0, len);
                onSecuredData(len);
            }
        } else if (event == EVENT_MENU_SELECTION) {
            onMenu();
        } else if (event == EVENT_TIMER_EXPIRATION) {
            timerRunning = false;
            onTimer(TICK_SECONDS);
        }
        playProactiveCommands();
        manageTimer();
    }

    /** Sends every queued command with ProactiveHandler and feeds each answer back as a TERMINAL RESPONSE. */
    private void playProactiveCommands() {
        while (ui.hasCommand()) {
            short n = fetchCommand(buf, (short) 0);
            // D0 [81] L | 81 03 num type qual | 82 02 81 dest | other TLVs
            short p = (short) ((buf[1] & 0xFF) == 0x81 ? 3 : 2);
            byte type = buf[(short) (p + 3)];
            byte qual = buf[(short) (p + 4)];
            byte dest = buf[(short) (p + 8)];
            p = (short) (p + 9);
            ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
            ph.init(type, qual, dest);
            while (p < n) {
                byte tag = buf[p];
                short l = (short) (buf[(short) (p + 1)] & 0xFF);
                short v = (short) (p + 2);
                if (l == 0x81) { l = (short) (buf[v] & 0xFF); v++; }
                ph.appendTLV(tag, buf, v, l);
                p = (short) (v + l);
            }
            byte result = ph.send();
            // Rebuild the parts of a TERMINAL RESPONSE the applet reads: result, text, item.
            short q = 0;
            buf[q++] = (byte) 0x83; buf[q++] = 1; buf[q++] = result;
            if (result == 0 && type == Ui.CMD_GET_INPUT) {
                ProactiveResponseHandler r = ProactiveResponseHandlerSystem.getTheHandler();
                short tl = r.getTextStringLength();
                buf[q++] = (byte) 0x8D; buf[q++] = (byte) (tl + 1); buf[q++] = r.getTextStringCodingScheme();
                r.copyTextString(buf, q);
                q += tl;
            } else if (result == 0 && type == Ui.CMD_SELECT_ITEM) {
                ProactiveResponseHandler r = ProactiveResponseHandlerSystem.getTheHandler();
                buf[q++] = (byte) 0x90; buf[q++] = 1; buf[q++] = r.getItemIdentifier();
            }
            onTerminalResponse(buf, (short) 0, q);
            Util.arrayFillNonAtomic(buf, (short) 0, (short) buf.length, (byte) 0);
        }
    }

    /** Keeps a 60-second timer running while codes are held, so they are wiped on time. */
    private void manageTimer() {
        if (timerRunning || !holdsCodes()) return;
        ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
        ph.init(PRO_CMD_TIMER_MANAGEMENT, (byte) 0x00, DEV_ID_TERMINAL);    // qualifier 00: start
        ph.appendTLV(TAG_TIMER_IDENTIFIER, timerId);
        buf[0] = 0x00; buf[1] = 0x10; buf[2] = 0x00;                         // 00:01:00, swapped BCD
        ph.appendTLV(TAG_TIMER_VALUE, buf, (short) 0, (short) 3);
        if (ph.send() == 0) {
            ToolkitRegistrySystem.getEntry().setEvent(EVENT_TIMER_EXPIRATION);
            timerRunning = true;
        }
    }
}
