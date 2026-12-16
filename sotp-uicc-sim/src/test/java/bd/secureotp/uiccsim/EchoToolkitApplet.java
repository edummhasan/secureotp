package bd.secureotp.uiccsim;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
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

/** A minimal toolkit applet written only against uicc.toolkit, to test the simulator itself. */
public final class EchoToolkitApplet extends Applet implements ToolkitInterface, ToolkitConstants {
    private static final byte[] MENU = {'E', 'c', 'h', 'o'};
    private final byte[] buf = JCSystem.makeTransientByteArray((short) 400, JCSystem.CLEAR_ON_RESET);
    private byte timer;

    public static void install(byte[] b, short off, byte len) {
        EchoToolkitApplet a = new EchoToolkitApplet();
        a.register(b, (short) (off + 1), b[off]);
        ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
        reg.setEvent(EVENT_FORMATTED_SMS_PP_ENV);
        reg.initMenuEntry(MENU, (short) 0, (short) MENU.length, (byte) 0, false, (byte) 0, (short) 0);
        a.timer = reg.allocateTimer();
    }

    @Override public void process(APDU apdu) {
        if (selectingApplet()) return;
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }

    @Override public Shareable getShareableInterfaceObject(AID client, byte p) {
        return client == null ? this : null;
    }

    @Override public void processToolkit(short event) {
        if (event == EVENT_FORMATTED_SMS_PP_ENV) {
            EnvelopeHandler env = EnvelopeHandlerSystem.getTheHandler();
            short len = env.getSecuredDataLength();
            env.findTLV(TAG_SMS_TPDU, (byte) 1);
            env.copyValue(env.getSecuredDataOffset(), buf, (short) 1, len);
            if (len > 200) len = 200;                      // DISPLAY TEXT must fit one proactive command
            buf[0] = 0x04;
            display((short) (len + 1));
        } else if (event == EVENT_MENU_SELECTION) {
            ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
            ph.init(PRO_CMD_SELECT_ITEM, (byte) 0, DEV_ID_TERMINAL);
            buf[0] = 1; buf[1] = 'A';
            ph.appendTLV((byte) (TAG_ITEM | TAG_SET_CR), buf, (short) 0, (short) 2);
            buf[0] = 2; buf[1] = 'B';
            ph.appendTLV((byte) (TAG_ITEM | TAG_SET_CR), buf, (short) 0, (short) 2);
            if (ph.send() != RES_CMD_PERF) return;
            byte item = ProactiveResponseHandlerSystem.getTheHandler().getItemIdentifier();

            ph.init(PRO_CMD_GET_INPUT, (byte) 0, DEV_ID_TERMINAL);
            buf[0] = 0x04; buf[1] = '?';
            ph.appendTLV((byte) (TAG_TEXT_STRING | TAG_SET_CR), buf, (short) 0, (short) 2);
            buf[0] = 1; buf[1] = 8;
            ph.appendTLV((byte) (TAG_RESPONSE_LENGTH | TAG_SET_CR), buf, (short) 0, (short) 2);
            if (ph.send() != RES_CMD_PERF) return;
            ProactiveResponseHandler r = ProactiveResponseHandlerSystem.getTheHandler();
            short n = r.getTextStringLength();
            buf[0] = r.getTextStringCodingScheme();
            buf[1] = (byte) ('A' + item - 1);
            buf[2] = ':';
            r.copyTextString(buf, (short) 3);
            display((short) (n + 3));

            ph.init(PRO_CMD_TIMER_MANAGEMENT, (byte) 0, DEV_ID_TERMINAL);
            ph.appendTLV((byte) (TAG_TIMER_IDENTIFIER | TAG_SET_CR), timer);
            buf[0] = 0; buf[1] = 0x10; buf[2] = 0;
            ph.appendTLV((byte) (TAG_TIMER_VALUE | TAG_SET_CR), buf, (short) 0, (short) 3);
            if (ph.send() == RES_CMD_PERF) ToolkitRegistrySystem.getEntry().setEvent(EVENT_TIMER_EXPIRATION);
        } else if (event == EVENT_TIMER_EXPIRATION) {
            buf[0] = 0x04; buf[1] = 't'; buf[2] = 'i'; buf[3] = 'c'; buf[4] = 'k';
            display((short) 5);
        }
    }

    private void display(short len) {
        ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
        ph.init(PRO_CMD_DISPLAY_TEXT, (byte) 0x81, DEV_ID_DISPLAY);
        ph.appendTLV((byte) (TAG_TEXT_STRING | TAG_SET_CR), buf, (short) 0, len);
        ph.send();
    }
}
