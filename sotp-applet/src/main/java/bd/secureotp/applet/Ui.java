/*
 * SecureOTP SIM applet: proactive command outbox and screen text builder.
 *
 * The applet's logic never waits for the customer. It queues ETSI TS 102 223 proactive commands (DISPLAY TEXT,
 * GET INPUT, SELECT ITEM, SEND SHORT MESSAGE) here, in their real BER-TLV encoding, and gets the answers back as
 * TERMINAL RESPONSE data. In jCardSim the lab APDU interface hands them out through FETCH; on a SIM the
 * uicc.toolkit shell (src/toolkit/java) sends them with ProactiveHandler. Same bytes either way.
 */
package bd.secureotp.applet;

import javacard.framework.JCSystem;
import javacard.framework.Util;

final class Ui {
    // Proactive command types (TS 102 223 9.4)
    static final byte CMD_DISPLAY_TEXT = 0x21, CMD_GET_INPUT = 0x23, CMD_SELECT_ITEM = 0x24, CMD_SEND_SMS = 0x13,
            CMD_PLAY_TONE = 0x20, CMD_IDLE_TEXT = 0x28;
    // Device identities
    static final byte DEV_UICC = (byte) 0x81, DEV_TERMINAL = (byte) 0x82, DEV_NETWORK = (byte) 0x83, DEV_DISPLAY = 0x02, DEV_EARPIECE = 0x03;
    // Data coding schemes for text strings
    static final byte DCS_8BIT = 0x04, DCS_UCS2 = 0x08;
    // General results in TERMINAL RESPONSE
    static final byte RES_OK = 0x00, RES_TERMINATED = 0x10, RES_BACK = 0x11, RES_NO_RESPONSE = 0x12;

    /** Bytes of text on one screen: 232 characters, or 116 in Bangla. The whole command then stays within the 255 bytes a phone fetches. */
    static final short MAX_TEXT = 232, MAX_VALUE = 252;
    /** The most one event queues is about 410 bytes (AppletTest.theLongestTextsAllReachTheScreen). MlKem works here while it is empty. */
    static final short Q_SIZE = 700;
    private static final short CMD = 5;        // from the start of an entry to the first TLV: len(2) D0 81 LL
    private final byte[] q;            // queued commands: len(2) || command
    private final byte[] txt;          // text being built, MAX_TEXT bytes at txt[at]: the applet's work area
    private final short at;
    private final short[] s;           // [0] q head, [1] q tail, [2] end of the command being built (after the tail), [3] txt len, [4] ucs2 flag, [5] last type,
                                       // [6] text did not fit, [7] room kept free in a list

    Ui(byte[] work, short workOff) {
        txt = work;
        at = workOff;
        q = JCSystem.makeTransientByteArray(Q_SIZE, JCSystem.CLEAR_ON_RESET);
        s = JCSystem.makeTransientShortArray((short) 8, JCSystem.CLEAR_ON_RESET);
    }

    /** The queue's memory, for the key agreement of a setup: in use only while no command waits, and left empty. */
    byte[] memory() {
        return q;
    }

    // ------------------------------------------------------------------ queue
    boolean hasCommand() {
        return s[0] < s[1];
    }

    /** Length of the next command, 0 if none. */
    short nextLength() {
        return hasCommand() ? Util.getShort(q, s[0]) : 0;
    }

    /** Pops the next command into out[outOff]. Returns its length. */
    short fetch(byte[] out, short outOff) {
        if (!hasCommand()) return 0;
        short len = Util.getShort(q, s[0]);
        Util.arrayCopyNonAtomic(q, (short) (s[0] + 2), out, outOff, len);
        s[5] = q[(short) (s[0] + 2 + typeOffset(q, (short) (s[0] + 2)))];
        Util.arrayFillNonAtomic(q, s[0], (short) (2 + len), (byte) 0);       // it may have shown a code
        s[0] = (short) (s[0] + 2 + len);
        if (s[0] >= s[1]) { s[0] = 0; s[1] = 0; }
        return len;
    }

    /** Type of the command most recently fetched. */
    byte lastType() {
        return (byte) s[5];
    }

    void clear() {
        s[0] = 0;
        s[1] = 0;
    }

    private static short typeOffset(byte[] b, short off) {
        // D0 [81] L 81 03 num TYPE qual
        return (short) (((b[(short) (off + 1)] & 0xFF) == 0x81 ? 3 : 2) + 3);
    }

    // ------------------------------------------------------------------ text builder
    void text(boolean ucs2) {
        s[3] = 0;
        s[4] = (short) (ucs2 ? 1 : 0);
        s[6] = 0;
    }

    boolean isUcs2() {
        return s[4] != 0;
    }

    short textLength() {
        return s[3];
    }

    /** True if part of the text was left out because the screen is full. */
    boolean overflowed() {
        return s[6] != 0;
    }

    /** Appends ASCII bytes (widened to UCS2 when the text is UCS2). */
    void a(byte[] src, short off, short len) {
        for (short i = 0; i < len; i++) ch(src[(short) (off + i)]);
    }

    void ch(byte c) {
        if (s[4] != 0) ucs2((byte) 0, c);
        else if (s[3] < MAX_TEXT) txt[(short) (at + s[3]++)] = c;
        else s[6] = 1;
    }

    /** One UCS2 character. Only valid when the text is UCS2. */
    void ucs2(byte high, byte low) {
        if ((short) (s[3] + 2) > MAX_TEXT) {
            s[6] = 1;
            return;
        }
        txt[(short) (at + s[3]++)] = high;
        txt[(short) (at + s[3]++)] = low;
    }

    /** Appends raw UCS2 bytes (a Bangla payee). Only valid when the text is UCS2. */
    void ucs2Raw(byte[] src, short off, short len) {
        for (short i = 0; i < len; i += 2) ucs2(src[(short) (off + i)], src[(short) ((short) (off + i) + 1)]);
    }

    // ------------------------------------------------------------------ command builder
    private void begin(byte type, byte qualifier, byte dest) {
        if (s[0] > 0) {                      // move what waits to the front
            s[1] = Util.arrayCopyNonAtomic(q, s[0], q, (short) 0, (short) (s[1] - s[0]));
            s[0] = 0;
        }
        s[2] = (short) (s[1] + CMD);         // room for the length and D0 81 LL
        add((byte) 0x81); add((byte) 3); add((byte) 1); add(type); add(qualifier);
        add((byte) 0x82); add((byte) 2); add(DEV_UICC); add(dest);
    }

    /** Past the end of the queue nothing is written; end() then drops the command. */
    private void add(byte b) {
        if (s[2] < Q_SIZE) q[s[2]] = b;
        s[2]++;
    }

    private void add(byte[] src, short off, short len) {
        if ((short) (s[2] + len) <= Q_SIZE) Util.arrayCopyNonAtomic(src, off, q, s[2], len);
        s[2] = (short) (s[2] + len);
    }

    private void tlvHead(byte tag, short len) {
        add(tag);
        if (len > 127) add((byte) 0x81);
        add((byte) len);
    }

    /** 8D text string from the text builder. */
    private void tlvText() {
        tlvHead((byte) 0x8D, (short) (s[3] + 1));
        add(s[4] != 0 ? DCS_UCS2 : DCS_8BIT);
        add(txt, at, s[3]);
        Util.arrayFillNonAtomic(txt, at, s[3], (byte) 0);
    }

    /** English and Bangla letters only: a list can then carry them in one byte each (TS 102 221 annex A, coding 81). */
    private boolean oneByteLetters() {
        for (short i = 0; i < s[3]; i += 2) {
            byte low = txt[(short) ((short) (at + i) + 1)];
            if (txt[(short) (at + i)] == 0 ? low < 0 : (txt[(short) (at + i)] != 0x09 || low >= 0)) return false;
        }
        return true;
    }

    /**
     * Alpha identifier (85) or item (8F) from the text builder: 8-bit, one byte for each Bangla letter (coding 81), or plain UCS2
     * (coding 80). False, and nothing added, if the command has no room for it.
     */
    private boolean tlvAlpha(byte tag, short itemId) {
        boolean small = s[4] != 0 && oneByteLetters();
        short len = small ? (short) (3 + s[3] / 2) : (short) (s[3] + (s[4] != 0 ? 1 : 0));
        if (itemId >= 0) len++;
        if ((short) ((short) ((short) (s[2] - s[1]) + len) - 2) > (short) (MAX_VALUE - s[7])) return false;
        tlvHead(tag, len);
        if (itemId >= 0) add((byte) itemId);
        if (small) {
            add((byte) 0x81);
            add((byte) (s[3] / 2));
            add((byte) 0x13);                       // U+0980, the Bangla letters
            for (short i = 1; i < s[3]; i += 2) add(txt[(short) (at + i)]);
        } else {
            if (s[4] != 0) add((byte) 0x80);
            add(txt, at, s[3]);
        }
        return true;
    }

    private void end() {
        if (s[2] > Q_SIZE) return;           // queue full: drop (never happens with current flows)
        short at = (short) (s[1] + 2), value = (short) (s[1] + CMD), valueLen = (short) (s[2] - value);
        q[at] = (byte) 0xD0;
        if (valueLen > 127) {
            q[(short) (at + 1)] = (byte) 0x81;
            q[(short) (at + 2)] = (byte) valueLen;
        } else {
            q[(short) (at + 1)] = (byte) valueLen;
            s[2] = Util.arrayCopyNonAtomic(q, value, q, (short) (at + 2), valueLen);
        }
        Util.setShort(q, s[1], (short) (s[2] - at));
        s[1] = s[2];
    }

    /** DISPLAY TEXT of the text builder. Waits for the customer to clear it; seconds > 0 clears it after that. */
    void display(short seconds) {
        begin(CMD_DISPLAY_TEXT, (byte) (seconds > 0 ? 0x00 : 0x80), DEV_DISPLAY);
        tlvText();
        if (seconds > 0) {
            tlvHead((byte) 0x84, (short) 2);
            add((byte) 1);                  // unit: seconds
            add((byte) seconds);
        }
        end();
    }

    /** PLAY TONE: one second of the tone the customer has chosen for messages. */
    void tone() {
        begin(CMD_PLAY_TONE, (byte) 0x00, DEV_EARPIECE);
        tlvHead((byte) 0x8E, (short) 1);
        add((byte) 0x14);
        tlvHead((byte) 0x84, (short) 2);
        add((byte) 1);
        add((byte) 1);
        end();
    }

    /** SET UP IDLE MODE TEXT from the text builder; an empty text takes it off the idle screen. */
    void idleText() {
        begin(CMD_IDLE_TEXT, (byte) 0x00, DEV_TERMINAL);
        if (s[3] == 0) tlvHead((byte) 0x8D, (short) 0);
        else tlvText();
        end();
    }

    /** GET INPUT of digits, prompt from the text builder. hidden = PIN style (no echo). */
    void getInput(boolean hidden, short min, short max) {
        begin(CMD_GET_INPUT, (byte) (hidden ? 0x04 : 0x00), DEV_TERMINAL);
        tlvText();
        tlvHead((byte) 0x91, (short) 2);
        add((byte) min);
        add((byte) max);
        end();
    }

    /** Starts SELECT ITEM with the text builder as its title. Add items with item(), then call endSelect(). */
    void select() {
        begin(CMD_SELECT_ITEM, (byte) 0x00, DEV_TERMINAL);
        s[7] = 0;
        tlvAlpha((byte) 0x85, (short) -1);
    }

    /** False if the list is full. */
    boolean item(short id) {
        return tlvAlpha((byte) 0x8F, id);
    }

    /** Keeps this many bytes of the list free for the items that must come last. */
    void reserve(short bytes) {
        s[7] = bytes;
    }

    void endSelect() {
        end();
    }

    /** SEND SHORT MESSAGE carrying an SMS-SUBMIT TPDU (tag 8B). */
    void sendSms(byte[] tpdu, short off, short len) {
        begin(CMD_SEND_SMS, (byte) 0x00, DEV_NETWORK);
        tlvHead((byte) 0x8B, len);
        add(tpdu, off, len);
        end();
    }

    // ------------------------------------------------------------------ TERMINAL RESPONSE parsing
    /** Offset of the value of the first TLV with this tag (comprehension bit ignored), or -1. Sets lenOut[0]. */
    static short find(byte[] b, short off, short len, byte tag, short[] lenOut) {
        short p = off, end = (short) (off + len);
        while ((short) (p + 1) < end) {
            byte t = (byte) (b[p] & 0x7F);
            short l = (short) (b[(short) (p + 1)] & 0xFF);
            short v = (short) (p + 2);
            if (l == 0x81) { l = (short) (b[v] & 0xFF); v++; }
            if (t == (byte) (tag & 0x7F)) {
                lenOut[0] = l;
                return v;
            }
            p = (short) (v + l);
        }
        return -1;
    }
}
