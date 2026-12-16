/*
 * SecureOTP SIM applet, protocol 2.0 (docs/PROTOCOL.md).
 *
 *   Keys on the SIM only: the card secret, every slot's signing key and receiving key, and the PIN never leave it.
 *   OTP only: no payment approval on the SIM.
 *   One SecureOTP PIN for every code from every bank (OwnerPIN, 3 tries).
 *   Codes arrive by SIM data download (TP-PID 7F, class 2), never the Messages inbox, and are wiped from the card
 *   5 minutes after they arrive (10 by choice), shown or not.
 *
 * Structure
 *   This class holds the logic and is plain Java Card 3.0.5 Classic (byte and short only), so it runs in jCardSim.
 *   It talks to the outside through three kinds of event, each of which may queue proactive commands (Ui):
 *     onSecuredData(SOP message)  - an SMS-PP data download for TAR "SOT", already unwrapped by the card's OTA layer
 *     onMenu()                    - the customer opened SecureOTP in the SIM menu
 *     onTerminalResponse(...)     - the customer's answer to the last GET INPUT / SELECT ITEM
 *     onTimer(seconds)            - time passed (wipes codes after the keep time)
 *   Two shells drive it:
 *     process(APDU) below         - LAB interface for jCardSim and for a PC/SC reader: personalisation, ENVELOPE,
 *                                   FETCH, TERMINAL RESPONSE, exactly like a handset talks to a UICC
 *     src/toolkit/java            - the ETSI uicc.toolkit shell for a real SIM (built into the CAP only)
 *
 * LAB USE ONLY until reviewed: the lab personalisation APDUs (INS 20) let a test set the card secret.
 * A production build removes INS 20 P1=04 and takes the trust anchor and catalog from install parameters.
 */
package bd.secureotp.applet;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;
import javacard.security.RandomData;

public class SecureOtpApplet extends Applet {

    // ---------------------------------------------------------------- protocol constants
    static final byte VERSION = 2;
    static final byte T_ACTIVATE = 0x01, T_SLOT_PROOF = 0x02, T_OTP = 0x03, T_FRAUD = 0x06, T_REVOKE = 0x08,
            T_UNLOCK = 0x09, T_HANDOVER_REQ = 0x0E, T_HANDOVER_RESP = 0x0F, T_SLOT_STATUS = 0x10;
    static final byte EP_SIM = 0x01, DECISION_APPROVE = 1, DECISION_NOT_ME = 3;
    static final byte ST_FREE = 0, ST_PENDING = 1, ST_ACTIVE = 2, ST_COOLING = 3, ST_REVOKED = 4;
    static final byte S_READY = 1, S_COOLING = 2, S_WAITING_OLD = 3, S_BLOCKED = 4, S_FAILED = 5, S_MOVED = 6;
    static final short HEADER_LEN = 11, ACT_LEN = 152, EPH_LEN = 65, FIRST_PART = 132, NEXT_PART = 134, MAX_PARTS = 3;
    static final short MAX_BANKS = 32, WORDING_MAX = 160;
    static final byte PH_CODE = 1, PH_AMOUNT = 2, PH_PAYEE = 3;
    static final short MAX_SLOTS = 256, RECORD_LEN = 28;
    static final byte PIN_TRIES = 3, PIN_MAX = 6;

    static final byte[] LBL_SIGN = {'S', 'I', 'G', 'N'};
    static final byte[] LBL_BOX = {'B', 'O', 'X'};
    static final byte[] LBL_STORAGE = {'S', 'O', 'T', 'P', ' ', 'v', '1', ' ', 's', 't', 'o', 'r', 'a', 'g', 'e'};
    static final byte[] LBL_BOX_MT = {'S', 'O', 'T', 'P', ' ', 'v', '2', ' ', 'b', 'o', 'x'};
    static final byte[] LBL_SLOT_PROOF2 = {'S', 'O', 'T', 'P', ' ', 'v', '2', ' ', 's', 'l', 'o', 't', ' ', 'p', 'r', 'o', 'o', 'f'};
    // hybrid 2.1: every key also needs the per-SIM AES-256 pre-shared key (HKDF/HMAC-SHA-384)
    static final byte[] LBL_SLOT_PSK = {'S', 'O', 'T', 'P', ' ', 'v', '3', ' ', 's', 'l', 'o', 't', ' ', 'p', 's', 'k'};
    static final byte[] LBL_BOX3 = {'S', 'O', 'T', 'P', ' ', 'v', '3', ' ', 'b', 'o', 'x'};
    static final byte[] LBL_SLOT_PROOF3 = {'S', 'O', 'T', 'P', ' ', 'v', '3', ' ', 's', 'l', 'o', 't', ' ', 'p', 'r', 'o', 'o', 'f'};
    static final byte[] CTX_MAC = {'S', 'O', 'T', 'P', '-', 'M', 'A', 'C'};
    static final byte[] CTX_CATALOG = {'S', 'O', 'T', 'P', '-', 'C', 'A', 'T', 'A', 'L', 'O', 'G'};
    static final byte[] CTX_ACTIVATE2 = {'S', 'O', 'T', 'P', '-', 'A', 'C', 'T', 'I', 'V', 'A', 'T', 'E', '-', '2'};
    static final byte[] CTX_SLOT_PROOF2 = {'S', 'O', 'T', 'P', '-', 'S', 'L', 'O', 'T', '-', '2'};
    static final byte[] CTX_MO2 = {'S', 'O', 'T', 'P', '-', 'M', 'O', '-', '2'};
    static final byte[] CTX_HANDOVER = {'S', 'O', 'T', 'P', '-', 'H', 'A', 'N', 'D', 'O', 'V', 'E', 'R'};
    static final byte[] CTX_WORDING = {'S', 'O', 'T', 'P', '-', 'W', 'O', 'R', 'D', 'I', 'N', 'G'};
    static final byte[] CTX_UNLOCK2 = {'S', 'O', 'T', 'P', '-', 'U', 'N', 'L', 'O', 'C', 'K', '-', '2'};
    static final byte[] TAR = {0x53, 0x4F, 0x54};

    // ---------------------------------------------------------------- lab APDU interface
    static final byte INS_PERSONALISE = 0x20, INS_STATE = 0x30, INS_ENVELOPE = (byte) 0xC2, INS_FETCH = 0x12,
            INS_TERMINAL_RESPONSE = 0x14;
    static final short SW_PROACTIVE = (short) 0x9100;     // 91 xx: proactive command of xx bytes pending
    static final byte P_SIM_ID = 1, P_ROOT_PUB = 2, P_SHORT_CODE = 3, P_CARD_SECRET = 4, P_CATALOG = 5, P_LOCK = 6,
            P_SIM_PSK = 7;
    static final short MAC_LEN = 16;

    // ---------------------------------------------------------------- persistent state
    private final byte[] table = new byte[(short) (MAX_SLOTS * RECORD_LEN)];   // AES-CTR encrypted records
    private final byte[] policy = new byte[MAX_SLOTS];
    private final byte[] cardSecret = new byte[32];
    private final byte[] simPsk = new byte[32];        // per-SIM AES-256 pre-shared key from the platform HSM
    private boolean pskSet;
    private final byte[] simId = new byte[8];
    private final byte[] rootPub = new byte[65];
    private final byte[] shortCode = new byte[12];      // encoded TP address of the SecureOTP short code
    private final byte[] catalog = new byte[1024];
    private final byte[] bankPubs = new byte[(short) (MAX_BANKS * 65)];   // institution keys by name_idx, from ACTIVATE
    private short catalogLen;
    private boolean personalised;
    private boolean pinSet;
    private byte keepMinutes = 5;
    private byte smsRef;
    private final OwnerPIN pin = new OwnerPIN(PIN_TRIES, PIN_MAX);

    // ---------------------------------------------------------------- objects and RAM
    private final Kit kit;
    final Ui ui;
    private final byte[] msg;       // incoming SOP message
    private final byte[] cat;       // concatenation buffer
    private final byte[] ctx;       // activation context: message, setup code, first PIN entry
    private final byte[] w;         // work
    private final byte[] body;      // opened MT body (shares the concatenation buffer, free by then)
    private final byte[] wording;   // the newest code's bank wording: enc(1) len(1) text, for entry v[V_WORD] - 1
    private final byte[] mo;        // outgoing SOP message / SMS-SUBMIT
    private final byte[] pend;      // pending codes: PEND_MAX entries of ENTRY bytes
    private final short[] v;        // small state, see V_*
    private final short[] tl;       // TLV length out-parameter

    private static final short V_FLOW = 0, V_ENTRY = 1, V_MSGLEN = 2, V_CAT_REF = 3, V_CAT_TOTAL = 4, V_CAT_GOT = 5,
            V_CAT_LEN = 6, V_SEQ1_LEN = 7, V_WORD = 8;
    private static final byte F_NONE = 0, F_ACT_CODE = 1, F_ACT_PIN1 = 2, F_ACT_PIN2 = 3, F_ALERT = 4, F_OTP_PIN = 5,
            F_MAIN = 6, F_PENDING = 7, F_SET_PIN = 8, F_SET_KEEP = 9, F_UNLOCK_PIN1 = 10, F_UNLOCK_PIN2 = 11,
            F_MOVE = 12, F_MOVE_PIN = 13;

    // work buffer layout
    private static final short W_REC = 0, W_KS = 28, W_SCALAR = 60, W_SIGN_PUB = 92, W_BOX_PUB = 157, W_Z = 222,
            W_K = 254, W_INFO = 286, W_TMP = 446, W_PSK = 512, W_LEN = 544;
    // record layout
    private static final short R_SID = 0, R_STATUS = 4, R_VER = 5, R_COUNTER = 6, R_NAME = 10, R_HASH = 12;
    // activation context layout
    private static final short C_CODE_LEN = ACT_LEN, C_CODE = (short) (ACT_LEN + 1), C_PIN_LEN = (short) (ACT_LEN + 9),
            C_PIN = (short) (ACT_LEN + 10), C_LEN = (short) (ACT_LEN + 16);
    // handover context layout (in ctx, while the customer decides): slot, counter, request body[0..25], label text
    private static final short H_SLOT = 0, H_CTR = 1, H_BODY = 5, H_LBL = 30, LBL_MAX = 24;
    // pending entry layout
    private static final short PEND_MAX = 16, ENTRY = 52, E_STATUS = 0, E_SLOT = 1, E_COUNTER = 2, E_AGE = 6,
            E_BODY_LEN = 8, E_BODY = 9, BODY_MAX = 43;
    private static final byte E_FREE = 0, E_NEW = 1, E_SHOWN = 2, E_REPORTED = 3;

    protected SecureOtpApplet() {
        kit = new Kit();
        ui = new Ui();
        msg = JCSystem.makeTransientByteArray((short) 360, JCSystem.CLEAR_ON_RESET);
        cat = JCSystem.makeTransientByteArray((short) (FIRST_PART + (short) ((short) (MAX_PARTS - 1) * NEXT_PART)), JCSystem.CLEAR_ON_RESET);
        ctx = JCSystem.makeTransientByteArray(C_LEN, JCSystem.CLEAR_ON_RESET);
        w = JCSystem.makeTransientByteArray(W_LEN, JCSystem.CLEAR_ON_RESET);
        body = cat;
        wording = JCSystem.makeTransientByteArray((short) (WORDING_MAX + 2), JCSystem.CLEAR_ON_RESET);
        mo = JCSystem.makeTransientByteArray((short) 180, JCSystem.CLEAR_ON_RESET);
        pend = JCSystem.makeTransientByteArray((short) (PEND_MAX * ENTRY), JCSystem.CLEAR_ON_RESET);
        v = JCSystem.makeTransientShortArray((short) 9, JCSystem.CLEAR_ON_RESET);
        tl = JCSystem.makeTransientShortArray((short) 1, JCSystem.CLEAR_ON_RESET);
        RandomData.getInstance(RandomData.ALG_SECURE_RANDOM).generateData(cardSecret, (short) 0, (short) 32);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new SecureOtpApplet().register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    // =====================================================================================================
    // LAB APDU interface (jCardSim, PC/SC reader). Mirrors how a handset talks to a UICC.
    // =====================================================================================================
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();
        short off = ISO7816.OFFSET_CDATA;
        switch (buf[ISO7816.OFFSET_INS]) {
            case INS_PERSONALISE:
                personalise(buf[ISO7816.OFFSET_P1], buf[ISO7816.OFFSET_P2], buf, off, len);
                return;
            case INS_STATE:
                apdu.setOutgoingAndSend((short) 0, labState(buf[ISO7816.OFFSET_P1], buf));
                return;
            case INS_ENVELOPE:
                if (!personalised) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                envelope(buf, off, len);
                break;
            case INS_FETCH: {
                short n = ui.fetch(w, (short) 0);
                if (n == 0) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                Util.arrayCopyNonAtomic(w, (short) 0, buf, (short) 0, n);
                Util.arrayFillNonAtomic(w, (short) 0, n, (byte) 0);
                apdu.setOutgoingAndSend((short) 0, n);
                return;
            }
            case INS_TERMINAL_RESPONSE:
                onTerminalResponse(buf, off, len);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        short next = ui.nextLength();
        if (next > 0) ISOException.throwIt((short) (SW_PROACTIVE | (short) (next & 0xFF)));    // 91 xx: proactive command pending
    }

    private void personalise(byte p1, byte p2, byte[] buf, short off, short len) {
        if (personalised) ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        switch (p1) {
            case P_SIM_ID: Util.arrayCopy(buf, off, simId, (short) 0, (short) 8); break;
            case P_ROOT_PUB: Util.arrayCopy(buf, off, rootPub, (short) 0, (short) 65); break;
            case P_SHORT_CODE: Util.arrayCopy(buf, off, shortCode, (short) 0, len); break;
            case P_CARD_SECRET: Util.arrayCopy(buf, off, cardSecret, (short) 0, (short) 32); break;     // LAB ONLY
            case P_SIM_PSK:     // production: loaded by the personalisation bureau or over SCP03 from the HSM
                if (len != 32) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                Util.arrayCopy(buf, off, simPsk, (short) 0, (short) 32);
                pskSet = true;
                break;
            case P_CATALOG:
                if (p2 == 0) catalogLen = 0;
                if ((short) (catalogLen + len) > catalog.length) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                catalogLen = Util.arrayCopy(buf, off, catalog, catalogLen, len);
                break;
            case P_LOCK: {
                if (!pskSet) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                // buf: root signature over "SOTP-CATALOG" || catalog
                kit.verifyInit(rootPub, (short) 0);
                kit.verifyUpdate(CTX_CATALOG, (short) 0, (short) CTX_CATALOG.length);
                kit.verifyUpdate(catalog, (short) 0, catalogLen);
                Util.arrayCopyNonAtomic(buf, off, w, W_TMP, (short) 64);
                if (!kit.verifyFinal(w, W_TMP)) ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
                kit.hkdf(null, (short) 0, (short) 0, cardSecret, (short) 0, (short) 32,
                        LBL_STORAGE, (short) 0, (short) LBL_STORAGE.length, w, W_K, (short) 16);
                kit.storageKey.setKey(w, W_K);
                Util.arrayFillNonAtomic(w, W_K, (short) 16, (byte) 0);
                Util.arrayFillNonAtomic(w, W_REC, RECORD_LEN, (byte) 0);
                for (short i = 0; i < MAX_SLOTS; i++) writeRecord(i);     // every record decrypts to FREE
                personalised = true;
                break;
            }
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    /** LAB: status(1) counter(4) of slot p1, PIN tries left, PIN set, codes held, keep minutes. Never a secret. */
    private short labState(byte slot, byte[] buf) {
        readRecord((short) (slot & 0xFF));
        buf[0] = w[R_STATUS];
        Util.arrayCopyNonAtomic(w, R_COUNTER, buf, (short) 1, (short) 4);
        buf[5] = pin.getTriesRemaining();
        buf[6] = (byte) (pinSet ? 1 : 0);
        buf[7] = (byte) heldCodes();
        buf[8] = keepMinutes;
        Util.arrayFillNonAtomic(w, W_REC, RECORD_LEN, (byte) 0);
        return 9;
    }

    // ---------------------------------------------------------------- ENVELOPE: what the card OS does
    private void envelope(byte[] buf, short off, short len) {
        byte tag = buf[off];
        short l = (short) (buf[(short) (off + 1)] & 0xFF);
        short p = (short) (off + 2);
        if (l == 0x81) { l = (short) (buf[p] & 0xFF); p++; }
        if (tag == (byte) 0xD1) {                                    // SMS-PP download
            short tp = Ui.find(buf, p, l, (byte) 0x0B, tl);
            if (tp < 0) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            smsPpDownload(buf, tp, tl[0]);
        } else if (tag == (byte) 0xD3) {                             // menu selection
            onMenu();
        } else if (tag == (byte) 0xD7) {                             // timer expiration: A5 03 hh mm ss (swapped BCD)
            short tv = Ui.find(buf, p, l, (byte) 0x25, tl);
            if (tv < 0) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            short h = bcd(buf[tv]);
            if (h > 9) h = 9;                                        // short arithmetic; codes live 10 minutes at most
            short secs = (short) ((short) ((short) (h * 3600) + (short) (bcd(buf[(short) (tv + 1)]) * 60)) + bcd(buf[(short) (tv + 2)]));
            onTimer(secs);
        } else {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
    }

    private static short bcd(byte b) {
        return (short) ((short) ((short) (b & 0x0F) * 10) + (short) ((short) (b >> 4) & 0x0F));
    }

    /** Parses SMS-DELIVER, joins concatenated parts, unwraps the lab command packet (SPI 00 00) for TAR "SOT". */
    private void smsPpDownload(byte[] t, short off, short len) {
        short first = (short) (t[off] & 0xFF);
        short p = (short) (off + 1);
        p = (short) (p + 2 + (short) ((short) ((short) (t[p] & 0xFF) + 1) / 2));     // originating address
        byte pid = t[p], dcs = t[(short) (p + 1)];
        if (pid != (byte) 0x7F || dcs != (byte) 0xF6) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        p += 9;                                                      // PID, DCS, SCTS
        short udl = (short) (t[p] & 0xFF);
        p++;
        short ud = p, udEnd = (short) (p + udl);
        short ref = -1, total = 1, seq = 1;
        if ((first & 0x40) != 0) {
            short udhl = (short) (t[ud] & 0xFF);
            short q = (short) (ud + 1), qe = (short) (ud + 1 + udhl);
            while (q < qe) {
                if (t[q] == 0x00) {
                    ref = (short) (t[(short) (q + 2)] & 0xFF);
                    total = (short) (t[(short) (q + 3)] & 0xFF);
                    seq = (short) (t[(short) (q + 4)] & 0xFF);
                }
                q = (short) (q + 2 + (t[(short) (q + 1)] & 0xFF));
            }
            ud = qe;
        }
        short n = (short) (udEnd - ud);
        short pl;
        if (total == 1) {
            Util.arrayCopyNonAtomic(t, ud, cat, (short) 0, n);
            pl = n;
        } else {
            // Up to 3 parts (a code with the bank's own wording). The OTA splitter fills part 1 with 132 bytes (after
            // the concat and CPI IEs) and every further part but the last with 134.
            if (total > MAX_PARTS || seq < 1 || seq > total) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            short full = (short) (seq == 1 ? FIRST_PART : NEXT_PART);
            if (seq < total ? n != full : n > full) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            if (v[V_CAT_REF] != (short) (ref + 1) || v[V_CAT_TOTAL] != total) {
                v[V_CAT_REF] = (short) (ref + 1); v[V_CAT_TOTAL] = total; v[V_CAT_GOT] = 0; v[V_CAT_LEN] = 0;
            }
            short at = (short) (seq == 1 ? 0 : (short) (FIRST_PART + (short) ((short) (seq - 2) * NEXT_PART)));
            Util.arrayCopyNonAtomic(t, ud, cat, at, n);
            v[V_CAT_GOT] |= (short) (1 << seq);
            if (seq == total) v[V_CAT_LEN] = (short) (at + n);
            if (v[V_CAT_GOT] != (short) ((short) (1 << (short) (total + 1)) - 2)) return;
            pl = v[V_CAT_LEN];
            v[V_CAT_REF] = 0;
            v[V_CAT_TOTAL] = 0;
        }
        // command packet: CPL(2) CHL(1) SPI(2) KIc KID TAR(3) CNTR(5) PCNTR(1) data
        short cpl = Util.getShort(cat, (short) 0);
        short chl = (short) (cat[2] & 0xFF);
        if (cat[3] != 0 || cat[4] != 0) ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);  // lab SPI only
        if (Util.arrayCompare(cat, (short) 7, TAR, (short) 0, (short) 3) != 0) ISOException.throwIt((short) 0x6A88);
        short dataOff = (short) (3 + chl), dataLen = (short) (cpl - 1 - chl);
        if ((short) (dataOff + dataLen) > pl || dataLen > msg.length) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        Util.arrayCopyNonAtomic(cat, dataOff, msg, (short) 0, dataLen);
        onSecuredData(dataLen);
    }

    // =====================================================================================================
    // Events
    // =====================================================================================================
    /** Entry for the toolkit shell: the secured data of an SMS-PP for TAR "SOT", already unwrapped by the card OS. */
    void onSecuredData(byte[] src, short off, short len) {
        if (len > msg.length) return;
        Util.arrayCopyNonAtomic(src, off, msg, (short) 0, len);
        onSecuredData(len);
    }

    /** True while a code is held on the card (the toolkit shell keeps a timer running only then). */
    boolean holdsCodes() {
        return heldCodes() > 0;
    }

    /** One SOP message in msg[0..len]. */
    void onSecuredData(short len) {
        if (len < HEADER_LEN || msg[0] != VERSION) return;          // version-1 and unknown messages: ignored
        v[V_MSGLEN] = len;
        byte type = msg[1];
        if (type == T_ACTIVATE) onActivate(len);
        else if (type == T_OTP || type == T_REVOKE) onServiceMessage(len);
        else if (type == T_SLOT_STATUS) onSlotStatus(len);
        else if (type == T_UNLOCK) onUnlock(len);
        else if (type == T_HANDOVER_REQ) onHandoverRequest(len);
        // withdrawn (04, 05, 0C, 0D, 11) and reserved: ignored
    }

    void onMenu() {
        ui.clear();
        v[V_FLOW] = F_MAIN;
        ui.text(false);
        ui.a(Txt.MAIN);
        ui.select();
        ui.text(false); ui.a(Txt.PENDING); ui.item((short) 1);
        ui.text(false); ui.a(Txt.SETTINGS); ui.item((short) 2);
        ui.endSelect();
    }

    /** Wipes codes keepMinutes after they arrived, shown or not. */
    void onTimer(short seconds) {
        short keep = (short) (keepMinutes * 60);
        for (short i = 0; i < PEND_MAX; i++) {
            short e = (short) (i * ENTRY);
            if (pend[e] == E_FREE) continue;
            short age = Util.getShort(pend, (short) (e + E_AGE));
            age = (short) (age + seconds);
            if (age < 0) age = 0x7FFF;
            if (age >= keep) {
                wipeEntry(i);
                if (v[V_FLOW] != F_NONE && v[V_ENTRY] == i) { v[V_FLOW] = F_NONE; ui.clear(); }
            } else {
                Util.setShort(pend, (short) (e + E_AGE), age);
            }
        }
    }

    /** TERMINAL RESPONSE to the command most recently fetched. */
    void onTerminalResponse(byte[] buf, short off, short len) {
        byte type = ui.lastType();
        if (type != Ui.CMD_GET_INPUT && type != Ui.CMD_SELECT_ITEM) return;   // DISPLAY TEXT, SEND SMS: nothing to do
        if (ui.hasCommand()) return;
        short r = Ui.find(buf, off, len, (byte) 0x03, tl);
        byte result = r < 0 ? Ui.RES_TERMINATED : buf[r];
        byte flow = (byte) v[V_FLOW];
        v[V_FLOW] = F_NONE;
        if (result != Ui.RES_OK) {                                     // cancelled: costs no PIN try
            Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
            return;
        }
        short item = 0, inOff = 0, inLen = 0;
        if (type == Ui.CMD_SELECT_ITEM) {
            short ip = Ui.find(buf, off, len, (byte) 0x10, tl);
            item = ip < 0 ? 0 : (short) (buf[ip] & 0xFF);
        } else {
            short tp = Ui.find(buf, off, len, (byte) 0x0D, tl);
            if (tp < 0 || tl[0] < 1) return;
            inOff = (short) (tp + 1);                                  // skip DCS
            inLen = (short) (tl[0] - 1);
            if (!digits(buf, inOff, inLen)) return;
        }
        switch (flow) {
            case F_ACT_CODE: actCode(buf, inOff, inLen); break;
            case F_ACT_PIN1: actPin1(buf, inOff, inLen); break;
            case F_ACT_PIN2: actPin2(buf, inOff, inLen); break;
            case F_ALERT: alertChoice(item); break;
            case F_OTP_PIN: otpPin(buf, inOff, inLen); break;
            case F_MAIN: mainChoice(item); break;
            case F_PENDING: openPending((short) (item - 1)); break;
            case F_SET_PIN: settingsPin(buf, inOff, inLen); break;
            case F_SET_KEEP: settingsKeep(item); break;
            case F_UNLOCK_PIN1: unlockPin1(buf, inOff, inLen); break;
            case F_UNLOCK_PIN2: unlockPin2(buf, inOff, inLen); break;
            case F_MOVE: moveChoice(item); break;
            case F_MOVE_PIN: movePin(buf, inOff, inLen); break;
            default: break;
        }
    }

    private static boolean digits(byte[] b, short off, short len) {
        for (short i = 0; i < len; i++) {
            byte c = b[(short) (off + i)];
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    // =====================================================================================================
    // Setup (PROTOCOL section 4): ACTIVATE_SLOT -> setup code -> (first bank) PIN twice -> SLOT_PROOF
    // =====================================================================================================
    private void onActivate(short len) {
        if (len != (short) (ACT_LEN + MAC_LEN) || v[V_FLOW] != F_NONE) return;
        slotPsk(msg, (short) 11, (short) 15);
        if (!macOk(ACT_LEN)) return;                                 // not from the platform holding this SIM's key
        short slot = (short) (msg[2] & 0xFF);
        readRecord(slot);
        boolean sameService = Util.arrayCompare(w, R_SID, msg, (short) 11, (short) 4) == 0;
        if (w[R_STATUS] != ST_FREE && w[R_STATUS] != ST_REVOKED && !sameService) return;      // slot taken
        if (sameService && Kit.ucmp(msg, (short) 3, w, R_COUNTER, (short) 4) <= 0) return;   // replay
        // catalog: H16(institution key) must be the entry for name_idx
        short entry = catalogEntry(Util.getShort(msg, (short) 16));
        if (entry < 0) return;
        kit.sha256(msg, (short) 18, (short) 65, w, W_TMP);
        short nameLen = (short) (catalog[entry] & 0xFF);
        if (Util.arrayCompare(w, W_TMP, catalog, (short) (entry + 1 + nameLen), (short) 16) != 0) return;
        // institution signature over "SOTP-ACTIVATE-2" || sim_id || sid || ver || name_idx || slot || hint || policy
        kit.verifyInit(msg, (short) 18);
        kit.verifyUpdate(CTX_ACTIVATE2, (short) 0, (short) CTX_ACTIVATE2.length);
        kit.verifyUpdate(simId, (short) 0, (short) 8);
        kit.verifyUpdate(msg, (short) 11, (short) 5);
        kit.verifyUpdate(msg, (short) 16, (short) 2);
        kit.verifyUpdate(msg, (short) 2, (short) 1);
        kit.verifyUpdate(msg, (short) 147, (short) 5);
        Util.arrayCopyNonAtomic(msg, (short) 83, w, W_TMP, (short) 64);
        if (!kit.verifyFinal(w, W_TMP)) return;
        Util.arrayCopyNonAtomic(msg, (short) 0, ctx, (short) 0, ACT_LEN);
        // "Set up SecureOTP for <bank> account ending 4821. Enter the setup code from <bank>. It is not your PIN."
        ui.text(false);
        if (!pinSet) {
            ui.a(Txt.SETUP1); bankByEntry(entry); hint(ctx, (short) 147);
            ui.a(Txt.SETUP2); bankByEntry(entry); ui.a(Txt.SETUP3);
        } else {
            ui.a(Txt.ADD1); bankByEntry(entry); hint(ctx, (short) 147);
            ui.a(Txt.ADD2); bankByEntry(entry); ui.a(Txt.DOT);
        }
        ui.getInput(false, (short) 6, (short) 8);
        v[V_FLOW] = F_ACT_CODE;
    }

    private void actCode(byte[] b, short off, short len) {
        if (len < 6 || len > 8) return;
        ctx[C_CODE_LEN] = (byte) len;
        Util.arrayCopyNonAtomic(b, off, ctx, C_CODE, len);
        if (pinSet) {
            finishActivation();
            return;
        }
        ui.text(false);
        ui.a(Txt.CHOOSE_PIN);
        ui.getInput(true, (short) 4, (short) 6);
        v[V_FLOW] = F_ACT_PIN1;
    }

    private void actPin1(byte[] b, short off, short len) {
        if (len < 4 || len > 6) return;
        ctx[C_PIN_LEN] = (byte) len;
        Util.arrayCopyNonAtomic(b, off, ctx, C_PIN, len);
        ui.text(false);
        ui.a(Txt.PIN_AGAIN);
        ui.getInput(true, (short) 4, (short) 6);
        v[V_FLOW] = F_ACT_PIN2;
    }

    private void actPin2(byte[] b, short off, short len) {
        if (len != ctx[C_PIN_LEN] || Util.arrayCompare(b, off, ctx, C_PIN, len) != 0) {
            ui.text(false);
            ui.a(Txt.PIN_MISMATCH); bankByEntry(catalogEntry(Util.getShort(ctx, (short) 16))); ui.a(Txt.DOT);
            ui.display((short) 0);
            Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
            return;
        }
        pin.update(ctx, C_PIN, (byte) len);
        pinSet = true;
        finishActivation();
    }

    /** Record PENDING, derive both slot keys, send SLOT_PROOF. Never says "added" here: the bank confirms. */
    private void finishActivation() {
        short slot = (short) (ctx[2] & 0xFF);
        Util.arrayCopyNonAtomic(ctx, (short) 11, w, R_SID, (short) 4);
        w[R_STATUS] = ST_PENDING;
        w[R_VER] = ctx[15];
        Util.arrayCopyNonAtomic(ctx, (short) 3, w, R_COUNTER, (short) 4);
        Util.arrayCopyNonAtomic(ctx, (short) 16, w, R_NAME, (short) 2);
        kit.sha256(ctx, (short) 18, (short) 65, w, W_TMP);
        Util.arrayCopyNonAtomic(w, W_TMP, w, R_HASH, (short) 16);
        short nameIdx = Util.getShort(ctx, (short) 16);
        JCSystem.beginTransaction();
        writeRecord(slot);
        policy[slot] = ctx[151];
        if (nameIdx >= 0 && nameIdx < MAX_BANKS) Util.arrayCopy(ctx, (short) 18, bankPubs, (short) (nameIdx * 65), (short) 65);
        JCSystem.commitTransaction();

        slotScalar(LBL_SIGN, ctx, (short) 11);
        kit.pubFromScalar(w, W_SCALAR, w, W_SIGN_PUB);
        slotScalar(LBL_BOX, ctx, (short) 11);
        kit.pubFromScalar(w, W_SCALAR, w, W_BOX_PUB);
        // k = HKDF-SHA-384(salt = setup code, ikm = ECDH(K_box, institution key) || slot psk, "SOTP v3 slot proof", 32)
        kit.ecdhX(w, W_SCALAR, ctx, (short) 18, w, W_Z);
        Util.arrayFillNonAtomic(w, W_SCALAR, (short) 32, (byte) 0);
        slotPsk(ctx, (short) 11, (short) 15);
        Util.arrayCopyNonAtomic(w, W_PSK, w, W_K, (short) 32);                     // ikm = Z || psk, contiguous
        kit.hkdf384(ctx, C_CODE, ctx[C_CODE_LEN], w, W_Z, (short) 64,
                LBL_SLOT_PROOF3, (short) 0, (short) LBL_SLOT_PROOF3.length, w, W_INFO, (short) 32);
        // SLOT_PROOF = header(11) || sign_pub || box_pub || tag(16) || mac(16)
        short p = header(T_SLOT_PROOF, (byte) slot, ctx, (short) 3, ctx, (short) 7);
        p = Util.arrayCopyNonAtomic(w, W_SIGN_PUB, mo, p, (short) 130);
        kit.hmac384Init(w, W_INFO, (short) 32);
        kit.hmac384Update(CTX_SLOT_PROOF2, (short) 0, (short) CTX_SLOT_PROOF2.length);
        kit.hmac384Update(simId, (short) 0, (short) 8);
        kit.hmac384Update(ctx, (short) 11, (short) 5);
        kit.hmac384Update(w, W_SIGN_PUB, (short) 130);
        kit.hmac384Final(w, W_TMP);
        p = Util.arrayCopyNonAtomic(w, W_TMP, mo, p, (short) 16);
        p = appendMac(p);
        Util.arrayFillNonAtomic(w, W_Z, (short) (W_LEN - W_Z), (byte) 0);

        short entry = catalogEntry(Util.getShort(ctx, (short) 16));
        ui.text(false);
        ui.a(Txt.SETUP_SENT1); bankByEntry(entry); ui.a(Txt.SETUP_SENT2);
        ui.display((short) 0);
        sendMo(p);
        Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
    }

    // =====================================================================================================
    // Sealed MT messages (PROTOCOL section 5)
    // =====================================================================================================
    /**
     * Opens msg (sealed to the slot's K_box) into body, checks and advances the counter.
     * Leaves the slot's record in w[W_REC]. Returns the body length, or -1.
     */
    private short openForSlot(short len, byte allowedMask) {
        short slot = (short) (msg[2] & 0xFF);
        readRecord(slot);
        if ((short) ((short) (1 << w[R_STATUS]) & allowedMask) == 0) return -1;
        if (len < (short) (HEADER_LEN + EPH_LEN + 8) || (short) (len - HEADER_LEN - EPH_LEN - 8) > body.length) return -1;
        slotScalar(LBL_BOX, w, R_SID);
        kit.pubFromScalar(w, W_SCALAR, w, W_BOX_PUB);
        kit.ecdhX(w, W_SCALAR, msg, HEADER_LEN, w, W_Z);
        Util.arrayFillNonAtomic(w, W_SCALAR, (short) 32, (byte) 0);
        slotPsk(w, R_SID, R_VER);
        // K = HKDF-SHA-384(salt = slot psk, ikm = Z, "SOTP v3 box" || eph_pub || box_pub, 32): AES-256
        short ip = Util.arrayCopyNonAtomic(LBL_BOX3, (short) 0, w, W_INFO, (short) LBL_BOX3.length);
        ip = Util.arrayCopyNonAtomic(msg, HEADER_LEN, w, ip, EPH_LEN);
        ip = Util.arrayCopyNonAtomic(w, W_BOX_PUB, w, ip, (short) 65);
        kit.hkdf384(w, W_PSK, (short) 32, w, W_Z, (short) 32, w, W_INFO, (short) (ip - W_INFO), w, W_K, (short) 32);
        // nonce = 00 || slot || counter(4) || type || 00*6
        w[W_TMP] = 0;
        w[(short) (W_TMP + 1)] = msg[2];
        Util.arrayCopyNonAtomic(msg, (short) 3, w, (short) (W_TMP + 2), (short) 4);
        w[(short) (W_TMP + 6)] = msg[1];
        Util.arrayFillNonAtomic(w, (short) (W_TMP + 7), (short) 6, (byte) 0);
        short n = kit.ccmOpen(w, W_K, (short) 32, w, W_TMP, msg, (short) 0, (short) (HEADER_LEN + EPH_LEN),
                msg, (short) (HEADER_LEN + EPH_LEN), (short) (len - HEADER_LEN - EPH_LEN), body, (short) 0);
        Util.arrayFillNonAtomic(w, W_Z, (short) (W_LEN - W_Z), (byte) 0);
        if (n < 0) return -1;                                                         // tag invalid: dropped
        if (Kit.ucmp(msg, (short) 3, w, R_COUNTER, (short) 4) <= 0) return -1;        // replay: dropped
        Util.arrayCopyNonAtomic(msg, (short) 3, w, R_COUNTER, (short) 4);
        JCSystem.beginTransaction();
        writeRecord(slot);
        JCSystem.commitTransaction();
        return n;
    }

    private static final byte M_PENDING = 1 << ST_PENDING, M_ACTIVE = 1 << ST_ACTIVE, M_COOLING = 1 << ST_COOLING;

    private void onSlotStatus(short len) {
        if (openForSlot(len, (byte) (M_PENDING | M_ACTIVE | M_COOLING)) < 1) return;
        short slot = (short) (msg[2] & 0xFF);
        byte status = body[0];
        short entry = catalogEntry(Util.getShort(w, R_NAME));
        ui.text(false);
        if (status == S_READY || status == S_COOLING) {
            w[R_STATUS] = status == S_READY ? ST_ACTIVE : ST_COOLING;
            JCSystem.beginTransaction();
            writeRecord(slot);
            JCSystem.commitTransaction();
            bankByEntry(entry);
            if (status == S_READY) { ui.a(Txt.READY1); bankByEntry(entry); ui.a(Txt.READY2); }
            else { ui.a(Txt.COOL1); bankByEntry(entry); ui.a(Txt.COOL2); }
        } else if (status == S_WAITING_OLD) {
            ui.a(Txt.WAIT_OLD); bankByEntry(entry); ui.a(Txt.DOT);
        } else if (status == S_BLOCKED || status == S_FAILED || status == S_MOVED) {
            revoke(slot);
            if (status == S_BLOCKED) { bankByEntry(entry); ui.a(Txt.BLOCKED1); bankByEntry(entry); ui.a(Txt.DOT); }
            else if (status == S_FAILED) { ui.a(Txt.FAILED1); bankByEntry(entry); ui.a(Txt.FAILED2); }
            else { bankByEntry(entry); ui.a(Txt.MOVED1); bankByEntry(entry); ui.a(Txt.MOVED2); }
        } else {
            return;
        }
        ui.display((short) 0);
    }

    private void revoke(short slot) {
        Util.arrayFillNonAtomic(w, W_REC, RECORD_LEN, (byte) 0);
        w[R_STATUS] = ST_REVOKED;
        JCSystem.beginTransaction();
        writeRecord(slot);
        JCSystem.commitTransaction();
        for (short i = 0; i < PEND_MAX; i++) {                    // codes of a removed bank go too
            short e = (short) (i * ENTRY);
            if (pend[e] != E_FREE && (short) (pend[(short) (e + E_SLOT)] & 0xFF) == slot) wipeEntry(i);
        }
    }

    private void onServiceMessage(short len) {
        short n = openForSlot(len, (byte) (M_ACTIVE | M_COOLING));
        if (n < 0) return;
        short slot = (short) (msg[2] & 0xFF);
        if (msg[1] == T_REVOKE) {
            short entry = catalogEntry(Util.getShort(w, R_NAME));
            revoke(slot);
            ui.text(false); bankByEntry(entry); ui.a(Txt.REMOVED);
            ui.display((short) 0);
            return;
        }
        // OTP body: digits(1) bcd(4) ttl(2) amount(4) currency(1) enc(1) len(1) payee ref(4) [|| bank wording || sig(64)]
        if (n < 18) return;
        short base = (short) (18 + (short) (body[13] & 0xFF));
        if (base > BODY_MAX || n < base) return;
        boolean ownWording = n > base;
        if (ownWording && !checkWording(slot, base, n)) {     // not signed by this slot's bank: the whole message goes
            Util.arrayFillNonAtomic(body, (short) 0, n, (byte) 0);
            return;
        }
        // store in RAM; evict the oldest if full (at most 16)
        short idx = -1, oldest = 0, oldestAge = -1;
        for (short i = 0; i < PEND_MAX; i++) {
            short e = (short) (i * ENTRY);
            if (pend[e] == E_FREE) { idx = i; break; }
            short age = Util.getShort(pend, (short) (e + E_AGE));
            if (age > oldestAge) { oldestAge = age; oldest = i; }
        }
        if (idx < 0) idx = oldest;
        short e = (short) (idx * ENTRY);
        wipeEntry(idx);
        if (ownWording) {                                      // only the newest code keeps its wording (RAM)
            Util.arrayCopyNonAtomic(body, base, wording, (short) 0, (short) (2 + (short) (body[(short) (base + 1)] & 0xFF)));
            v[V_WORD] = (short) (idx + 1);
        }
        pend[e] = E_NEW;
        pend[(short) (e + E_SLOT)] = msg[2];
        Util.arrayCopyNonAtomic(msg, (short) 3, pend, (short) (e + E_COUNTER), (short) 4);
        pend[(short) (e + E_BODY_LEN)] = (byte) base;
        Util.arrayCopyNonAtomic(body, (short) 0, pend, (short) (e + E_BODY), base);
        Util.arrayFillNonAtomic(body, (short) 0, n, (byte) 0);
        if (v[V_FLOW] != F_NONE) return;                          // busy: the code waits in Pending requests
        // Discreet alert: bank name only. "SecureOTP: <bank> request" / "... payment code"
        v[V_ENTRY] = idx;
        v[V_FLOW] = F_ALERT;
        ui.text(false);
        ui.a(Txt.NOTIFY); bankBySlot(slot); ui.a(isPayment(e) ? Txt.PAYMENT_CODE : Txt.REQUEST);
        ui.select();
        ui.text(false); ui.a(Txt.SHOW); ui.item((short) 1);
        ui.text(false); ui.a(Txt.LATER); ui.item((short) 2);
        ui.text(false); ui.a(Txt.NOT_ME); ui.item((short) 3);
        ui.endSelect();
    }

    /**
     * The bank's own wording after the OTP body: enc(1) len(1) text || ECDSA signature by the slot's bank over
     * "SOTP-WORDING" || sim_id || sid || ver || header || body-and-wording. {code} must appear exactly once.
     * Leaves the slot's record in w[W_REC].
     */
    private boolean checkWording(short slot, short base, short n) {
        byte enc = body[base];
        short wl = (short) (body[(short) (base + 1)] & 0xFF);
        if ((short) (base + 2 + wl + 64) != n || wl > WORDING_MAX) return false;
        if (enc != 0 && (enc != 1 || (short) (wl & 1) != 0 || wl > 140)) return false;
        short t = (short) (base + 2), codes = 0;
        for (short i = 0; i < wl; i++) {
            if (enc == 1) { if (body[(short) (t + i)] == 0 && body[(short) (t + i + 1)] == PH_CODE) codes++; i++; }
            else if (body[(short) (t + i)] == PH_CODE) codes++;
        }
        if (codes != 1) return false;
        readRecord(slot);
        short nameIdx = Util.getShort(w, R_NAME);
        if (nameIdx < 0 || nameIdx >= MAX_BANKS) return false;
        short kp = (short) (nameIdx * 65);
        kit.sha256(bankPubs, kp, (short) 65, w, W_TMP);
        if (Util.arrayCompare(w, W_TMP, w, R_HASH, (short) 16) != 0) return false;   // not this slot's bank
        kit.verifyInit(bankPubs, kp);
        kit.verifyUpdate(CTX_WORDING, (short) 0, (short) CTX_WORDING.length);
        kit.verifyUpdate(simId, (short) 0, (short) 8);
        kit.verifyUpdate(w, R_SID, (short) 4);
        kit.verifyUpdate(w, R_VER, (short) 1);
        kit.verifyUpdate(msg, (short) 0, HEADER_LEN);
        kit.verifyUpdate(body, (short) 0, (short) (n - 64));
        Util.arrayCopyNonAtomic(body, (short) (n - 64), w, W_TMP, (short) 64);
        return kit.verifyFinal(w, W_TMP);
    }

    /** The bank's wording with {code}, {amount} and {payee} filled in. */
    private void renderWording(short e, short bo) {
        boolean u = wording[0] == 1;
        short wl = (short) (wording[1] & 0xFF);
        for (short i = 0; i < wl; i++) {
            byte c = wording[(short) (2 + i)];
            byte ph = 0;
            if (u) {
                byte lo = wording[(short) (3 + i)];
                if (c == 0 && lo >= PH_CODE && lo <= PH_PAYEE) ph = lo;
                else ui.ucs2Raw(wording, (short) (2 + i), (short) 2);
                i++;
            } else if (c >= PH_CODE && c <= PH_PAYEE) {
                ph = c;
            } else {
                ui.ch(c);
            }
            if (ph == PH_CODE) code(bo);
            else if (ph == PH_AMOUNT) amount(pend, (short) (bo + 7));
            else if (ph == PH_PAYEE) payee(bo);
        }
    }

    private void wipeEntry(short i) {
        Util.arrayFillNonAtomic(pend, (short) (i * ENTRY), ENTRY, (byte) 0);
        if (v[V_WORD] == (short) (i + 1)) {
            v[V_WORD] = 0;
            Util.arrayFillNonAtomic(wording, (short) 0, (short) wording.length, (byte) 0);
        }
    }

    private boolean isPayment(short e) {
        short b = (short) (e + E_BODY);
        return (pend[(short) (b + 7)] | pend[(short) (b + 8)] | pend[(short) (b + 9)] | pend[(short) (b + 10)]) != 0;
    }

    private void alertChoice(short item) {
        if (item == 1) openPending(v[V_ENTRY]);
        else if (item == 3) notMe(v[V_ENTRY]);
    }

    /** Show a code (or its state) from the alert or from Pending requests. */
    private void openPending(short idx) {
        if (idx < 0 || idx >= PEND_MAX) return;
        short e = (short) (idx * ENTRY);
        byte status = pend[e];
        if (status == E_FREE) return;
        short slot = (short) (pend[(short) (e + E_SLOT)] & 0xFF);
        ui.text(false);
        if (expired(e)) {
            ui.a(Txt.EXPIRED); bankBySlot(slot); ui.a(Txt.FAILED2);
            ui.display((short) 0);
            return;
        }
        if (status == E_REPORTED) {
            ui.a(Txt.ST_REPORTED);
            ui.display((short) 0);
            return;
        }
        if (locked()) {
            ui.a(Txt.LOCKED);
            ui.display((short) 0);
            return;
        }
        v[V_ENTRY] = idx;
        pinPrompt(e, slot);
    }

    /** One screen explains the request and takes the PIN. Amount and payee before the PIN, poisha included. */
    private void pinPrompt(short e, short slot) {
        short b = (short) (e + E_BODY);
        boolean ucs2 = pend[(short) (b + 12)] == 1;
        ui.text(ucs2);
        bankBySlot(slot);
        if (isPayment(e)) {
            ui.a(Txt.PAY); amount(pend, (short) (b + 7)); ui.a(Txt.TO); payee(b); ui.a(Txt.PIN_PAY2);
        } else {
            ui.a(Txt.PIN_SIGNIN);
        }
        ui.getInput(true, (short) 4, (short) 6);
        v[V_FLOW] = F_OTP_PIN;
    }

    private void otpPin(byte[] b, short off, short len) {
        short idx = v[V_ENTRY];
        short e = (short) (idx * ENTRY);
        if (pend[e] == E_FREE) return;                            // wiped meanwhile
        short slot = (short) (pend[(short) (e + E_SLOT)] & 0xFF);
        if (!checkPin(b, off, len)) {
            if (locked()) return;
            pinPrompt(e, slot);                                   // "Wrong PIN. n tries left." then ask again
            v[V_ENTRY] = idx;
            return;
        }
        pend[e] = E_SHOWN;
        short bo = (short) (e + E_BODY);
        boolean ucs2 = pend[(short) (bo + 12)] == 1;
        if (v[V_WORD] == (short) (idx + 1)) {                 // the bank's own signed wording
            ui.text(ucs2 || wording[0] == 1);
            bankBySlot(slot); ui.a(Txt.COLON);
            renderWording(e, bo);
            ui.display((short) 0);
            return;
        }
        ui.text(ucs2);
        code(bo);
        if (isPayment(e)) {
            ui.a(Txt.FOR); amount(pend, (short) (bo + 7)); ui.a(Txt.TO); payee(bo); ui.a(Txt.AT); bankBySlot(slot); ui.a(Txt.NEVER);
        } else {
            ui.a(Txt.CODE1); bankBySlot(slot); ui.a(Txt.CODE2);
        }
        ui.display((short) 0);
    }

    /** Queues "Wrong PIN. n tries left." or "locked" when the PIN is wrong. */
    private boolean checkPin(byte[] b, short off, short len) {
        if (locked()) return false;
        if (len >= 4 && len <= 6 && pin.check(b, off, (byte) len)) return true;
        ui.text(false);
        if (pin.getTriesRemaining() == 0) {
            ui.a(Txt.LOCKED);
        } else {
            ui.a(Txt.WRONG_PIN); ui.num(pin.getTriesRemaining()); ui.a(Txt.TRIES_LEFT);
        }
        ui.display((short) 0);
        return false;
    }

    private boolean locked() {
        return pinSet && pin.getTriesRemaining() == 0;
    }

    private boolean expired(short e) {
        short ttl = Util.getShort(pend, (short) (e + E_BODY + 5));
        return Util.getShort(pend, (short) (e + E_AGE)) > ttl;
    }

    /** "I didn't request this": no PIN. FRAUD_REPORT signed by the slot's K_sign. */
    private void notMe(short idx) {
        short e = (short) (idx * ENTRY);
        if (pend[e] == E_FREE) return;
        pend[e] = E_REPORTED;
        short slot = (short) (pend[(short) (e + E_SLOT)] & 0xFF);
        readRecord(slot);
        ui.text(false);
        ui.a(Txt.REPORTED); bankBySlot(slot); ui.a(Txt.REPORTED2);
        ui.display((short) 0);
        // header(06, slot, counter, ts 0) || reason 01 || ref(4) || sig over "SOTP-MO-2"||sim_id||sid||ver||header||body
        Util.arrayFillNonAtomic(w, W_TMP, (short) 4, (byte) 0);
        short p = header(T_FRAUD, (byte) slot, pend, (short) (e + E_COUNTER), w, W_TMP);
        mo[p++] = 1;
        short bo = (short) (e + E_BODY);
        short refOff = (short) (bo + 14 + (pend[(short) (bo + 13)] & 0xFF));
        p = Util.arrayCopyNonAtomic(pend, refOff, mo, p, (short) 4);
        slotScalar(LBL_SIGN, w, R_SID);
        kit.signInit(w, W_SCALAR);
        Util.arrayFillNonAtomic(w, W_SCALAR, (short) 32, (byte) 0);
        kit.signUpdate(CTX_MO2, (short) 0, (short) CTX_MO2.length);
        kit.signUpdate(simId, (short) 0, (short) 8);
        kit.signUpdate(w, R_SID, (short) 4);
        kit.signUpdate(w, R_VER, (short) 1);
        kit.signUpdate(mo, (short) 0, p);
        kit.signFinal(mo, p);
        slotPsk(w, R_SID, R_VER);
        sendMo(appendMac((short) (p + 64)));
    }

    // =====================================================================================================
    // UNLOCK (PROTOCOL 5b): a bank on this card re-verified the customer in person; choose a new PIN
    // =====================================================================================================
    private void onUnlock(short len) {
        if (len != (short) (HEADER_LEN + 129 + MAC_LEN) || v[V_FLOW] != F_NONE) return;
        short slot = (short) (msg[2] & 0xFF);
        readRecord(slot);
        if (w[R_STATUS] != ST_ACTIVE && w[R_STATUS] != ST_COOLING) return;
        slotPsk(w, R_SID, R_VER);
        if (!macOk((short) (HEADER_LEN + 129))) return;
        if (Kit.ucmp(msg, (short) 3, w, R_COUNTER, (short) 4) <= 0) return;
        kit.sha256(msg, HEADER_LEN, (short) 65, w, W_TMP);
        if (Util.arrayCompare(w, W_TMP, w, R_HASH, (short) 16) != 0) return;       // not this slot's bank
        kit.verifyInit(msg, HEADER_LEN);
        kit.verifyUpdate(CTX_UNLOCK2, (short) 0, (short) CTX_UNLOCK2.length);
        kit.verifyUpdate(simId, (short) 0, (short) 8);
        kit.verifyUpdate(msg, (short) 2, (short) 5);                                  // slot || counter
        Util.arrayCopyNonAtomic(msg, (short) (HEADER_LEN + 65), w, W_TMP, (short) 64);
        if (!kit.verifyFinal(w, W_TMP)) return;
        Util.arrayCopyNonAtomic(msg, (short) 3, w, R_COUNTER, (short) 4);
        JCSystem.beginTransaction();
        writeRecord(slot);
        JCSystem.commitTransaction();
        ctx[2] = msg[2];
        ui.text(false);
        bankBySlot(slot); ui.a(Txt.UNLOCK1);
        ui.getInput(true, (short) 4, (short) 6);
        v[V_FLOW] = F_UNLOCK_PIN1;
    }

    private void unlockPin1(byte[] b, short off, short len) {
        if (len < 4 || len > 6) return;
        ctx[C_PIN_LEN] = (byte) len;
        Util.arrayCopyNonAtomic(b, off, ctx, C_PIN, len);
        ui.text(false);
        ui.a(Txt.PIN_AGAIN);
        ui.getInput(true, (short) 4, (short) 6);
        v[V_FLOW] = F_UNLOCK_PIN2;
    }

    private void unlockPin2(byte[] b, short off, short len) {
        ui.text(false);
        if (len != ctx[C_PIN_LEN] || Util.arrayCompare(b, off, ctx, C_PIN, len) != 0) {
            ui.a(Txt.PIN_MISMATCH); bankBySlot((short) (ctx[2] & 0xFF)); ui.a(Txt.DOT);
        } else {
            pin.update(ctx, C_PIN, (byte) len);
            pin.resetAndUnblock();
            ui.a(Txt.PIN_CHANGED);
        }
        ui.display((short) 0);
        Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
    }

    // =====================================================================================================
    // HANDOVER (PROTOCOL 6): this is the OLD SIM; the customer approves or rejects moving a bank to a new SIM
    // =====================================================================================================
    private void onHandoverRequest(short len) {
        if (v[V_FLOW] != F_NONE) return;          // busy: the bank can still confirm the move after its own check
        short n = openForSlot(len, (byte) (M_ACTIVE | M_COOLING));
        // body: kind(1) || new endpoint id(8) || H16(new sign_pub)(16) || enc(1) len(1) label
        if (n < 27 || body[0] != EP_SIM) { Util.arrayFillNonAtomic(body, (short) 0, (short) body.length, (byte) 0); return; }
        short tlen = (short) (body[26] & 0xFF);
        if (tlen > LBL_MAX || (short) (27 + tlen) > n) { Util.arrayFillNonAtomic(body, (short) 0, (short) body.length, (byte) 0); return; }
        ctx[H_SLOT] = msg[2];
        Util.arrayCopyNonAtomic(msg, (short) 3, ctx, H_CTR, (short) 4);
        Util.arrayCopyNonAtomic(body, (short) 0, ctx, H_BODY, (short) 25);
        Util.arrayCopyNonAtomic(body, (short) 25, ctx, H_LBL, (short) (2 + tlen));
        Util.arrayFillNonAtomic(body, (short) 0, (short) body.length, (byte) 0);
        // "<bank>: move SecureOTP to a new SIM?"  [Approve move] [I didn't request this]
        ui.text(ctx[H_LBL] == 1);
        bankBySlot((short) (ctx[H_SLOT] & 0xFF)); ui.a(Txt.MOVE_Q); label(); ui.a(Txt.Q);
        ui.select();
        ui.text(false); ui.a(Txt.APPROVE_MOVE); ui.item((short) 1);
        ui.text(false); ui.a(Txt.NOT_ME); ui.item((short) 2);
        ui.endSelect();
        v[V_FLOW] = F_MOVE;
    }

    private void label() {
        short l = (short) (ctx[(short) (H_LBL + 1)] & 0xFF);
        if (ctx[H_LBL] == 1) ui.ucs2Raw(ctx, (short) (H_LBL + 2), l);
        else ui.a(ctx, (short) (H_LBL + 2), l);
    }

    private void moveChoice(short item) {
        if (item == 2) {                          // not me: no PIN needed to say no
            handoverRespond(DECISION_NOT_ME);
        } else if (item == 1) {
            if (locked()) {
                ui.text(false); ui.a(Txt.LOCKED); ui.display((short) 0);
                Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
                return;
            }
            movePinPrompt();
        }
    }

    /** "Approve moving <bank> to a new SIM. Enter your SecureOTP PIN." */
    private void movePinPrompt() {
        ui.text(ctx[H_LBL] == 1);
        ui.a(Txt.PIN_MOVE1); bankBySlot((short) (ctx[H_SLOT] & 0xFF)); ui.a(Txt.TO); label(); ui.a(Txt.PIN_MOVE3);
        ui.getInput(true, (short) 4, (short) 6);
        v[V_FLOW] = F_MOVE_PIN;
    }

    private void movePin(byte[] b, short off, short len) {
        if (!checkPin(b, off, len)) {
            if (locked()) { Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0); return; }
            movePinPrompt();                      // "Wrong PIN. n tries left." then ask again
            return;
        }
        handoverRespond(DECISION_APPROVE);
    }

    /**
     * HANDOVER_RESPONSE = header(0F, slot, counter of the request, ts 0) || decision || signature by the slot's K_sign
     * over "SOTP-HANDOVER" || sim_id || sid || ver || counter || request body[0..25] || decision.
     * The bank stays on this SIM until the bank confirms the move (SLOT_STATUS MOVED).
     */
    private void handoverRespond(byte decision) {
        short slot = (short) (ctx[H_SLOT] & 0xFF);
        readRecord(slot);
        if (w[R_STATUS] != ST_ACTIVE && w[R_STATUS] != ST_COOLING) {
            Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
            return;
        }
        ui.text(false);
        if (decision == DECISION_APPROVE) { ui.a(Txt.MOVE_SENT1); bankBySlot(slot); ui.a(Txt.MOVE_SENT2); }
        else { ui.a(Txt.MOVE_BLOCKED1); bankBySlot(slot); ui.a(Txt.MOVE_BLOCKED2); }
        ui.display((short) 0);
        Util.arrayFillNonAtomic(w, W_TMP, (short) 4, (byte) 0);
        short p = header(T_HANDOVER_RESP, (byte) slot, ctx, H_CTR, w, W_TMP);
        mo[p++] = decision;
        slotScalar(LBL_SIGN, w, R_SID);
        kit.signInit(w, W_SCALAR);
        Util.arrayFillNonAtomic(w, W_SCALAR, (short) 32, (byte) 0);
        kit.signUpdate(CTX_HANDOVER, (short) 0, (short) CTX_HANDOVER.length);
        kit.signUpdate(simId, (short) 0, (short) 8);
        kit.signUpdate(w, R_SID, (short) 4);
        kit.signUpdate(w, R_VER, (short) 1);
        kit.signUpdate(ctx, H_CTR, (short) 4);
        kit.signUpdate(ctx, H_BODY, (short) 25);
        kit.signUpdate(mo, (short) (p - 1), (short) 1);
        kit.signFinal(mo, p);
        Util.arrayFillNonAtomic(ctx, (short) 0, C_LEN, (byte) 0);
        slotPsk(w, R_SID, R_VER);
        sendMo(appendMac((short) (p + 64)));
    }

    // =====================================================================================================
    // SIM menu: Pending requests, Settings
    // =====================================================================================================
    private void mainChoice(short item) {
        if (item == 1) {
            ui.text(false);
            if (heldCodes() == 0) {
                ui.a(Txt.NO_PENDING);
                ui.display((short) 0);
                return;
            }
            ui.a(Txt.PENDING_TITLE);
            ui.select();
            for (short i = 0; i < PEND_MAX; i++) {
                short e = (short) (i * ENTRY);
                if (pend[e] == E_FREE) continue;
                // "<bank> sign-in: waiting for you"
                ui.text(false);
                bankBySlot((short) (pend[(short) (e + E_SLOT)] & 0xFF));
                ui.a(isPayment(e) ? Txt.PAYMENT_KIND : Txt.SIGNIN_KIND);
                if (expired(e)) ui.a(Txt.ST_EXPIRED);
                else if (pend[e] == E_NEW) ui.a(Txt.ST_NEW);
                else if (pend[e] == E_SHOWN) ui.a(Txt.ST_SHOWN);
                else ui.a(Txt.ST_REPORTED);
                ui.item((short) (i + 1));
            }
            ui.endSelect();
            v[V_FLOW] = F_PENDING;
        } else if (item == 2) {
            ui.text(false);
            if (!pinSet || locked()) {
                ui.a(pinSet ? Txt.LOCKED : Txt.NO_PENDING);
                ui.display((short) 0);
                return;
            }
            ui.a(Txt.PIN_SETTINGS);
            ui.getInput(true, (short) 4, (short) 6);
            v[V_FLOW] = F_SET_PIN;
        }
    }

    private void settingsPin(byte[] b, short off, short len) {
        if (!checkPin(b, off, len)) return;
        ui.text(false);
        ui.a(Txt.SET_KEEP);
        ui.select();
        ui.text(false); ui.a(Txt.KP_5); ui.item((short) 1);
        ui.text(false); ui.a(Txt.KP_10); ui.item((short) 2);
        ui.endSelect();
        v[V_FLOW] = F_SET_KEEP;
    }

    private void settingsKeep(short item) {
        if (item != 1 && item != 2) return;
        keepMinutes = (byte) (item == 1 ? 5 : 10);
        ui.text(false);
        ui.a(Txt.SAVED);
        ui.display((short) 0);
    }

    private short heldCodes() {
        short n = 0;
        for (short i = 0; i < PEND_MAX; i++) if (pend[(short) (i * ENTRY)] != E_FREE) n++;
        return n;
    }

    // =====================================================================================================
    // Helpers: keys, records, catalog, text, MO SMS
    // =====================================================================================================
    /** w[W_SCALAR] = HKDF(card_secret, label || sid(4) || ver(1), 40) mod (n-1) + 1, sid/ver at src[off]. */
    private void slotScalar(byte[] label, byte[] src, short off) {
        short ip = Util.arrayCopyNonAtomic(label, (short) 0, w, W_INFO, (short) label.length);
        ip = Util.arrayCopyNonAtomic(src, off, w, ip, (short) 4);
        // key version: right after sid in a header (off + 4), at R_VER in a record (off + 5)
        w[ip++] = src[(short) (off + (src == w ? R_VER - R_SID : 4))];
        kit.hkdf(null, (short) 0, (short) 0, cardSecret, (short) 0, (short) 32, w, W_INFO, (short) (ip - W_INFO),
                w, W_TMP, (short) 40);
        kit.scalarFrom40(w, W_TMP, w, W_SCALAR);
        Util.arrayFillNonAtomic(w, W_TMP, (short) 40, (byte) 0);
    }

    /** w[W_PSK] = HKDF-SHA-384(sim psk, "SOTP v3 slot psk" || sid(4) || ver(1), 32). Uses w[W_TMP..]. */
    private void slotPsk(byte[] src, short sidOff, short verOff) {
        short ip = Util.arrayCopyNonAtomic(LBL_SLOT_PSK, (short) 0, w, W_TMP, (short) LBL_SLOT_PSK.length);
        ip = Util.arrayCopyNonAtomic(src, sidOff, w, ip, (short) 4);
        w[ip++] = src[verOff];
        kit.hkdf384(null, (short) 0, (short) 0, simPsk, (short) 0, (short) 32, w, W_TMP, (short) (ip - W_TMP),
                w, W_PSK, (short) 32);
    }

    /** True if msg[len..len+16] = HMAC-SHA-384(slot psk at W_PSK, "SOTP-MAC" || sim_id || msg[0..len])[0..16]. */
    private boolean macOk(short len) {
        kit.hmac384Init(w, W_PSK, (short) 32);
        kit.hmac384Update(CTX_MAC, (short) 0, (short) CTX_MAC.length);
        kit.hmac384Update(simId, (short) 0, (short) 8);
        kit.hmac384Update(msg, (short) 0, len);
        kit.hmac384Final(w, W_TMP);
        short diff = 0;
        for (short i = 0; i < MAC_LEN; i++) diff |= (short) ((byte) (w[(short) (W_TMP + i)] ^ msg[(short) (len + i)]) & 0xFF);
        Util.arrayFillNonAtomic(w, W_TMP, (short) 48, (byte) 0);
        Util.arrayFillNonAtomic(w, W_PSK, (short) 32, (byte) 0);
        return diff == 0;
    }

    /** Appends the MO MAC under the slot psk at W_PSK to mo[0..len]. Returns the new length. */
    private short appendMac(short len) {
        kit.hmac384Init(w, W_PSK, (short) 32);
        kit.hmac384Update(CTX_MAC, (short) 0, (short) CTX_MAC.length);
        kit.hmac384Update(simId, (short) 0, (short) 8);
        kit.hmac384Update(mo, (short) 0, len);
        kit.hmac384Final(w, W_TMP);
        Util.arrayCopyNonAtomic(w, W_TMP, mo, len, MAC_LEN);
        Util.arrayFillNonAtomic(w, W_TMP, (short) 48, (byte) 0);
        Util.arrayFillNonAtomic(w, W_PSK, (short) 32, (byte) 0);
        return (short) (len + MAC_LEN);
    }

    private void readRecord(short index) {
        kit.tableKeystream(index, w, W_KS);
        short base = (short) (index * RECORD_LEN);
        for (short i = 0; i < RECORD_LEN; i++) w[(short) (W_REC + i)] = (byte) (table[(short) (base + i)] ^ w[(short) (W_KS + i)]);
    }

    /** Callers wrap this in a transaction when updating a live record. */
    private void writeRecord(short index) {
        kit.tableKeystream(index, w, W_KS);
        short base = (short) (index * RECORD_LEN);
        for (short i = 0; i < RECORD_LEN; i++) table[(short) (base + i)] = (byte) (w[(short) (W_REC + i)] ^ w[(short) (W_KS + i)]);
    }

    /** Offset of catalog entry nameIdx (its name length byte), or -1. */
    private short catalogEntry(short nameIdx) {
        short count = Util.getShort(catalog, (short) 0);
        if (nameIdx < 0 || nameIdx >= count) return -1;
        short p = 2;
        for (short i = 0; i < nameIdx; i++) p = (short) ((short) (p + 17) + (short) (catalog[p] & 0xFF));
        return p;
    }

    private void bankByEntry(short entry) {
        if (entry < 0) return;
        ui.a(catalog, (short) (entry + 1), (short) (catalog[entry] & 0xFF));
    }

    /** Appends the bank name of the record in w[W_REC]... after reading the slot's record. */
    private void bankBySlot(short slot) {
        readRecord(slot);
        bankByEntry(catalogEntry(Util.getShort(w, R_NAME)));
    }

    private void hint(byte[] b, short off) {
        if ((b[off] | b[(short) (off + 1)] | b[(short) (off + 2)] | b[(short) (off + 3)]) == 0) return;
        ui.a(Txt.ACCT);
        for (short i = 0; i < 4; i++) if (b[(short) (off + i)] != 0) ui.ch(b[(short) (off + i)]);
    }

    /** "482 615": grouped OTP from the body at pend[bo]. */
    private void code(short bo) {
        short n = (short) (pend[bo] & 0xFF);
        short half = (short) ((n == 6 || n == 8) ? n / 2 : 0);
        for (short i = 0; i < n; i++) {
            if (half > 0 && i == half) ui.ch((byte) ' ');
            short vv = (short) (pend[(short) ((short) (bo + 1) + (short) (i / 2))] & 0xFF);
            ui.ch((byte) ('0' + (short) ((short) (i & 1) == 0 ? (short) ((short) (vv >> 4) & 0x0F) : (short) (vv & 0x0F))));
        }
    }

    private void payee(short bo) {
        short len = (short) (pend[(short) (bo + 13)] & 0xFF);
        if (pend[(short) (bo + 12)] == 1) ui.ucs2Raw(pend, (short) (bo + 14), len);
        else ui.a(pend, (short) (bo + 14), len);
    }

    /** "Tk 1,250.75" from a 4-byte amount in poisha. Short arithmetic only. */
    private void amount(byte[] src, short off) {
        Util.arrayCopyNonAtomic(src, off, w, W_TMP, (short) 4);
        short nd = 0;
        short dig = (short) (W_TMP + 8);                 // reversed digits at w[dig..]
        do {
            short rem = 0;
            for (short i = 0; i < 4; i++) {
                short cur = (short) ((short) (rem << 8) | (short) (w[(short) (W_TMP + i)] & 0xFF));
                w[(short) (W_TMP + i)] = (byte) (cur / 10);
                rem = (short) (cur % 10);
            }
            w[(short) (dig + nd)] = (byte) rem;
            nd++;
        } while ((w[W_TMP] | w[(short) (W_TMP + 1)] | w[(short) (W_TMP + 2)] | w[(short) (W_TMP + 3)]) != 0);
        while (nd < 3) w[(short) (dig + nd++)] = 0;
        ui.a(Txt.TK);
        short taka = (short) (nd - 2);
        for (short i = (short) (nd - 1); i >= 2; i--) {
            ui.ch((byte) ('0' + w[(short) (dig + i)]));
            short left = (short) (i - 2);
            if (left > 0 && (short) (left % 3) == 0) ui.ch((byte) ',');
        }
        if (taka == 0) ui.ch((byte) '0');
        ui.ch((byte) '.');
        ui.ch((byte) ('0' + w[(short) (dig + 1)]));
        ui.ch((byte) ('0' + w[dig]));
        Util.arrayFillNonAtomic(w, W_TMP, (short) 24, (byte) 0);
    }

    /** Writes an 11-byte SOP header into mo. Returns 11. */
    private short header(byte type, byte slot, byte[] ctr, short cOff, byte[] ts, short tOff) {
        mo[0] = VERSION;
        mo[1] = type;
        mo[2] = slot;
        Util.arrayCopyNonAtomic(ctr, cOff, mo, (short) 3, (short) 4);
        Util.arrayCopyNonAtomic(ts, tOff, mo, (short) 7, (short) 4);
        return HEADER_LEN;
    }

    /** Sends mo[0..len] to the SecureOTP short code as SMS-SUBMIT TPDU(s), 8-bit data, concatenated if needed. */
    private void sendMo(short len) {
        short addrLen = (short) (2 + (short) ((short) ((short) (shortCode[0] & 0xFF) + 1) / 2));
        // build each TPDU in w (the SOP message is in mo)
        if (len <= 140) {
            short p = submitHead((byte) 0x01, addrLen, len);
            p = Util.arrayCopyNonAtomic(mo, (short) 0, w, p, len);
            ui.sendSms(w, (short) 0, p);
        } else {
            smsRef++;
            short room = 134, total = (short) ((short) ((short) (len + room) - 1) / room);
            for (short seq = 1; seq <= total; seq++) {
                short from = (short) ((short) (seq - 1) * room);
                short n = (short) (len - from);
                if (n > room) n = room;
                short p = submitHead((byte) 0x41, addrLen, (short) (n + 6));
                w[p++] = 5; w[p++] = 0; w[p++] = 3; w[p++] = smsRef; w[p++] = (byte) total; w[p++] = (byte) seq;
                p = Util.arrayCopyNonAtomic(mo, from, w, p, n);
                ui.sendSms(w, (short) 0, p);
            }
        }
        Util.arrayFillNonAtomic(w, (short) 0, W_LEN, (byte) 0);
        Util.arrayFillNonAtomic(mo, (short) 0, (short) mo.length, (byte) 0);
    }

    private short submitHead(byte first, short addrLen, short udl) {
        short p = 0;
        w[p++] = first;                 // SMS-SUBMIT, UDHI if 0x40
        w[p++] = 0;                     // message reference (the handset sets it)
        p = Util.arrayCopyNonAtomic(shortCode, (short) 0, w, p, addrLen);
        w[p++] = 0x00;                  // PID
        w[p++] = 0x04;                  // DCS 8-bit
        w[p++] = (byte) udl;
        return p;
    }
}
