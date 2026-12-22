package bd.secureotp.uiccsim;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import com.licel.jcardsim.base.SimulatorRuntime;
import com.licel.jcardsim.base.UiccSimAccess;
import com.licel.jcardsim.base.Simulator;

import javacard.framework.AID;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import uicc.toolkit.EnvelopeHandler;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveResponseHandler;
import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;

/**
 * A simulated UICC: jCardSim for the applets, plus the parts of the card OS and the ETSI TS 102 241 toolkit
 * framework that a SIM Toolkit applet relies on. A terminal (a phone, or a test) talks to it with the real
 * APDUs of TS 102 221 / TS 102 223:
 * <ul>
 *   <li>TERMINAL PROFILE (80 10): answered with SET UP MENU for the menu entries the applets registered;</li>
 *   <li>ENVELOPE (80 C2): SMS-PP DOWNLOAD (D1), MENU SELECTION (D3) and TIMER EXPIRATION (D7) become the events
 *       EVENT_FORMATTED_SMS_PP_ENV / EVENT_UNFORMATTED_SMS_PP_ENV, EVENT_MENU_SELECTION and EVENT_TIMER_EXPIRATION,
 *       delivered to processToolkit of the registered applets;</li>
 *   <li>FETCH (80 12) and TERMINAL RESPONSE (80 14): each ProactiveHandler.send() of the applet becomes a 91 xx
 *       status word, the command the terminal fetches, and the response that send() returns.</li>
 * </ul>
 * All other APDUs (SELECT, the lab personalisation commands) go to jCardSim unchanged.
 * <p>
 * Like a card, the applet's processToolkit is suspended inside send() until the terminal answers. The simulator does
 * that with one worker thread per card, handing control back and forth, so only one side runs at a time.
 * <p>
 * Simulator limits, by design: OTA security is not implemented, so only command packets with SPI 00 00 (no
 * ciphering, no MAC, no counter) are accepted, as on the lab cards; concatenated SMS-PP (up to 8 parts) is joined by
 * the "card OS" and given to the applet as one virtual SMS TPDU (TS 102 241 behaviour; check on the target card).
 */
public final class UiccSimulator implements ToolkitConstants {
    private static final ThreadLocal<UiccSimulator> CURRENT = new ThreadLocal<UiccSimulator>();
    private static final long TERMINAL_TIMEOUT_SECONDS = 60;

    private final Simulator sim = new Simulator(new SimulatorRuntime());     // own runtime: new Simulator() shares one
    private final SimulatorRuntime runtime = UiccSimAccess.runtime(sim);
    private final List<Entry> entries = new ArrayList<Entry>();
    private final boolean[] timers = new boolean[9];
    private int nextItemId = 1;
    private final byte[] menuTitle;

    private final Envelope envelope = new Envelope();
    private final Proactive proactive = new Proactive();
    private final Response response = new Response();

    private final ExecutorService worker;
    private final BlockingQueue<Object> toTerminal = new LinkedBlockingQueue<Object>();
    private final BlockingQueue<byte[]> toCard = new LinkedBlockingQueue<byte[]>();
    private boolean busy;
    private byte[] pending;
    private Entry installing;
    private boolean installPhase;
    private volatile Entry active;

    private final Map<Integer, Concat> concat = new HashMap<Integer, Concat>();
    private final List<String> trace = new CopyOnWriteArrayList<String>();
    private volatile Throwable lastError;

    public UiccSimulator() {
        this("SIM Toolkit");
    }

    /** @param menuTitle the alpha identifier of the SET UP MENU the card sends after TERMINAL PROFILE */
    public UiccSimulator(String menuTitle) {
        this.menuTitle = ascii(menuTitle);
        this.worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "uicc-toolkit");
            t.setDaemon(true);
            return t;
        });
    }

    /** The simulator running the applet on this thread (used by the uicc.toolkit *System classes). */
    public static UiccSimulator current() {
        UiccSimulator u = CURRENT.get();
        if (u == null) ToolkitException.throwIt(ToolkitException.HANDLER_NOT_AVAILABLE);
        return u;
    }

    // ------------------------------------------------------------------------------------------ card management
    /**
     * Installs an applet as the card manager would, with install parameters {@code [len AID] AID 00 00}. If the
     * applet registers with the toolkit registry during install, it gets a registry entry with the given TAR
     * (3 bytes, the TS 31.115 toolkit application reference; null for none).
     */
    public synchronized AID install(String aidHex, Class<? extends Applet> applet, String tarHex) {
        byte[] a = hex(aidHex);
        AID aid = new AID(a, (short) 0, (byte) a.length);
        byte[] params = new byte[a.length + 3];
        params[0] = (byte) a.length;
        System.arraycopy(a, 0, params, 1, a.length);
        CURRENT.set(this);
        installPhase = true;
        installing = null;
        try {
            sim.installApplet(aid, applet, params, (short) 0, (byte) params.length);
        } finally {
            installPhase = false;
            CURRENT.remove();
        }
        Entry e = installing;
        installing = null;
        if (e != null) {
            Applet instance = UiccSimAccess.applet(sim, aid);
            Shareable s = instance.getShareableInterfaceObject(null, (byte) 1);
            if (!(s instanceof ToolkitInterface)) {
                throw new IllegalStateException("applet registered with the toolkit but gives no ToolkitInterface for a null client AID");
            }
            e.applet = (ToolkitInterface) s;
            e.tar = tarHex == null ? null : hex(tarHex);
            e.name = applet.getSimpleName();
            entries.add(e);
            trace("install " + e.name + " events=" + e.events + " menu=" + e.menu.size() + " tar=" + tarHex);
        }
        return aid;
    }

    /** Selects an applet on the basic channel (for the lab personalisation APDUs). */
    public synchronized void select(AID aid) {
        sim.selectApplet(aid);
    }

    /** Lines describing what the framework did (installs, events, proactive commands), for tests and debugging. */
    public List<String> trace() {
        return Collections.unmodifiableList(trace);
    }

    /** The last exception an applet threw out of processToolkit, or null. */
    public Throwable lastError() {
        return lastError;
    }

    /** Menu entries (item id to text) in SET UP MENU order. */
    public synchronized Map<Integer, String> menu() {
        Map<Integer, String> m = new java.util.LinkedHashMap<Integer, String>();
        for (Entry e : entries) for (MenuItem i : e.menu) if (i.enabled) m.put(i.id, new String(i.text, java.nio.charset.StandardCharsets.ISO_8859_1));
        return m;
    }

    // ------------------------------------------------------------------------------------------ APDU interface
    /** One APDU from the terminal; returns response data and status word. */
    public synchronized byte[] transmit(byte[] apdu) {
        int cla = apdu[0] & 0xFF, ins = apdu[1] & 0xFF;
        if (cla != 0x80 || (ins != 0x10 && ins != 0xC2 && ins != 0x12 && ins != 0x14)) return sim.transmitCommand(apdu);
        int lc = apdu.length > 5 ? apdu[4] & 0xFF : 0;
        byte[] data = new byte[lc];
        System.arraycopy(apdu, 5, data, 0, lc);
        switch (ins) {
            case 0x10: return terminalProfile();
            case 0xC2: return envelope(data);
            case 0x12: return fetch();
            default: return terminalResponse(data);
        }
    }

    private byte[] terminalProfile() {
        if (busy) return sw(0x9300);
        final List<MenuItem> items = new ArrayList<MenuItem>();
        for (Entry e : entries) for (MenuItem i : e.menu) if (i.enabled) items.add(i);
        if (items.isEmpty()) return sw(0x9000);
        return session(new Runnable() {
            @Override public void run() {
                proactive.init(PRO_CMD_SET_UP_MENU, (byte) 0, DEV_ID_TERMINAL);
                proactive.appendTLV((byte) (TAG_ALPHA_IDENTIFIER | TAG_SET_CR), menuTitle, (short) 0, (short) menuTitle.length);
                for (MenuItem i : items) {
                    byte[] v = new byte[i.text.length + 1];
                    v[0] = (byte) i.id;
                    System.arraycopy(i.text, 0, v, 1, i.text.length);
                    proactive.appendTLV((byte) (TAG_ITEM | TAG_SET_CR), v, (short) 0, (short) v.length);
                }
                proactive.send();
            }
        });
    }

    private byte[] fetch() {
        if (pending == null) return sw(0x6F00);
        trace("FETCH " + hexOf(pending));
        return concat(pending, sw(0x9000));
    }

    private byte[] terminalResponse(byte[] tr) {
        if (pending == null) return sw(0x9000);
        trace("TERMINAL RESPONSE " + hexOf(tr));
        pending = null;
        toCard.add(tr);
        return next();
    }

    private byte[] envelope(byte[] data) {
        if (busy) return sw(0x9300);                              // a proactive session is running: SIM busy
        if (data.length < 2) return sw(0x6700);
        byte tag = data[0];
        int l = data[1] & 0xFF, v = 2;
        if (l == 0x81) { l = data[2] & 0xFF; v = 3; }
        if (v + l > data.length) return sw(0x6700);
        byte[] value = new byte[l];
        System.arraycopy(data, v, value, 0, l);
        trace("ENVELOPE " + hexOf(data));
        if (tag == BTAG_SMS_PP_DOWNLOAD) return smsPp(value);
        if (tag == BTAG_MENU_SELECTION) {
            TlvBuffer b = new TlvBuffer();
            b.load(value, 0, value.length);
            int[] it = b.find(TAG_ITEM_IDENTIFIER, 1);
            if (it == null) return sw(0x6A80);
            int id = value[it[0]] & 0xFF;
            for (Entry e : entries) for (MenuItem i : e.menu) {
                if (i.id == id && i.enabled) return dispatch(EVENT_MENU_SELECTION, Collections.singletonList(e), tag, value, -1, -1, -1);
            }
            return sw(0x9000);
        }
        if (tag == BTAG_TIMER_EXPIRATION) {
            TlvBuffer b = new TlvBuffer();
            b.load(value, 0, value.length);
            int[] t = b.find(TAG_TIMER_IDENTIFIER, 1);
            if (t == null) return sw(0x6A80);
            int id = value[t[0]] & 0xFF;
            for (Entry e : entries) {
                if (e.timers.contains(id) && e.events.contains(EVENT_TIMER_EXPIRATION)) {
                    return dispatch(EVENT_TIMER_EXPIRATION, Collections.singletonList(e), tag, value, -1, -1, -1);
                }
            }
            return sw(0x9000);
        }
        return sw(0x9000);                                         // other envelopes: nobody registered
    }

    // ------------------------------------------------------------------------------------------ SMS-PP DOWNLOAD
    private static final class Concat {
        byte[][] parts;
        byte[] header;           // TPDU bytes before TP-UDL, from part 1
        boolean formatted;
    }

    private byte[] smsPp(byte[] value) {
        TlvBuffer env = new TlvBuffer();
        env.load(value, 0, value.length);
        int[] f = env.find(TAG_SMS_TPDU, 1);
        if (f == null) return sw(0x6A80);
        byte[] t = new byte[f[1]];
        System.arraycopy(value, f[0], t, 0, t.length);
        int first = t[0] & 0xFF;
        int p = 1 + 2 + ((t[1] & 0xFF) + 1) / 2;                   // originating address
        int udlPos = p + 9;                                        // PID, DCS, SCTS(7)
        if (udlPos >= t.length) return sw(0x6A80);
        int udl = t[udlPos] & 0xFF, ud = udlPos + 1;
        int dataStart = ud;
        boolean cpi = false;
        int ref = -1, total = 1, seq = 1;
        if ((first & 0x40) != 0) {
            int udhl = t[ud] & 0xFF;
            int q = ud + 1, qe = ud + 1 + udhl;
            while (q < qe) {
                int iei = t[q] & 0xFF, il = t[q + 1] & 0xFF;
                if (iei == 0x70) cpi = true;
                else if (iei == 0x00) { ref = t[q + 2] & 0xFF; total = t[q + 3] & 0xFF; seq = t[q + 4] & 0xFF; }
                else if (iei == 0x08) { ref = 0x10000 | ((t[q + 2] & 0xFF) << 8) | (t[q + 3] & 0xFF); total = t[q + 4] & 0xFF; seq = t[q + 5] & 0xFF; }
                q += 2 + il;
            }
            dataStart = qe;
        }
        int dataEnd = Math.min(t.length, ud + udl);
        byte[] part = new byte[Math.max(0, dataEnd - dataStart)];
        System.arraycopy(t, dataStart, part, 0, part.length);

        if (total <= 1) {
            if (!cpi) return dispatchUnformatted(value);
            return formatted(value, t, part, dataStart, udlPos);
        }
        if (total > 8 || seq < 1 || seq > total) return sw(0x6A80);
        Concat c = concat.get(ref);
        if (c == null || c.parts.length != total) {
            c = new Concat();
            c.parts = new byte[total][];
            concat.put(ref, c);
        }
        c.parts[seq - 1] = part;
        if (seq == 1) {
            c.formatted = cpi;
            c.header = new byte[udlPos];
            System.arraycopy(t, 0, c.header, 0, udlPos);
        }
        for (byte[] x : c.parts) if (x == null) return sw(0x9000);   // wait for the other parts
        concat.remove(ref);
        if (!c.formatted) return dispatchUnformatted(value);
        int n = 0;
        for (byte[] x : c.parts) n += x.length;
        byte[] cp = new byte[n];
        n = 0;
        for (byte[] x : c.parts) { System.arraycopy(x, 0, cp, n, x.length); n += x.length; }
        // virtual TPDU: part 1's header with UDHI, UDL (low byte only when over 255), UDH = 02 70 00, command packet
        byte[] vt = new byte[c.header.length + 1 + 3 + cp.length];
        System.arraycopy(c.header, 0, vt, 0, c.header.length);
        vt[0] |= 0x40;
        vt[c.header.length] = (byte) (3 + cp.length);
        vt[c.header.length + 1] = 0x02;
        vt[c.header.length + 2] = 0x70;
        vt[c.header.length + 3] = 0x00;
        System.arraycopy(cp, 0, vt, c.header.length + 4, cp.length);
        trace("joined " + total + " SMS-PP parts, command packet " + cp.length + " bytes");
        return formatted(value, vt, cp, c.header.length + 4, c.header.length);
    }

    /** Checks the command packet (TS 31.115) and triggers EVENT_FORMATTED_SMS_PP_ENV for the applets with its TAR. */
    private byte[] formatted(byte[] envValue, byte[] tpdu, byte[] cp, int cpOffsetInTpdu, int tpudl) {
        if (cp.length < 16) return sw(0x6A80);
        int cpl = ((cp[0] & 0xFF) << 8) | (cp[1] & 0xFF);
        int chl = cp[2] & 0xFF;
        if (cp[3] != 0 || cp[4] != 0) {
            trace("command packet with SPI " + hexOf(new byte[] {cp[3], cp[4]}) + " refused: the simulator has no OTA keys (lab SPI 00 00 only)");
            return sw(0x6982);
        }
        int pcntr = cp[15] & 0xFF;
        int securedLen = cpl - 1 - chl - pcntr;
        if (2 + cpl > cp.length || securedLen < 0) return sw(0x6A80);
        List<Entry> targets = new ArrayList<Entry>();
        for (Entry e : entries) {
            if (e.events.contains(EVENT_FORMATTED_SMS_PP_ENV) && e.tar != null
                    && e.tar[0] == cp[7] && e.tar[1] == cp[8] && e.tar[2] == cp[9]) targets.add(e);
        }
        if (targets.isEmpty()) {
            trace("no applet for TAR " + hexOf(new byte[] {cp[7], cp[8], cp[9]}));
            return sw(0x6A88);
        }
        // the handler holds the envelope's TLVs, with the (virtual) TPDU in place of the received one
        TlvBuffer out = new TlvBuffer();
        int p = 0;
        while (p + 1 < envValue.length) {
            byte tag = envValue[p];
            int l = envValue[p + 1] & 0xFF, v = p + 2;
            if (l == 0x81) { l = envValue[v] & 0xFF; v++; }
            if ((tag & 0x7F) == TAG_SMS_TPDU) out.appendTlv(tag, tpdu, 0, tpdu.length);
            else out.appendTlv(tag, envValue, v, l);
            p = v + l;
        }
        return dispatch(EVENT_FORMATTED_SMS_PP_ENV, targets, BTAG_SMS_PP_DOWNLOAD, out.bytes(), cpOffsetInTpdu + 3 + chl, securedLen, tpudl);
    }

    private byte[] dispatchUnformatted(byte[] value) {
        List<Entry> targets = new ArrayList<Entry>();
        for (Entry e : entries) if (e.events.contains(EVENT_UNFORMATTED_SMS_PP_ENV)) targets.add(e);
        if (targets.isEmpty()) return sw(0x9000);
        return dispatch(EVENT_UNFORMATTED_SMS_PP_ENV, targets, BTAG_SMS_PP_DOWNLOAD, value, -1, -1, -1);
    }

    // ------------------------------------------------------------------------------------------ sessions
    private byte[] dispatch(final short event, final List<Entry> targets, final byte tag, final byte[] handler,
            final int securedOff, final int securedLen, final int tpudl) {
        return session(new Runnable() {
            @Override public void run() {
                for (Entry e : targets) {
                    envelope.set(tag, handler, securedOff, securedLen, tpudl);
                    active = e;
                    trace("processToolkit(" + eventName(event) + ") -> " + e.name);
                    try {
                        e.applet.processToolkit(event);
                    } finally {
                        active = null;
                    }
                }
            }
        });
    }

    /** Runs framework or applet code on the worker and returns the first status word for the terminal. */
    private byte[] session(final Runnable job) {
        busy = true;
        worker.execute(new Runnable() {
            @Override public void run() {
                worker0 = Thread.currentThread();
                UiccSimAccess.bind(runtime);
                CURRENT.set(UiccSimulator.this);
                Object done;
                try {
                    job.run();
                    done = 0x9000;
                } catch (ISOException e) {
                    lastError = e;
                    done = e.getReason() & 0xFFFF;
                    trace("applet threw ISOException " + Integer.toHexString(e.getReason() & 0xFFFF));
                } catch (Throwable t) {
                    lastError = t;
                    done = 0x6F00;
                    trace("applet threw " + t);
                }
                toTerminal.add(done);
            }
        });
        return next();
    }

    /** Waits for the worker: a proactive command (91 xx) or the end of processing. */
    private byte[] next() {
        Object o;
        try {
            o = toTerminal.poll(TERMINAL_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
        if (o == null) throw new IllegalStateException("the applet did not finish or send a proactive command within " + TERMINAL_TIMEOUT_SECONDS + " s");
        if (o instanceof byte[]) {
            pending = (byte[]) o;
            return sw(0x9100 | (pending.length & 0xFF));
        }
        busy = false;
        return sw((Integer) o);
    }

    /** Called on the worker by ProactiveHandler.send(): hands the command to the terminal and waits for its answer. */
    private byte sendAndWait(byte[] command) {
        toTerminal.add(command);
        byte[] tr;
        try {
            tr = toCard.poll(TERMINAL_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
        if (tr == null) throw new IllegalStateException("no TERMINAL RESPONSE within " + TERMINAL_TIMEOUT_SECONDS + " s");
        response.load(tr, 0, tr.length);
        int[] r = response.find(TAG_RESULT, 1);
        return r == null || r[1] < 1 ? RES_ERROR_TERMINAL_UNABLE_PROCESS_COMMAND : response.data[r[0]];
    }

    // ------------------------------------------------------------------------------------------ handlers
    public ToolkitRegistry getEntryRegistry() {
        if (active != null) return active;
        if (installPhase) {
            if (installing == null) installing = new Entry();
            return installing;
        }
        ToolkitException.throwIt(ToolkitException.REGISTRY_ERROR);
        return null;
    }

    public EnvelopeHandler getEnvelopeHandler() {
        if (!envelope.valid) ToolkitException.throwIt(ToolkitException.HANDLER_NOT_AVAILABLE);
        return envelope;
    }

    public ProactiveHandler getProactiveHandler() {
        if (Thread.currentThread() != workerThread()) ToolkitException.throwIt(ToolkitException.HANDLER_NOT_AVAILABLE);
        return proactive;
    }

    public ProactiveResponseHandler getProactiveResponseHandler() {
        if (!response.valid()) ToolkitException.throwIt(ToolkitException.HANDLER_NOT_AVAILABLE);
        return response;
    }

    private volatile Thread worker0;

    private Thread workerThread() {
        return worker0;
    }

    private static final class MenuItem {
        int id;
        byte[] text;
        boolean enabled = true;
    }

    private final class Entry implements ToolkitRegistry {
        ToolkitInterface applet;
        byte[] tar;
        String name;
        final Set<Short> events = new HashSet<Short>();
        final List<MenuItem> menu = new ArrayList<MenuItem>();
        final Set<Integer> timers = new HashSet<Integer>();

        @Override public void setEvent(short event) {
            if (event == EVENT_TIMER_EXPIRATION && timers.isEmpty()) ToolkitException.throwIt(ToolkitException.EVENT_NOT_SUPPORTED);
            events.add(event);
        }

        @Override public void clearEvent(short event) {
            events.remove(event);
        }

        @Override public boolean isEventSet(short event) {
            return events.contains(event);
        }

        @Override public byte initMenuEntry(byte[] text, short offset, short length, byte nextAction, boolean help,
                byte iconQualifier, short iconId) {
            if (!installPhase) ToolkitException.throwIt(ToolkitException.REGISTRY_ERROR);
            MenuItem i = new MenuItem();
            i.id = nextItemId++;
            i.text = new byte[length];
            System.arraycopy(text, offset, i.text, 0, length);
            menu.add(i);
            events.add(EVENT_MENU_SELECTION);
            return (byte) i.id;
        }

        private MenuItem item(byte id) {
            for (MenuItem i : menu) if (i.id == (id & 0xFF)) return i;
            ToolkitException.throwIt(ToolkitException.MENU_ENTRY_NOT_FOUND);
            return null;
        }

        @Override public void disableMenuEntry(byte id) {
            item(id).enabled = false;
        }

        @Override public void enableMenuEntry(byte id) {
            item(id).enabled = true;
        }

        @Override public byte allocateTimer() {
            for (int i = 1; i < timers().length; i++) {
                if (!timers()[i]) {
                    timers()[i] = true;
                    timers.add(i);
                    return (byte) i;
                }
            }
            ToolkitException.throwIt(ToolkitException.NO_TIMER_AVAILABLE);
            return 0;
        }

        @Override public void releaseTimer(byte id) {
            if (!timers.remove(id & 0xFF)) ToolkitException.throwIt(ToolkitException.INVALID_TIMER_ID);
            timers()[id & 0xFF] = false;
            if (timers.isEmpty()) events.remove(EVENT_TIMER_EXPIRATION);
        }
    }

    private boolean[] timers() {
        return timers;
    }

    private final class Envelope extends TlvBuffer implements EnvelopeHandler {
        boolean valid;
        byte tag;
        int securedOff, securedLen, tpudl;

        void set(byte tag, byte[] tlvs, int securedOff, int securedLen, int tpudl) {
            load(tlvs, 0, tlvs.length);
            this.tag = tag;
            this.securedOff = securedOff;
            this.securedLen = securedLen;
            this.tpudl = tpudl;
            valid = true;
        }

        @Override public byte getEnvelopeTag() {
            return tag;
        }

        @Override public byte getItemIdentifier() {
            int[] f = find(TAG_ITEM_IDENTIFIER, 1);
            if (f == null) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
            return data[f[0]];
        }

        @Override public short getSecuredDataOffset() {
            if (securedOff < 0) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
            return (short) securedOff;
        }

        @Override public short getSecuredDataLength() {
            if (securedLen < 0) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
            return (short) securedLen;
        }

        @Override public short getTPUDLOffset() {
            if (tpudl < 0) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
            return (short) tpudl;
        }
    }

    private final class Proactive extends TlvBuffer implements ProactiveHandler {
        private byte type, qualifier, dest;
        private boolean initialised;

        @Override public void init(byte type, byte qualifier, byte dstDevice) {
            reset();
            this.type = type;
            this.qualifier = qualifier;
            this.dest = dstDevice;
            initialised = true;
        }

        @Override public void clear() {
            reset();
        }

        @Override public void appendArray(byte[] b, short off, short len) {
            append(b, off, len);
        }

        @Override public void appendTLV(byte tag, byte value) {
            appendTlv(tag, new byte[] {value}, 0, 1);
        }

        @Override public void appendTLV(byte tag, short value) {
            appendTlv(tag, new byte[] {(byte) (value >> 8), (byte) value}, 0, 2);
        }

        @Override public void appendTLV(byte tag, byte[] value, short off, short len) {
            appendTlv(tag, value, off, len);
        }

        @Override public byte send() {
            if (!initialised) ToolkitException.throwIt(ToolkitException.HANDLER_NOT_AVAILABLE);
            int bodyLen = 5 + 4 + length;
            if (bodyLen > 0xFF) ToolkitException.throwIt(ToolkitException.HANDLER_OVERFLOW);
            int head = bodyLen < 0x80 ? 2 : 3;
            byte[] cmd = new byte[head + bodyLen];
            int p = 0;
            cmd[p++] = BTAG_PROACTIVE_UICC_COMMAND;
            if (head == 3) cmd[p++] = (byte) 0x81;
            cmd[p++] = (byte) bodyLen;
            cmd[p++] = (byte) 0x81; cmd[p++] = 3; cmd[p++] = 1; cmd[p++] = type; cmd[p++] = qualifier;
            cmd[p++] = (byte) 0x82; cmd[p++] = 2; cmd[p++] = DEV_ID_UICC; cmd[p++] = dest;
            System.arraycopy(data, 0, cmd, p, length);
            trace("send " + commandName(type) + " (" + cmd.length + " bytes)");
            return sendAndWait(cmd);
        }
    }

    private final class Response extends TlvBuffer implements ProactiveResponseHandler {
        private boolean loaded;

        @Override void load(byte[] src, int off, int len) {
            super.load(src, off, len);
            loaded = true;
        }

        boolean valid() {
            return loaded;
        }

        private int[] need(byte tag) {
            int[] f = find(tag, 1);
            if (f == null) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
            return f;
        }

        @Override public byte getGeneralResult() {
            return data[need(TAG_RESULT)[0]];
        }

        @Override public short getAdditionalInformationLength() {
            return (short) (need(TAG_RESULT)[1] - 1);
        }

        @Override public byte getItemIdentifier() {
            return data[need(TAG_ITEM_IDENTIFIER)[0]];
        }

        @Override public short getTextStringLength() {
            int[] f = need(TAG_TEXT_STRING);
            return (short) (f[1] == 0 ? 0 : f[1] - 1);
        }

        @Override public byte getTextStringCodingScheme() {
            int[] f = need(TAG_TEXT_STRING);
            if (f[1] == 0) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
            return data[f[0]];
        }

        @Override public short copyTextString(byte[] dst, short dstOffset) {
            int[] f = need(TAG_TEXT_STRING);
            int n = f[1] == 0 ? 0 : f[1] - 1;
            System.arraycopy(data, f[0] + 1, dst, dstOffset, n);
            return (short) (dstOffset + n);
        }
    }

    // ------------------------------------------------------------------------------------------ helpers
    private static final boolean PRINT = System.getProperty("sotp.uicc.trace") != null;

    /** Records a line; with -Dsotp.uicc.trace also prints it (to follow the toolkit session in a demo or test). */
    private void trace(String s) {
        trace.add(s);
        if (PRINT) System.out.println("[uicc " + Integer.toHexString(System.identityHashCode(this)) + "] " + s);
    }

    private static String eventName(short e) {
        switch (e) {
            case EVENT_FORMATTED_SMS_PP_ENV: return "EVENT_FORMATTED_SMS_PP_ENV";
            case EVENT_UNFORMATTED_SMS_PP_ENV: return "EVENT_UNFORMATTED_SMS_PP_ENV";
            case EVENT_MENU_SELECTION: return "EVENT_MENU_SELECTION";
            case EVENT_TIMER_EXPIRATION: return "EVENT_TIMER_EXPIRATION";
            default: return "event " + e;
        }
    }

    static String commandName(byte type) {
        switch (type) {
            case PRO_CMD_SEND_SHORT_MESSAGE: return "SEND SHORT MESSAGE";
            case PRO_CMD_DISPLAY_TEXT: return "DISPLAY TEXT";
            case PRO_CMD_GET_INPUT: return "GET INPUT";
            case PRO_CMD_SELECT_ITEM: return "SELECT ITEM";
            case PRO_CMD_SET_UP_MENU: return "SET UP MENU";
            case PRO_CMD_TIMER_MANAGEMENT: return "TIMER MANAGEMENT";
            default: return "command " + Integer.toHexString(type & 0xFF);
        }
    }

    private static byte[] sw(int sw) {
        return new byte[] {(byte) (sw >> 8), (byte) sw};
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static byte[] ascii(String s) {
        return s.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    static String hexOf(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02X", x & 0xFF));
        return sb.toString();
    }
}
