package bd.secureotp.smppsim;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Tpdu;

/**
 * A virtual phone with a SIM. Does what a real handset does for SecureOTP:
 * <ul>
 *   <li>an SMS with TP-PID 7F / class 2 goes to the SIM as ENVELOPE (SMS-PP DOWNLOAD), never to the inbox;</li>
 *   <li>other SMS (a bank's plain receipt) go to the inbox;</li>
 *   <li>when the SIM answers 91 xx it fetches the proactive command, shows it to the person, and returns
 *       a TERMINAL RESPONSE; SEND SHORT MESSAGE goes to the network;</li>
 *   <li>the SIM menu entry and the clock (timer expiration) are ENVELOPEs too.</li>
 *   <li>TIMER MANAGEMENT starts a terminal timer; {@link #advance(int)} then sends TIMER EXPIRATION when it runs out,
 *       as a phone does for a real SIM Toolkit applet (the lab applet, which never starts a timer, gets the elapsed
 *       time instead);</li>
 *   <li>SET UP MENU (after {@link #powerOn()}) is remembered as the phone's SIM menu.</li>
 * </ul>
 */
public final class Handset {
    private final String msisdn;
    private final ApduChannel card;
    private final HandsetUser user;
    private Consumer<byte[]> network = t -> {};
    private int refuseSms;
    private final List<String> inbox = new ArrayList<>();
    private final String smscAddress;
    private final Map<Integer, Integer> timers = new TreeMap<>();      // terminal timers: id -> seconds left
    private final Map<Integer, Integer> timerStart = new TreeMap<>();  // id -> seconds it was started with
    private boolean timersUsed;
    private final Map<Integer, String> simMenu = new LinkedHashMap<>();
    private Consumer<byte[]> commandTrace = c -> {};

    public Handset(String msisdn, ApduChannel card, HandsetUser user) {
        this(msisdn, card, user, "+8801700000000");
    }

    public Handset(String msisdn, ApduChannel card, HandsetUser user, String smscAddress) {
        this.msisdn = msisdn;
        this.card = card;
        this.user = user;
        this.smscAddress = smscAddress;
    }

    public String msisdn() {
        return msisdn;
    }

    /** Where SEND SHORT MESSAGE TPDUs go (the SMSC). */
    public void connect(Consumer<byte[]> moToNetwork) {
        this.network = moToNetwork;
    }

    /** Sees every proactive command the phone fetches (for tests that compare cards). */
    public void traceCommands(Consumer<byte[]> trace) {
        this.commandTrace = trace;
    }

    /** The SIM menu from SET UP MENU (item id to text); empty until {@link #powerOn()} with a toolkit SIM. */
    public synchronized Map<Integer, String> simMenu() {
        return new LinkedHashMap<>(simMenu);
    }

    /** Switch-on: TERMINAL PROFILE, after which a toolkit SIM sends SET UP MENU. */
    public synchronized int powerOn() {
        return run(Hex.decode("801000000AFFFFFFFF7F0000DFFF00"));
    }

    public synchronized List<String> inbox() {
        return new ArrayList<>(inbox);
    }

    /** An SMS-DELIVER TPDU arrives over the air. */
    public synchronized void receiveSms(byte[] deliverTpdu) {
        Tpdu.Deliver d = Tpdu.parseDeliver(deliverTpdu);
        if (d.pid() == Tpdu.PID_USIM_DATA_DOWNLOAD) {
            run(Tpdu.envelopeSmsPp(deliverTpdu, smscAddress));
        } else {
            inbox.add(d.text());
        }
    }

    /** The network will refuse the next SMS from the SIM, this many of them. */
    public synchronized void refuseSms(int count) {
        refuseSms = count;
    }

    /** The person writes an ordinary SMS in the phone's Messages screen. */
    public synchronized void sendText(String to, String text) {
        network.accept(Tpdu.submitText7(to, text));
    }

    /** The person opens SecureOTP in the SIM menu. */
    public synchronized void openSimMenu() {
        run(Hex.decode("80C2000009D30782020181900101"));
    }

    /**
     * Time passes. With a SIM that started terminal timers (TIMER MANAGEMENT), each timer that runs out gets its
     * TIMER EXPIRATION envelope, in order, and the SIM may start it again. With the lab applet, which keeps no
     * terminal timer, one TIMER EXPIRATION envelope carries the elapsed time (lab simplification).
     */
    public synchronized void advance(int seconds) {
        if (timersUsed) {
            int left = seconds;
            while (!timers.isEmpty()) {
                Map.Entry<Integer, Integer> next = timers.entrySet().stream().min(Map.Entry.comparingByValue()).get();
                int due = next.getValue();
                if (due > left) break;
                left -= due;
                timers.replaceAll((id, s) -> s - due);
                int id = next.getKey();
                timers.remove(id);
                run(Hex.concat(Hex.decode("80C200000ED70C82028281A401"), new byte[] {(byte) id}, Hex.decode("A503"),
                        bcdTime(timerStart.getOrDefault(id, due))));
            }
            int rest = left;
            timers.replaceAll((id, s) -> s - rest);
            return;
        }
        while (seconds > 0) {
            int s = Math.min(seconds, 9 * 3600);
            run(Hex.concat(Hex.decode("80C200000ED70C82028281A40101A503"), bcdTime(s)));
            seconds -= s;
        }
    }

    private static byte[] bcdTime(int s) {
        return new byte[] {swapBcd(s / 3600), swapBcd((s % 3600) / 60), swapBcd(s % 60)};
    }

    private static int fromBcd(byte b) {
        return (b & 0x0F) * 10 + ((b >> 4) & 0x0F);
    }

    private static byte swapBcd(int v) {
        return (byte) (((v % 10) << 4) | (v / 10));
    }

    /** Sends an APDU and runs the proactive session that follows it. Returns the final status word. */
    public synchronized int run(byte[] apdu) {
        byte[] r = card.transmit(apdu);
        int sw = sw(r);
        while ((sw & 0xFF00) == 0x9100) {
            byte[] cmd = card.transmit(new byte[] {(byte) 0x80, 0x12, 0, 0, (byte) (sw & 0xFF)});
            if (sw(cmd) != 0x9000) throw new IllegalStateException(String.format("FETCH failed: %04X", sw(cmd)));
            byte[] c = Hex.slice(cmd, 0, cmd.length - 2);
            commandTrace.accept(c);
            byte[] tr = handle(c);
            r = card.transmit(Hex.concat(new byte[] {(byte) 0x80, 0x14, 0, 0, (byte) tr.length}, tr));
            sw = sw(r);
        }
        return sw;
    }

    private static int sw(byte[] r) {
        return ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
    }

    // ------------------------------------------------------------------ proactive commands
    private byte[] handle(byte[] c) {
        int p = 1;
        int len = c[p] & 0xFF;
        p++;
        if (len == 0x81) {
            len = c[p] & 0xFF;
            p++;
        }
        int end = p + len;
        byte[] details = null;
        String text = null;
        String alpha = null;
        int min = 0, max = 0, seconds = 0;
        byte[] tpdu = null;
        int timerId = -1;
        byte[] timerValue = null;
        LinkedHashMap<Integer, String> items = new LinkedHashMap<>();
        while (p < end) {
            int tag = c[p] & 0x7F;
            int l = c[p + 1] & 0xFF;
            int v = p + 2;
            if (l == 0x81) {
                l = c[v] & 0xFF;
                v++;
            }
            byte[] val = Hex.slice(c, v, v + l);
            switch (tag) {
                case 0x01 -> details = val;
                case 0x0D -> text = val.length == 0 ? null : decodeText(val[0], Hex.slice(val, 1, val.length));
                case 0x04 -> seconds = val[1] & 0xFF;
                case 0x05 -> alpha = decodeAlpha(val);
                case 0x0F -> items.put(val[0] & 0xFF, decodeAlpha(Hex.slice(val, 1, val.length)));
                case 0x11 -> { min = val[0] & 0xFF; max = val[1] & 0xFF; }
                case 0x0B -> tpdu = val;
                case 0x24 -> timerId = val[0] & 0xFF;
                case 0x25 -> timerValue = val;
                default -> { }
            }
            p = v + l;
        }
        if (details == null) throw new IllegalStateException("proactive command without command details");
        int type = details[1] & 0xFF;
        int qualifier = details[2] & 0xFF;
        ByteArrayOutputStream tr = new ByteArrayOutputStream();
        tr.writeBytes(new byte[] {(byte) 0x81, 3});
        tr.writeBytes(details);
        tr.writeBytes(new byte[] {(byte) 0x82, 2, (byte) 0x82, (byte) 0x81});
        switch (type) {
            case 0x21 -> { // DISPLAY TEXT
                user.display(text, seconds);
                tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00});
            }
            case 0x23 -> { // GET INPUT
                String in = user.getInput(text, (qualifier & 0x04) != 0, min, max);
                if (in == null) {
                    tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x10});
                } else {
                    byte[] b = in.getBytes(StandardCharsets.US_ASCII);
                    tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00, (byte) 0x8D, (byte) (b.length + 1), 0x04});
                    tr.writeBytes(b);
                }
            }
            case 0x24 -> { // SELECT ITEM
                Integer id = user.selectItem(alpha, items);
                if (id == null) {
                    tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x10});
                } else {
                    tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00, (byte) 0x90, 1, id.byteValue()});
                }
            }
            case 0x13 -> { // SEND SHORT MESSAGE
                boolean refused = refuseSms > 0;
                if (refused) refuseSms--;
                else network.accept(tpdu);
                tr.writeBytes(new byte[] {(byte) 0x83, 1, (byte) (refused ? 0x21 : 0x00)});   // 21: network unable to process now
            }
            case 0x20 -> { // PLAY TONE
                user.tone();
                tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00});
            }
            case 0x28 -> { // SET UP IDLE MODE TEXT
                user.idleText(text);
                tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00});
            }
            case 0x25 -> { // SET UP MENU
                simMenu.clear();
                simMenu.putAll(items);
                tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00});
            }
            case 0x27 -> { // TIMER MANAGEMENT: 00 start, 01 deactivate, 02 get current value
                timersUsed = true;
                int q = qualifier & 0x03;
                if (q == 0 && timerValue != null) {
                    int secs = fromBcd(timerValue[0]) * 3600 + fromBcd(timerValue[1]) * 60 + fromBcd(timerValue[2]);
                    timers.put(timerId, secs);
                    timerStart.put(timerId, secs);
                    tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00, (byte) 0xA4, 1, (byte) timerId});
                } else if (timers.containsKey(timerId)) {
                    int left = q == 1 ? timers.remove(timerId) : timers.get(timerId);
                    tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00, (byte) 0xA4, 1, (byte) timerId, (byte) 0xA5, 3});
                    tr.writeBytes(bcdTime(left));
                } else {
                    tr.writeBytes(new byte[] {(byte) 0x83, 2, 0x24, 0x00});   // action in contradiction with timer state
                }
            }
            default -> tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x30});   // command beyond terminal's capabilities
        }
        return tr.toByteArray();
    }

    private static String decodeText(byte dcs, byte[] b) {
        return dcs == 0x08 ? new String(b, StandardCharsets.UTF_16BE) : new String(b, StandardCharsets.ISO_8859_1);
    }

    /** Alpha identifier: 8-bit, UCS2 (80), or one byte for each letter of one half-page of UCS2 (81, TS 102 221 annex A). */
    private static String decodeAlpha(byte[] b) {
        if (b.length > 2 && (b[0] & 0xFF) == 0x81) {
            StringBuilder s = new StringBuilder();
            for (int i = 3; i < 3 + (b[1] & 0xFF); i++) s.append((char) (b[i] >= 0 ? b[i] : ((b[2] & 0xFF) << 7) + (b[i] & 0x7F)));
            return s.toString();
        }
        if (b.length > 0 && (b[0] & 0xFF) == 0x80) return new String(b, 1, b.length - 1, StandardCharsets.UTF_16BE);
        return new String(b, StandardCharsets.ISO_8859_1);
    }
}
