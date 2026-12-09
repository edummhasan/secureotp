package bd.secureotp.smppsim;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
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
 * </ul>
 */
public final class Handset {
    private final String msisdn;
    private final ApduChannel card;
    private final HandsetUser user;
    private Consumer<byte[]> network = t -> {};
    private final List<String> inbox = new ArrayList<>();
    private final String smscAddress;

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

    public synchronized List<String> inbox() {
        return new ArrayList<>(inbox);
    }

    /** An SMS-DELIVER TPDU arrives over the air. */
    public synchronized void receiveSms(byte[] deliverTpdu) {
        Tpdu.Deliver d = Tpdu.parseDeliver(deliverTpdu);
        if (d.pid() == Tpdu.PID_USIM_DATA_DOWNLOAD) {
            run(Tpdu.envelopeSmsPp(deliverTpdu, smscAddress));
        } else {
            inbox.add(new String(d.payload(), StandardCharsets.ISO_8859_1));
        }
    }

    /** The person opens SecureOTP in the SIM menu. */
    public synchronized void openSimMenu() {
        run(Hex.decode("80C2000009D30782020181900101"));
    }

    /** Time passes: TIMER EXPIRATION envelope with the elapsed time (lab simplification of TIMER MANAGEMENT). */
    public synchronized void advance(int seconds) {
        while (seconds > 0) {
            int s = Math.min(seconds, 9 * 3600);
            int h = s / 3600, m = (s % 3600) / 60, sec = s % 60;
            run(Hex.concat(Hex.decode("80C200000ED70C82028281A40101A503"), new byte[] {swapBcd(h), swapBcd(m), swapBcd(sec)}));
            seconds -= s;
        }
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
            byte[] tr = handle(Hex.slice(cmd, 0, cmd.length - 2));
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
        int min = 0, max = 0;
        byte[] tpdu = null;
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
                case 0x0D -> text = decodeText(val[0], Hex.slice(val, 1, val.length));
                case 0x05 -> alpha = decodeAlpha(val);
                case 0x0F -> items.put(val[0] & 0xFF, decodeAlpha(Hex.slice(val, 1, val.length)));
                case 0x11 -> { min = val[0] & 0xFF; max = val[1] & 0xFF; }
                case 0x0B -> tpdu = val;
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
                user.display(text);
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
                network.accept(tpdu);
                tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x00});
            }
            default -> tr.writeBytes(new byte[] {(byte) 0x83, 1, 0x30});   // command beyond terminal's capabilities
        }
        return tr.toByteArray();
    }

    private static String decodeText(byte dcs, byte[] b) {
        return dcs == 0x08 ? new String(b, StandardCharsets.UTF_16BE) : new String(b, StandardCharsets.ISO_8859_1);
    }

    private static String decodeAlpha(byte[] b) {
        if (b.length > 0 && (b[0] & 0xFF) == 0x80) return new String(b, 1, b.length - 1, StandardCharsets.UTF_16BE);
        return new String(b, StandardCharsets.ISO_8859_1);
    }
}
