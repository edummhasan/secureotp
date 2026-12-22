package bd.secureotp.protocol;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SMS TPDUs (3GPP TS 23.040) and ENVELOPE (SMS-PP DOWNLOAD) (TS 31.111). Mirrors reference-python/secureotp/tpdu.py.
 * MT: SMS-DELIVER with PID 0x7F (USIM data download) and DCS 0xF6 (8-bit, class 2): the handset gives it to the
 * SIM and never shows it in the Messages inbox. MO: SMS-SUBMIT built by the applet (SEND SHORT MESSAGE).
 */
public final class Tpdu {
    private Tpdu() {}

    public static final int PID_USIM_DATA_DOWNLOAD = 0x7F;
    public static final int DCS_8BIT_CLASS2 = 0xF6;
    public static final int DCS_8BIT = 0x04;
    public static final int IEI_CONCAT_8 = 0x00;
    public static final int IEI_CPI = 0x70;
    public static final int MAX_UD = 140;
    private static final AtomicInteger REF = new AtomicInteger(1);

    /** True for a number (digits, optional leading '+'); false for an alphanumeric sender ID such as a bank's name. */
    public static boolean numeric(String address) {
        return address.matches("\\+?[0-9]+");
    }

    public static byte[] encodeAddress(String number) {
        if (!numeric(number)) {        // alphanumeric originator: TON 101, GSM 7-bit packed (TS 23.040 9.1.2.5)
            byte[] packed = Gsm7.pack(Gsm7.toSeptets(number));
            return Hex.concat(new byte[] {(byte) ((number.length() * 7 + 3) / 4), (byte) 0xD0}, packed);
        }
        String digits = number.startsWith("+") ? number.substring(1) : number;
        int toa = number.startsWith("+") ? 0x91 : 0x81;
        String padded = digits.length() % 2 == 1 ? digits + "F" : digits;
        byte[] out = new byte[2 + padded.length() / 2];
        out[0] = (byte) digits.length();
        out[1] = (byte) toa;
        for (int i = 0; i < padded.length(); i += 2) {
            out[2 + i / 2] = (byte) ((Character.digit(padded.charAt(i + 1), 16) << 4) | Character.digit(padded.charAt(i), 16));
        }
        return out;
    }

    /** Returns {number, nextOffset}. */
    public static Object[] decodeAddress(byte[] b, int off) {
        int n = b[off] & 0xFF;
        int toa = b[off + 1] & 0xFF;
        if ((toa & 0x70) == 0x50) {    // alphanumeric
            int octets = (n + 1) / 2;
            byte[] packed = Hex.slice(b, off + 2, off + 2 + octets);
            return new Object[] {Gsm7.fromSeptets(Gsm7.unpack(packed, octets * 8 / 7)).replaceAll("@+$", ""), off + 2 + octets};
        }
        StringBuilder sb = new StringBuilder(toa == 0x91 ? "+" : "");
        for (int i = 0; i < n; i++) {
            int v = b[off + 2 + i / 2] & 0xFF;
            sb.append(Character.toUpperCase(Character.forDigit(i % 2 == 0 ? v & 0xF : v >> 4, 16)));
        }
        return new Object[] {sb.toString(), off + 2 + (n + 1) / 2};
    }

    // ------------------------------------------------------------------ MT
    /** One SMS segment as the SMSC sees it: user data header (IEs, without UDHL) and payload. */
    public record Segment(byte[] udh, byte[] payload) {
        public byte[] userData() {
            return udh.length == 0 ? payload : Hex.concat(new byte[] {(byte) udh.length}, udh, payload);
        }
    }

    /** Split a command packet over segments (CPI IE in the first segment only), as the OTA platform does. */
    public static List<Segment> commandPacketSegments(byte[] cp) {
        List<Segment> out = new ArrayList<>();
        int single = MAX_UD - 1 - 2;
        if (cp.length <= single) {
            out.add(new Segment(new byte[] {(byte) IEI_CPI, 0}, cp));
            return out;
        }
        int first = MAX_UD - 1 - 5 - 2, next = MAX_UD - 1 - 5;
        List<byte[]> chunks = new ArrayList<>();
        chunks.add(Hex.slice(cp, 0, first));
        for (int i = first; i < cp.length; i += next) chunks.add(Hex.slice(cp, i, Math.min(cp.length, i + next)));
        int ref = REF.getAndIncrement() & 0xFF;
        for (int i = 0; i < chunks.size(); i++) {
            byte[] udh = {(byte) IEI_CONCAT_8, 3, (byte) ref, (byte) chunks.size(), (byte) (i + 1)};
            if (i == 0) udh = Hex.concat(udh, new byte[] {(byte) IEI_CPI, 0});
            out.add(new Segment(udh, chunks.get(i)));
        }
        return out;
    }

    /** SMS-DELIVER TPDU for one segment, as the handset receives it. */
    public static byte[] deliver(String originator, Segment seg, int pid, int dcs) {
        byte[] ud = seg.userData();
        if (ud.length > MAX_UD) throw new IllegalArgumentException("user data exceeds 140 bytes");
        int first = 0x04 | (seg.udh().length > 0 ? 0x40 : 0);
        byte[] scts = {0x62, 0x21, 0x60, (byte) 0x90, 0x00, 0x00, 0x00};   // 2026-12-06 09:00:00
        return Hex.concat(new byte[] {(byte) first}, encodeAddress(originator), new byte[] {(byte) pid, (byte) dcs}, scts,
                new byte[] {(byte) ud.length}, ud);
    }

    /** payload: TP-UD after the header; for 7-bit text without a header, the septets unpacked (one per byte). */
    public record Deliver(String originator, int pid, int dcs, byte[] udh, byte[] payload) {
        /** The message as text: GSM 7-bit, UCS-2 or (8-bit) ISO-8859-1. */
        public String text() {
            if (Gsm7.isDefaultAlphabet(dcs) && udh.length == 0) return Gsm7.fromSeptets(payload);
            if ((dcs & 0x0C) == 0x08 && (dcs & 0xF0) != 0xF0) return new String(payload, java.nio.charset.StandardCharsets.UTF_16BE);
            return new String(payload, java.nio.charset.StandardCharsets.ISO_8859_1);
        }
    }

    /** SMS-DELIVER with plain text in the GSM 7-bit default alphabet (DCS 00), as an SMSC builds it. */
    public static byte[] deliverText7(String originator, String text) {
        byte[] septets = Gsm7.toSeptets(text);
        if (septets.length > 160) throw new IllegalArgumentException("text exceeds 160 characters");
        byte[] scts = {0x62, 0x21, 0x60, (byte) 0x90, 0x00, 0x00, 0x00};
        return Hex.concat(new byte[] {0x04}, encodeAddress(originator), new byte[] {0, 0}, scts,
                new byte[] {(byte) septets.length}, Gsm7.pack(septets));
    }

    public static Deliver parseDeliver(byte[] t) {
        int first = t[0] & 0xFF;
        if ((first & 0x03) != 0) throw new IllegalArgumentException("not an SMS-DELIVER");
        Object[] a = decodeAddress(t, 1);
        int off = (int) a[1];
        int pid = t[off] & 0xFF, dcs = t[off + 1] & 0xFF;
        off += 2 + 7;
        int udl = t[off] & 0xFF;
        if (Gsm7.isDefaultAlphabet(dcs) && (first & 0x40) == 0) {   // UDL counts septets
            byte[] packed = Hex.slice(t, off + 1, Math.min(t.length, off + 1 + (udl * 7 + 7) / 8));
            return new Deliver((String) a[0], pid, dcs, new byte[0], Gsm7.unpack(packed, udl));
        }
        byte[] ud = Hex.slice(t, off + 1, off + 1 + udl);
        byte[] udh = new byte[0];
        if ((first & 0x40) != 0) {
            udh = Hex.slice(ud, 1, 1 + (ud[0] & 0xFF));
            ud = Hex.slice(ud, 1 + (ud[0] & 0xFF), ud.length);
        }
        return new Deliver((String) a[0], pid, dcs, udh, ud);
    }

    // ------------------------------------------------------------------ MO
    public record Submit(String destination, byte[] udh, byte[] payload, int dcs) {
        /** {ref, total, seq} of an 8-bit concatenation IE, or null. */
        public int[] concat() {
            for (int i = 0; i + 1 < udh.length; i += 2 + (udh[i + 1] & 0xFF)) {
                if (udh[i] == IEI_CONCAT_8) return new int[] {udh[i + 2] & 0xFF, udh[i + 3] & 0xFF, udh[i + 4] & 0xFF};
            }
            return null;
        }
    }

    /** SMS-SUBMIT with a text the customer typed in the phone's own Messages screen (GSM 7-bit). */
    public static byte[] submitText7(String destination, String text) {
        byte[] septets = Gsm7.toSeptets(text);
        if (septets.length > 160) throw new IllegalArgumentException("text exceeds 160 characters");
        return Hex.concat(new byte[] {0x01, 0}, encodeAddress(destination), new byte[] {0, 0, (byte) septets.length}, Gsm7.pack(septets));
    }

    public static Submit parseSubmit(byte[] t) {
        int first = t[0] & 0xFF;
        if ((first & 0x03) != 1) throw new IllegalArgumentException("not an SMS-SUBMIT");
        Object[] a = decodeAddress(t, 2);
        int off = (int) a[1] + 2;
        int dcs = t[off - 1] & 0xFF, udl = t[off] & 0xFF;
        if (Gsm7.isDefaultAlphabet(dcs) && (first & 0x40) == 0) {   // a text the customer typed
            return new Submit((String) a[0], new byte[0], Gsm7.unpack(Hex.slice(t, off + 1, t.length), udl), dcs);
        }
        byte[] ud = Hex.slice(t, off + 1, off + 1 + udl);
        byte[] udh = new byte[0];
        if ((first & 0x40) != 0) {
            udh = Hex.slice(ud, 1, 1 + (ud[0] & 0xFF));
            ud = Hex.slice(ud, 1 + (ud[0] & 0xFF), ud.length);
        }
        return new Submit((String) a[0], udh, ud, dcs);
    }

    // ------------------------------------------------------------------ ENVELOPE
    private static byte[] berLen(int n) {
        return n < 0x80 ? new byte[] {(byte) n} : new byte[] {(byte) 0x81, (byte) n};
    }

    /** ENVELOPE (SMS-PP DOWNLOAD) exactly as a handset sends it to the UICC. */
    public static byte[] envelopeSmsPp(byte[] tpdu, String smsc) {
        byte[] addr = Hex.slice(encodeAddress(smsc), 1, encodeAddress(smsc).length);
        ByteArrayOutputStream v = new ByteArrayOutputStream();
        v.writeBytes(new byte[] {(byte) 0x82, 0x02, (byte) 0x83, (byte) 0x81});
        v.write(0x86);
        v.writeBytes(berLen(addr.length));
        v.writeBytes(addr);
        v.write(0x8B);
        v.writeBytes(berLen(tpdu.length));
        v.writeBytes(tpdu);
        byte[] value = v.toByteArray();
        byte[] data = Hex.concat(new byte[] {(byte) 0xD1}, berLen(value.length), value);
        if (data.length > 255) throw new IllegalArgumentException("ENVELOPE too long");
        return Hex.concat(new byte[] {(byte) 0x80, (byte) 0xC2, 0, 0, (byte) data.length}, data);
    }
}
