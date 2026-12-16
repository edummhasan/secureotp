package bd.secureotp.uiccsim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The toolkit simulator with a minimal applet: events, proactive sessions, SMS-PP checks, concatenation, timers. */
class UiccSimulatorTest {
    private UiccSimulator uicc;
    private final List<String> shown = new ArrayList<>();
    private final List<Integer> commands = new ArrayList<>();
    private int timerStarted = -1;

    @BeforeEach
    void setUp() {
        uicc = new UiccSimulator();
        uicc.install("F0000000010101", EchoToolkitApplet.class, "454348");   // TAR "ECH"
    }

    @Test
    void terminalProfileGetsSetUpMenu() {
        assertEquals(0x9000, run(apdu(0x10, UiccSimulator.hex("FFFFFFFF"))));
        assertEquals(List.of(0x25), commands);
        assertEquals("Echo", uicc.menu().get(1));
    }

    @Test
    void formattedSmsPpReachesTheApplet() {
        assertEquals(0x9000, run(envelope(sms(packet("454348", "00 00", "hello".getBytes(StandardCharsets.US_ASCII)), null))));
        assertEquals(List.of("hello"), shown);
        assertTrue(uicc.trace().stream().anyMatch(s -> s.contains("EVENT_FORMATTED_SMS_PP_ENV")));
    }

    @Test
    void concatenatedSmsPpIsJoined() {
        byte[] data = new byte[180];
        for (int i = 0; i < data.length; i++) data[i] = (byte) ('a' + i % 26);
        byte[] cp = packet("454348", "00 00", data);
        byte[] p1 = java.util.Arrays.copyOfRange(cp, 0, 120), p2 = java.util.Arrays.copyOfRange(cp, 120, cp.length);
        assertEquals(0x9000, run(envelope(sms(p2, new int[] {7, 2, 2}))));    // parts may arrive in any order
        assertTrue(shown.isEmpty());
        assertEquals(0x9000, run(envelope(sms(p1, new int[] {7, 2, 1}))));
        assertEquals(List.of(new String(data, StandardCharsets.US_ASCII)), shown);
    }

    @Test
    void securedPacketsAndUnknownTarsAreRefused() {
        assertEquals(0x6982, run(envelope(sms(packet("454348", "16 21", new byte[] {1}), null))));
        assertEquals(0x6A88, run(envelope(sms(packet("414141", "00 00", new byte[] {1}), null))));
        assertTrue(shown.isEmpty());
    }

    @Test
    void menuSelectItemGetInputAndTimer() {
        input = "1234";
        item = 2;
        assertEquals(0x9000, run(apdu(0xC2, UiccSimulator.hex("D30782020181900101"))));
        assertEquals(List.of(0x24, 0x23, 0x21, 0x27), commands);
        assertEquals(List.of("B:1234"), shown);
        assertEquals(1, timerStarted);
        assertEquals(0x9000, run(apdu(0xC2, UiccSimulator.hex("D70C82028281A40101A503000100"))));
        assertEquals(List.of("B:1234", "tick"), shown);
    }

    @Test
    void cancelledSelectionEndsTheSession() {
        item = 0;
        assertEquals(0x9000, run(apdu(0xC2, UiccSimulator.hex("D30782020181900101"))));
        assertEquals(List.of(0x24), commands);
    }

    @Test
    void envelopeDuringAProactiveSessionGetsBusy() {
        byte[] r = uicc.transmit(apdu(0xC2, UiccSimulator.hex("D30782020181900101")));
        assertEquals(0x91, r[0] & 0xFF);
        byte[] again = uicc.transmit(apdu(0xC2, UiccSimulator.hex("D30782020181900101")));
        assertEquals(0x9300, sw(again));
        byte[] cmd = uicc.transmit(new byte[] {(byte) 0x80, 0x12, 0, 0, r[1]});
        assertEquals(0x9000, sw(cmd));
        assertEquals(0x9000, sw(uicc.transmit(apdu(0x14, UiccSimulator.hex("810301240082028281830110")))));
    }

    // ------------------------------------------------------------------ a tiny terminal
    private String input;
    private int item;

    private int run(byte[] apdu) {
        byte[] r = uicc.transmit(apdu);
        while ((r[r.length - 2] & 0xFF) == 0x91) {
            byte[] c = uicc.transmit(new byte[] {(byte) 0x80, 0x12, 0, 0, r[r.length - 1]});
            assertEquals(0x9000, sw(c));
            r = uicc.transmit(apdu(0x14, answer(java.util.Arrays.copyOf(c, c.length - 2))));
        }
        return sw(r);
    }

    private byte[] answer(byte[] c) {
        int p = (c[1] & 0xFF) == 0x81 ? 3 : 2;
        int type = c[p + 3] & 0xFF;
        commands.add(type);
        ByteArrayOutputStream tr = new ByteArrayOutputStream();
        tr.write(c, p, 5);
        tr.write(new byte[] {(byte) 0x82, 2, (byte) 0x82, (byte) 0x81}, 0, 4);
        if (type == 0x24 && item == 0) {
            tr.write(new byte[] {(byte) 0x83, 1, 0x10}, 0, 3);
            return tr.toByteArray();
        }
        tr.write(new byte[] {(byte) 0x83, 1, 0}, 0, 3);
        int q = p + 9;
        while (q < c.length) {
            int tag = c[q] & 0x7F, l = c[q + 1] & 0xFF, v = q + 2;
            if (l == 0x81) { l = c[v] & 0xFF; v++; }
            if (type == 0x21 && tag == 0x0D) shown.add(new String(c, v + 1, l - 1, StandardCharsets.ISO_8859_1));
            if (type == 0x27 && tag == 0x24) timerStarted = c[v];
            q = v + l;
        }
        if (type == 0x24) tr.write(new byte[] {(byte) 0x90, 1, (byte) item}, 0, 3);
        if (type == 0x23) {
            byte[] b = input.getBytes(StandardCharsets.US_ASCII);
            tr.write(new byte[] {(byte) 0x8D, (byte) (b.length + 1), 0x04}, 0, 3);
            tr.write(b, 0, b.length);
        }
        return tr.toByteArray();
    }

    /** Command packet, TS 31.115: CPL CHL SPI KIc KID TAR CNTR PCNTR data. */
    private static byte[] packet(String tar, String spi, byte[] data) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int cpl = 1 + 13 + data.length;
        b.write(cpl >> 8); b.write(cpl); b.write(13);
        b.writeBytes(UiccSimulator.hex(spi.replace(" ", "")));
        b.write(0); b.write(0);
        b.writeBytes(UiccSimulator.hex(tar));
        b.writeBytes(new byte[6]);
        b.writeBytes(data);
        return b.toByteArray();
    }

    /** SMS-DELIVER, PID 7F, DCS F6, with UDH: CPI (70 00) on part 1 and a concat IE when {ref,total,seq} is given. */
    private static byte[] sms(byte[] part, int[] concat) {
        ByteArrayOutputStream udh = new ByteArrayOutputStream();
        if (concat != null) udh.writeBytes(new byte[] {0, 3, (byte) concat[0], (byte) concat[1], (byte) concat[2]});
        if (concat == null || concat[2] == 1) udh.writeBytes(new byte[] {0x70, 0});
        ByteArrayOutputStream t = new ByteArrayOutputStream();
        t.write(0x40);
        t.writeBytes(UiccSimulator.hex("0491" + "5301"));                     // OA
        t.write(0x7F); t.write(0xF6);
        t.writeBytes(new byte[7]);
        byte[] h = udh.toByteArray();
        t.write(1 + h.length + part.length);
        t.write(h.length);
        t.writeBytes(h);
        t.writeBytes(part);
        return t.toByteArray();
    }

    private static byte[] envelope(byte[] tpdu) {
        ByteArrayOutputStream v = new ByteArrayOutputStream();
        v.writeBytes(UiccSimulator.hex("82028381"));
        v.write(0x8B);
        if (tpdu.length > 127) v.write(0x81);
        v.write(tpdu.length);
        v.writeBytes(tpdu);
        byte[] value = v.toByteArray();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        e.write(0xD1);
        if (value.length > 127) e.write(0x81);
        e.write(value.length);
        e.writeBytes(value);
        return apdu(0xC2, e.toByteArray());
    }

    private static byte[] apdu(int ins, byte[] data) {
        byte[] a = new byte[5 + data.length];
        a[0] = (byte) 0x80; a[1] = (byte) ins; a[4] = (byte) data.length;
        System.arraycopy(data, 0, a, 5, data.length);
        return a;
    }

    private static int sw(byte[] r) {
        return ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
    }
}
