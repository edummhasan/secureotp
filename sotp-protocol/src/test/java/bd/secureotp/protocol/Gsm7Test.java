package bd.secureotp.protocol;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

/** Plain-text SMS and alphanumeric senders, as found on the virtual GSM network (docs/FIELD_LAB.md). */
class Gsm7Test {
    @Test
    void packsLikeTs23038() {
        // "hellohello" is the classic example: E8 32 9B FD 46 97 D9 EC 37
        assertEquals("e8329bfd4697d9ec37", Hex.encode(Gsm7.pack(Gsm7.toSeptets("hellohello"))));
        String text = "Demo Bank: code used for Tk 1,250.75 to ABC Store. Not you? Call your bank.";
        assertEquals(text, Gsm7.fromSeptets(Gsm7.unpack(Gsm7.pack(Gsm7.toSeptets(text)), text.length())));
    }

    @Test
    void banglaIsNotGsm7() {
        assertTrue(Gsm7.encodable("Tk 500 to ABC Store"));
        assertFalse(Gsm7.encodable("৫০০ টাকা"));
    }

    @Test
    void textDeliverRoundTrip() {
        byte[] t = Tpdu.deliverText7("demobank", "Code used. Not you? Call your bank.");
        Tpdu.Deliver d = Tpdu.parseDeliver(t);
        assertEquals("demobank", d.originator());
        assertEquals("Code used. Not you? Call your bank.", d.text());
    }

    @Test
    void alphanumericAddressIsTon5() {
        byte[] a = Tpdu.encodeAddress("DEMOBANK");
        assertEquals((byte) 0xD0, a[1]);
        assertEquals(14, a[0], "8 characters = 56 bits = 14 useful semi-octets");
        assertEquals("DEMOBANK", Tpdu.decodeAddress(a, 0)[0]);
        assertEquals("16999", Tpdu.decodeAddress(Tpdu.encodeAddress("16999"), 0)[0]);
    }
}
