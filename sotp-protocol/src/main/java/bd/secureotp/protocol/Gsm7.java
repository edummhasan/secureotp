package bd.secureotp.protocol;

import java.io.ByteArrayOutputStream;

/**
 * GSM 7-bit default alphabet (3GPP TS 23.038), basic table only, plus septet packing. Used for plain-text SMS
 * (the bank's receipt): an SMSC takes SMPP data_coding 0 as unpacked septets and packs them into the TP-UD; text
 * that does not fit the alphabet goes as UCS-2 (data_coding 8) instead.
 */
public final class Gsm7 {
    private Gsm7() {}

    private static final String BASIC =
            "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001BÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
            + "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";

    /** True if every character is in the basic table (escape character excluded). */
    public static boolean encodable(String text) {
        for (int i = 0; i < text.length(); i++) {
            int k = BASIC.indexOf(text.charAt(i));
            if (k < 0 || k == 0x1B) return false;
        }
        return true;
    }

    /** One byte per septet (what SMPP carries with data_coding 0). */
    public static byte[] toSeptets(String text) {
        byte[] out = new byte[text.length()];
        for (int i = 0; i < text.length(); i++) {
            int k = BASIC.indexOf(text.charAt(i));
            if (k < 0 || k == 0x1B) throw new IllegalArgumentException("not in the GSM 7-bit basic table: " + text.charAt(i));
            out[i] = (byte) k;
        }
        return out;
    }

    public static String fromSeptets(byte[] septets) {
        StringBuilder sb = new StringBuilder(septets.length);
        for (byte b : septets) sb.append(BASIC.charAt(b & 0x7F));
        return sb.toString();
    }

    /** Packs septets into octets, LSB first (TS 23.038 section 6.1.2.1). */
    public static byte[] pack(byte[] septets) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int acc = 0, bits = 0;
        for (byte s : septets) {
            acc |= (s & 0x7F) << bits;
            bits += 7;
            while (bits >= 8) {
                out.write(acc & 0xFF);
                acc >>>= 8;
                bits -= 8;
            }
        }
        if (bits > 0) out.write(acc & 0xFF);
        return out.toByteArray();
    }

    public static byte[] unpack(byte[] packed, int septetCount) {
        byte[] out = new byte[septetCount];
        for (int i = 0; i < septetCount; i++) {
            int bit = i * 7, byteIdx = bit / 8, shift = bit % 8;
            int v = (packed[byteIdx] & 0xFF) >> shift;
            if (shift > 1 && byteIdx + 1 < packed.length) v |= (packed[byteIdx + 1] & 0xFF) << (8 - shift);
            out[i] = (byte) (v & 0x7F);
        }
        return out;
    }

    /** True for a TP-DCS that means the 7-bit default alphabet. */
    public static boolean isDefaultAlphabet(int dcs) {
        return (dcs & 0xF0) == 0xF0 ? (dcs & 0x04) == 0 : (dcs & 0xC0) == 0 && (dcs & 0x0C) == 0;
    }
}
