package bd.secureotp.protocol;

/**
 * OTA secured command packet (3GPP TS 31.115). LAB MODE ONLY: SPI 00 00 (no ciphering, no checksum).
 * In production the operator's OTA platform builds this layer with real KIc/KID keys.
 *   CPL(2) CHL(1) SPI(2) KIc(1) KID(1) TAR(3) CNTR(5) PCNTR(1) secured-data
 */
public final class Ota {
    private Ota() {}

    public static final byte[] SECUREOTP_TAR = {0x53, 0x4F, 0x54};   // "SOT"

    public static byte[] commandPacket(byte[] tar, long counter, byte[] securedData) {
        byte[] hdr = Hex.concat(new byte[] {0, 0, 0, 0}, tar,
                new byte[] {(byte) (counter >>> 32), (byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter},
                new byte[] {0});
        byte[] body = Hex.concat(new byte[] {(byte) hdr.length}, hdr, securedData);
        return Hex.concat(Hex.u16(body.length), body);
    }

    /** Returns {tar, securedData}. */
    public static byte[][] parse(byte[] packet) {
        int cpl = Hex.readU16(packet, 0);
        if (packet.length < 2 + cpl) throw new IllegalArgumentException("truncated command packet");
        int chl = packet[2] & 0xFF;
        if (packet[3] != 0 || packet[4] != 0) throw new IllegalArgumentException("only lab SPI 00 00 is implemented");
        byte[] tar = Hex.slice(packet, 7, 10);
        return new byte[][] {tar, Hex.slice(packet, 3 + chl, 2 + cpl)};
    }
}
