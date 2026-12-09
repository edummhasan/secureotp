package bd.secureotp.smppsim;

/** Anything that takes a command APDU and returns response data followed by SW1 SW2. */
@FunctionalInterface
public interface ApduChannel {
    byte[] transmit(byte[] commandApdu);
}
