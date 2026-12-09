package bd.secureotp.platform;

/**
 * The platform HSM. Since protocol 2.0 it holds ONE key: the root key that signs the institution catalog the
 * applet trusts. It holds no customer key of any kind; every customer key is on the SIM.
 */
public interface Hsm {
    /** 65-byte uncompressed P-256 public key (personalised into every applet as its trust anchor). */
    byte[] rootPublicKey();

    /** ECDSA-P256-SHA256 over message, raw r||s. */
    byte[] signWithRoot(byte[] message);
}
