package bd.secureotp.platform;

/**
 * The platform HSM. It holds two keys: the root key that signs the institution catalog the applet trusts, and
 * (hybrid 2.1) the master key from which each SIM's AES-256 pre-shared key is derived. It holds no customer key
 * that opens anything alone: every message key also needs the SIM's own ECDH key, which never leaves the SIM.
 */
public interface Hsm {
    /** 65-byte uncompressed P-256 public key (personalised into every applet as its trust anchor). */
    byte[] rootPublicKey();

    /** ECDSA-P256-SHA256 over message, raw r||s. */
    byte[] signWithRoot(byte[] message);

    /** The SIM's 32-byte pre-shared key: HMAC-SHA-384(master, "SOTP v3 SIM psk" || sim_id)[0..32], computed inside. */
    byte[] simPsk(byte[] simId);
}
