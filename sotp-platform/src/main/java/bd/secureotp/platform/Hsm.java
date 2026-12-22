package bd.secureotp.platform;

import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform's one 384-bit master key, in software ({@link KeyFile}) or, for those who have one, in an HSM. No hardware is
 * needed. It is used only through HMAC-SHA-384. Everything else the platform
 * needs is derived from it: each SIM's AES-256 key, the ML-DSA-65 key that signs the catalog and the webhooks, and the
 * key that encrypts the cluster's log. All of it is symmetric or lattice-based: nothing for a quantum computer to break.
 *
 * It holds nothing that opens a customer's code: codes are sealed with a key only the bank and the SIM have.
 */
public interface Hsm {
    /** The SIM's 32-byte key: HMAC-SHA-384(master, "SOTP v4 SIM psk" || sim_id)[0..32], computed inside. */
    byte[] simPsk(byte[] simId);

    /** A 32-byte key for one named purpose: HMAC-SHA-384(master, "SOTP v4 derive " || purpose)[0..32], computed inside. */
    byte[] deriveKey(String purpose);

    /**
     * The platform's ML-DSA-65 signing key. Its seed is derived from the master and the signing runs in
     * this process, with an HSM too.
     */
    default SotpCrypto.DsaKeyPair signingKey() {
        return SotpCrypto.DsaKeyPair.of(deriveKey("ML-DSA-65 root"));
    }

    /** ML-DSA-65 public key: banks and the personalisation system pin it. */
    default byte[] rootPublicKey() {
        return signingKey().pub();
    }

    /** ML-DSA-65 signature over message. */
    default byte[] signWithRoot(byte[] message) {
        return signingKey().sign(message);
    }
}
