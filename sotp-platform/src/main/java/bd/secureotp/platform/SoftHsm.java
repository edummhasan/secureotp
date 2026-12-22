package bd.secureotp.platform;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;

/** The master key in this process's memory. In production it comes from a {@link KeyFile}, in the key service; in the lab from a seed. */
public final class SoftHsm implements Hsm {
    private final byte[] master;
    private final SotpCrypto.DsaKeyPair signing;

    public SoftHsm() {
        this(SotpCrypto.random(48));
    }

    /** Given master: every node of a lab platform cluster must hold the same one. */
    public SoftHsm(byte[] master) {
        if (master.length != 48) throw new IllegalArgumentException("master key must be 48 bytes");
        this.master = master.clone();
        this.signing = Hsm.super.signingKey();
    }

    /**
     * LAB ONLY: the master derived from one shared secret, so the nodes of a lab cluster agree without a key file.
     * Production: every node has the same {@link KeyFile}.
     */
    public static SoftHsm fromLabSeed(byte[] seed) {
        if (seed.length < 32) throw new IllegalArgumentException("lab seed must be at least 32 bytes");
        return new SoftHsm(SotpCrypto.hmacSha384(seed, SotpCrypto.ascii("SOTP lab master")));
    }

    @Override
    public byte[] simPsk(byte[] simId) {
        return SotpCrypto.simPsk(master, simId);
    }

    @Override
    public byte[] deriveKey(String purpose) {
        return Hex.slice(SotpCrypto.hmacSha384(master, SotpCrypto.ascii("SOTP v4 derive " + purpose)), 0, 32);
    }

    @Override
    public SotpCrypto.DsaKeyPair signingKey() {
        return signing;
    }
}
