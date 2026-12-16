package bd.secureotp.platform;

import bd.secureotp.protocol.SotpCrypto;

/** In-memory HSM for the lab. Development keys only: never use in production. */
public final class SoftHsm implements Hsm {
    private final SotpCrypto.KeyPair root;
    private final byte[] pskMaster = new byte[48];

    public SoftHsm() {
        this(SotpCrypto.KeyPair.generate());
    }

    public SoftHsm(SotpCrypto.KeyPair root) {
        this.root = root;
        new java.security.SecureRandom().nextBytes(pskMaster);
    }

    @Override
    public byte[] rootPublicKey() {
        return root.pub();
    }

    @Override
    public byte[] signWithRoot(byte[] message) {
        return SotpCrypto.sign(root.d(), message);
    }

    @Override
    public byte[] simPsk(byte[] simId) {
        return SotpCrypto.simPsk(pskMaster, simId);
    }
}
