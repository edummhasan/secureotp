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

    /** Given keys: every node of a lab platform cluster must hold the same root key and PSK master. */
    public SoftHsm(SotpCrypto.KeyPair root, byte[] pskMaster) {
        if (pskMaster.length != 48) throw new IllegalArgumentException("PSK master must be 48 bytes");
        this.root = root;
        System.arraycopy(pskMaster, 0, this.pskMaster, 0, 48);
    }

    /**
     * LAB ONLY: both keys derived from one shared secret, so the nodes of a lab cluster agree without an HSM.
     * Production: every node uses the same HSM cluster through {@link Pkcs11Hsm}; the keys never leave it.
     */
    public static SoftHsm fromLabSeed(byte[] seed) {
        if (seed.length < 32) throw new IllegalArgumentException("lab seed must be at least 32 bytes");
        byte[] d = SotpCrypto.hmacSha384(seed, "SOTP lab root key".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        java.math.BigInteger scalar = new java.math.BigInteger(1, java.util.Arrays.copyOf(d, 32))
                .mod(SotpCrypto.N.subtract(java.math.BigInteger.ONE)).add(java.math.BigInteger.ONE);
        byte[] master = SotpCrypto.hmacSha384(seed, "SOTP lab psk master".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        return new SoftHsm(SotpCrypto.KeyPair.of(scalar), master);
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
