package bd.secureotp.platform;

import java.util.Arrays;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform's own keys, made from one 48-byte master in a {@link KeyFile}: the ML-DSA-65 key that signs the bank catalog and
 * the webhooks, and the key that encrypts the cluster's log. In software; no key hardware is needed.
 *
 * <p>None of them is a customer's key. The platform has no key, and no part of a key, of any SIM or any bank, so taking everything
 * here gives nobody a code and no way to write to a SIM as its bank.
 */
public final class PlatformKeys {
    private static final byte[] WEBHOOK = SotpCrypto.ascii("SOTP webhook v1\0");

    private final SotpCrypto.DsaKeyPair signing;
    private final byte[] storage;

    /** Every node of one platform has the same master. */
    public PlatformKeys(byte[] master) {
        if (master.length != 48) throw new IllegalArgumentException("master key must be 48 bytes");
        this.signing = SotpCrypto.DsaKeyPair.of(derive(master, "ML-DSA-65 root"));
        this.storage = derive(master, "raft log");
    }

    /** New random keys. */
    public static PlatformKeys random() {
        return new PlatformKeys(SotpCrypto.random(48));
    }

    /** LAB ONLY: keys from one shared secret, so the nodes of a lab cluster agree without a key file. */
    public static PlatformKeys fromLabSeed(byte[] seed) {
        if (seed.length < 32) throw new IllegalArgumentException("lab seed must be at least 32 bytes");
        return new PlatformKeys(SotpCrypto.hmacSha384(seed, SotpCrypto.ascii("SOTP lab master")));
    }

    private static byte[] derive(byte[] master, String purpose) {
        return Hex.slice(SotpCrypto.hmacSha384(master, SotpCrypto.ascii("SOTP v4 derive " + purpose)), 0, 32);
    }

    /** The platform's ML-DSA-65 public key: banks and the card issuer pin it. */
    public byte[] rootPublicKey() {
        return signing.pub().clone();
    }

    /** Signs the bank catalog. */
    public byte[] signCatalog(byte[] catalog) {
        return signing.sign(Sop.catalogSigningMessage(catalog));
    }

    /** Signs a webhook: message is "SOTP webhook v1" || 00 || the rest (WebhookSignature builds it). Anything else is refused. */
    public byte[] signWebhook(byte[] message) {
        if (message.length < WEBHOOK.length || !Arrays.equals(message, 0, WEBHOOK.length, WEBHOOK, 0, WEBHOOK.length)) {
            throw new IllegalArgumentException("not a webhook");
        }
        return signing.sign(message);
    }

    /** The key for the node's own log and snapshots. */
    public byte[] storageKey() {
        return storage.clone();
    }
}
