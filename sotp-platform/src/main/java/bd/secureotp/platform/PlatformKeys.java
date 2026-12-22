package bd.secureotp.platform;

import bd.secureotp.protocol.Sop;

/**
 * Everything the platform does with keys, as requests: it asks for a seal, a MAC or a signature and never sees the key.
 *
 * <p>{@link HsmKeys} answers in the same process (lab, tests). In production a {@link KeyService} answers from a small process
 * of its own beside each node ({@link KeyServiceClient}), so breaking into the large, network-facing platform program gives
 * nobody a SIM's key or the signing key. An intruder there can still ask for things while inside, but only for the kinds of
 * message listed here, never for a code.
 */
public interface PlatformKeys {
    /** The platform's ML-DSA-65 public key. */
    byte[] rootPublicKey();

    /** Signs the bank catalog. */
    byte[] signCatalog(byte[] catalog);

    /** Signs a webhook: message is "SOTP webhook v1" || 00 || the rest (WebhookSignature builds it). Anything else is refused. */
    byte[] signWebhook(byte[] message);

    /** Appends the slot MAC to a plain message to the SIM. ACTIVATE_SLOT and BANK_KEY only. */
    byte[] macToSim(byte[] simId, long serviceId, int keyVersion, byte[] message);

    /** Strips and checks the slot MAC of a message from the SIM; null if it does not verify. */
    byte[] checkFromSim(byte[] simId, long serviceId, int keyVersion, byte[] messageWithMac);

    /** Seals a notice of the platform. SLOT_STATUS, REVOKE_SLOT and HANDOVER_REQUEST only. */
    byte[] sealNotice(byte[] simId, long serviceId, int keyVersion, Sop.Header header, byte[] body);

    /**
     * Tells the key holder which bank a service belongs to. The first keys given stay: other ones are accepted only with the
     * bank's own signature over its new entry (Sop.entrySigningMessage), made with the ML-DSA-65 key already on file.
     */
    void bank(long serviceId, String name, byte[] bankPub, byte[] signature);

    /** The slot's key, closed with the ML-KEM key of the bank the service belongs to (SotpCrypto.wrapSlotKey). */
    byte[] wrapSlotKey(byte[] simId, long serviceId, int keyVersion);

    /** The key for the node's own log and snapshots. It opens no message of a SIM or a bank. */
    byte[] storageKey();
}
