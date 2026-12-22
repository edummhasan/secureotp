package bd.secureotp.platform;

import java.util.List;

/**
 * What banks, the operator and the lab call on the SecureOTP platform.
 *
 * Two implementations: {@link Platform} itself (one process, in memory) and the high-availability cluster client
 * in sotp-cluster ({@code bd.secureotp.cluster.ClusterClient}), which sends each call to a replicated group of
 * platform nodes and survives the loss of any minority of them. Code written against this interface (the mock bank,
 * the lab) runs unchanged on either.
 */
public interface PlatformApi {
    // ------------------------------------------------------------------ banks and catalog
    /** @param entrySignature the bank's ML-DSA-65 signature over its catalog entry (Sop.entrySigningMessage) */
    void registerSender(String senderId, String displayName, byte[] institutionPub, byte[] entrySignature, List<Long> serviceIds,
                        Platform.Webhook webhook);

    /** The bank has a new ML-KEM key (its ML-DSA-65 key stays). SIMs learn it from the card issuer: {@link #sendCatalogEntry}. */
    void rekeySender(String senderId, byte[] institutionPub, byte[] entrySignature);

    void setWordingMode(String senderId, Platform.WordingMode mode);

    Platform.WordingMode wordingMode(String senderId);

    byte[][] signedCatalog();

    /** Each bank's own signature over its entry, in catalog order, for the card issuer to check. */
    List<byte[]> entrySignatures();

    byte[] rootPublicKey();

    // ------------------------------------------------------------------ operator
    void provisionSim(String msisdn, byte[] simId);

    byte[] currentSim(String msisdn);

    /** Passes on the card issuer's CATALOG_ENTRY message for the SIM now serving this number. */
    void sendCatalogEntry(String msisdn, byte[] message);

    // ------------------------------------------------------------------ setup
    long startRegistration(String senderId, String msisdn, long serviceId);

    long startRegistration(String senderId, String msisdn, long serviceId, String accountRef);

    byte[] activationToSign(String senderId, long regId, String hint, int policy);

    byte[] registrationSim(String senderId, long regId);

    void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy);

    Platform.SlotState confirmSlot(String senderId, String msisdn, long serviceId, byte[] confirmTag);

    Platform.SlotState confirmSlot(String senderId, byte[] simId, long serviceId, byte[] confirmTag);

    void rejectSlot(String senderId, String msisdn, long serviceId);

    void rejectSlot(String senderId, byte[] simId, long serviceId);

    void confirmEndpointChange(String senderId, byte[] simId, long serviceId);

    // ------------------------------------------------------------------ codes and slot management
    Platform.Ticket prepareOtp(String senderId, String msisdn, long serviceId);

    void deliverPrepared(String senderId, long ticketId, byte[] message);

    void revoke(String senderId, String msisdn, long serviceId);

    Platform.Ticket prepareUnlock(String senderId, String msisdn, long serviceId);

    void sendInboxText(String senderId, String msisdn, String text);

    // ------------------------------------------------------------------ queries
    boolean ownsService(String senderId, long serviceId);

    Platform.SlotState slotState(String msisdn, long serviceId);

    Platform.SlotState slotState(byte[] simId, long serviceId);

    List<String> audit();
}
