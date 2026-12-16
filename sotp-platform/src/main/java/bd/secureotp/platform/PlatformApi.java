package bd.secureotp.platform;

import java.util.List;

import bd.secureotp.protocol.Sop;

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
    void registerSender(String senderId, String displayName, byte[] institutionPub, List<Long> serviceIds,
                        Platform.Webhook webhook);

    void setWordingMode(String senderId, Platform.WordingMode mode);

    Platform.WordingMode wordingMode(String senderId);

    byte[][] signedCatalog();

    byte[] rootPublicKey();

    // ------------------------------------------------------------------ operator
    void provisionSim(String msisdn, byte[] simId);

    byte[] personalisationPsk(byte[] simId);

    byte[] currentSim(String msisdn);

    // ------------------------------------------------------------------ setup
    long startRegistration(String senderId, String msisdn, long serviceId);

    long startRegistration(String senderId, String msisdn, long serviceId, String accountRef);

    byte[] activationToSign(long regId, String hint, int policy);

    byte[] registrationSim(long regId);

    void institutionConfirm(String senderId, long regId, byte[] signature, String hint, int policy);

    Platform.SlotState confirmSlot(String senderId, String msisdn, long serviceId);

    Platform.SlotState confirmSlot(String senderId, byte[] simId, long serviceId);

    void rejectSlot(String senderId, String msisdn, long serviceId);

    void rejectSlot(String senderId, byte[] simId, long serviceId);

    void confirmEndpointChange(String senderId, byte[] simId, long serviceId);

    // ------------------------------------------------------------------ codes and slot management
    Platform.Ticket prepareOtp(String senderId, String msisdn, long serviceId);

    void deliverPrepared(String senderId, long ticketId, byte[] message);

    void sealPrepared(String senderId, long ticketId, byte[] body);

    void sendOtp(String senderId, String msisdn, long serviceId, Sop.OtpBody otp);

    void revoke(String senderId, String msisdn, long serviceId);

    Object[] unlockToSign(String senderId, String msisdn, long serviceId);

    void sendUnlock(String senderId, String msisdn, long serviceId, long counter, byte[] signature);

    void sendInboxText(String from, String msisdn, String text);

    // ------------------------------------------------------------------ queries
    Platform.SlotState slotState(String msisdn, long serviceId);

    Platform.SlotState slotState(byte[] simId, long serviceId);

    List<String> audit();
}
