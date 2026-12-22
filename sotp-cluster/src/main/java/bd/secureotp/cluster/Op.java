package bd.secureotp.cluster;

/**
 * Every platform call that goes through the replicated log. Reads go through the log too, so every answer is
 * linearizable: a client never sees state older than a call it has already seen complete.
 * The numeric codes are on the wire and on disk: never renumber, only add.
 * 11, 32, 33, 35 and 36 belonged to calls removed in protocol 3.0 (they exposed SIM keys or let the platform seal codes).
 */
enum Op {
    REGISTER_SENDER(1), SET_WORDING(2), WORDING_MODE(3), SIGNED_CATALOG(4), ROOT_PUB(5),
    REKEY_SENDER(6), ENTRY_SIGNATURES(7), PROVISION_SIM(10), CURRENT_SIM(12), OWNS_SERVICE(13), SEND_CATALOG_ENTRY(14),
    START_REGISTRATION(20), ACTIVATION_TO_SIGN(21), REGISTRATION_SIM(22), INSTITUTION_CONFIRM(23),
    CONFIRM_SLOT_MSISDN(24), CONFIRM_SLOT_SIM(25), REJECT_SLOT_MSISDN(26), REJECT_SLOT_SIM(27), CONFIRM_ENDPOINT_CHANGE(28),
    PREPARE_OTP(30), DELIVER_PREPARED(31), REVOKE(34), SEND_INBOX_TEXT(37), PREPARE_UNLOCK(38), PREPARE_HANDOVER(39),
    SLOT_STATE_MSISDN(40), SLOT_STATE_SIM(41), AUDIT(42),
    /** An MO segment from the SMSC, received by any node. */
    MO(50),
    /** Leader: outbound messages of entries up to this index were sent; followers may forget them. */
    OUTBOX_ACK(51);

    final int code;

    Op(int code) {
        this.code = code;
    }

    /** Calls that send codes or messages to a SIM, which a per-bank rate limit applies to. */
    boolean rateLimited() {
        return this == PREPARE_OTP || this == PREPARE_UNLOCK || this == PREPARE_HANDOVER || this == SEND_INBOX_TEXT || this == START_REGISTRATION;
    }

    /** Pure reads: answered by the leader with ReadIndex, without a log entry. */
    boolean readOnly() {
        return switch (this) {
            case WORDING_MODE, ROOT_PUB, ENTRY_SIGNATURES, CURRENT_SIM, OWNS_SERVICE, ACTIVATION_TO_SIGN, REGISTRATION_SIM,
                 SLOT_STATE_MSISDN, SLOT_STATE_SIM, AUDIT -> true;
            default -> false;
        };
    }

    private static final Op[] BY_CODE = new Op[64];

    static {
        for (Op o : values()) BY_CODE[o.code] = o;
    }

    static Op of(int code) {
        Op o = code >= 0 && code < BY_CODE.length ? BY_CODE[code] : null;
        if (o == null) throw new IllegalArgumentException("unknown operation " + code);
        return o;
    }
}
