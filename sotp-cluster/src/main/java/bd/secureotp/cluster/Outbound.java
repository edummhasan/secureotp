package bd.secureotp.cluster;

import java.util.List;

import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.Tpdu;

/** Something the platform wants to send while applying a log entry. Only the leader actually sends it. */
sealed interface Outbound {
    /** The key that keeps messages in order: the phone number for SMS, the bank for webhooks. */
    String lane();

    record DataDownload(String from, String msisdn, List<Tpdu.Segment> segments) implements Outbound {
        @Override
        public String lane() {
            return msisdn;
        }
    }

    record Text(String from, String msisdn, String text) implements Outbound {
        @Override
        public String lane() {
            return msisdn;
        }
    }

    /** @param eventId unique and identical on every node ("index.n"): banks use it to drop repeats */
    record Webhook(String senderId, String eventId, Platform.Event event) implements Outbound {
        @Override
        public String lane() {
            return senderId;
        }
    }
}
