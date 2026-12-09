package bd.secureotp.platform;

import java.util.List;
import java.util.function.BiConsumer;

import bd.secureotp.protocol.Tpdu;

/** The platform's connection to the SMS network (an operator SMSC or aggregator over SMPP, or a test double). */
public interface SmsGateway {
    /** MT binary SMS for SIM data download: protocol_id 0x7F, data_coding 0xF6, UDHI. One call per segment list. */
    void sendDataDownload(String fromShortCode, String msisdn, List<Tpdu.Segment> segments);

    /** Plain text SMS to the customer's inbox (a bank receipt, never a code). */
    void sendText(String from, String msisdn, String text);

    /** MO segments arriving at the short code: (from msisdn, segment). */
    void onMo(BiConsumer<String, Tpdu.Segment> handler);
}
