package bd.secureotp.cluster;

import java.net.http.HttpClient;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import bd.secureotp.platform.Platform;
import bd.secureotp.protocol.SotpCrypto;

/**
 * Finds where a bank's events go. In one JVM (lab, tests) banks register their {@link Platform.Webhook} object in a
 * {@link Directory}; across machines each node is configured with each bank's HTTPS URL ({@link HttpWebhook}).
 * Delivery is at-least-once: after a fail-over the new leader may repeat a few recent events, each with the same
 * event id, so a bank must ignore an event id it has already handled.
 */
public interface WebhookResolver {
    /** The bank's endpoint, or null if this node knows none. */
    Platform.Webhook resolve(String senderId);

    /** In-process directory shared by the nodes of a lab cluster and the client that registers the banks. */
    final class Directory implements WebhookResolver {
        private final Map<String, Platform.Webhook> hooks = new ConcurrentHashMap<>();

        public void put(String senderId, Platform.Webhook hook) {
            hooks.put(senderId, hook);
        }

        @Override
        public Platform.Webhook resolve(String senderId) {
            return hooks.get(senderId);
        }
    }

    /**
     * Fixed URLs per bank (from the node's command line).
     *
     * @param signer the platform's signing key ({@link bd.secureotp.platform.Hsm#signingKey()}): every event is signed
     * @param http   the client to use ({@link PqTls#httpClient})
     */
    static WebhookResolver urls(Map<String, String> urlBySender, SotpCrypto.DsaKeyPair signer, HttpClient http) {
        Map<String, Platform.Webhook> hooks = new ConcurrentHashMap<>();
        urlBySender.forEach((s, u) -> hooks.put(s, new HttpWebhook(u, signer, http)));
        return hooks::get;
    }
}
