package bd.secureotp.cluster;

/** No leader could be reached within the call timeout (a majority of nodes is down or unreachable). Retry later. */
public final class ClusterUnavailableException extends IllegalStateException {
    public ClusterUnavailableException(String message) {
        super(message);
    }
}
