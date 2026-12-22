package bd.secureotp.cluster;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;

/**
 * Where this software may talk without TLS: on the machine itself (loopback), or in a lab that says so
 * ({@code -Dsotp.lab.plaintext=true}, or {@code --lab} on a node). Anywhere else it refuses to start, instead of
 * running unprotected and saying nothing.
 */
public final class PlainText {
    public static final String PROPERTY = "sotp.lab.plaintext";

    private PlainText() {}

    static boolean allowed() {
        return Boolean.getBoolean(PROPERTY);
    }

    /** Throws if listening at this address without TLS would expose it to the network. */
    public static void require(InetSocketAddress at, String what) {
        InetAddress a = at.getAddress();
        if (a != null && a.isLoopbackAddress() || allowed()) return;
        throw new IllegalStateException("refusing to run " + what + " without TLS on " + at + "; configure TLS (or --lab in a closed lab)");
    }

    /** Throws if the URL is not https and leaves this machine. */
    public static void requireTls(URI url, String what) {
        if ("https".equalsIgnoreCase(url.getScheme()) || allowed()) return;
        try {
            if (url.getHost() != null && InetAddress.getByName(url.getHost()).isLoopbackAddress()) return;
        } catch (UnknownHostException e) {
            // not loopback
        }
        throw new IllegalArgumentException("refusing plain " + url.getScheme() + " for " + what + ": use https");
    }
}
