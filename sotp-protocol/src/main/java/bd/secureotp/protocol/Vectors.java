package bd.secureotp.protocol;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Loads testvectors/vectors.json (TEST KEYS ONLY) from the repository root. Works from Maven and from Eclipse,
 * whose JUnit launches run in the module folder: it walks up until it finds testvectors/vectors.json.
 */
public final class Vectors {
    private static JsonNode root;

    private Vectors() {}

    public static synchronized JsonNode get() {
        if (root == null) {
            Path dir = Path.of("").toAbsolutePath();
            while (dir != null && !Files.exists(dir.resolve("testvectors/vectors.json"))) dir = dir.getParent();
            if (dir == null) throw new IllegalStateException("testvectors/vectors.json not found above " + Path.of("").toAbsolutePath());
            try {
                root = new ObjectMapper().readTree(dir.resolve("testvectors/vectors.json").toFile());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return root;
    }

    /** Hex value at a dotted path, e.g. "v20_sim_only.slot_proof.tag". */
    public static byte[] hex(String path) {
        return Hex.decode(text(path));
    }

    public static String text(String path) {
        JsonNode n = get();
        for (String p : path.split("\\.")) n = n.get(p);
        if (n == null) throw new IllegalArgumentException("no vector " + path);
        return n.asText();
    }
}
