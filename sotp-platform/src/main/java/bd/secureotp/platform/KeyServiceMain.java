package bd.secureotp.platform;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * Starts the {@link KeyService}: one beside each platform node, as an operating-system user of its own.
 *
 * <pre>
 *   --socket /run/secureotp/keys.sock      where the platform reaches it
 *   --client secureotp                     the user the platform runs as (it needs group access to the socket)
 *   --banks /var/lib/secureotp-keys/banks  which keys belong to which bank (created if missing)
 *   --pkcs11 library:slot:pin:alias        the HSM; write the PIN as @FILE
 *   --lab-seed-file FILE                   lab only, instead of --pkcs11: the same file for every node
 * </pre>
 */
public final class KeyServiceMain {
    private KeyServiceMain() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> a = new HashMap<>();
        for (int i = 0; i + 1 < args.length; i += 2) a.put(args[i], args[i + 1]);
        String socket = a.get("--socket"), banks = a.get("--banks");
        if (args.length % 2 != 0 || socket == null || banks == null) throw new IllegalArgumentException("--socket and --banks are needed");
        Hsm hsm;
        if (a.containsKey("--pkcs11")) {
            String[] p = a.get("--pkcs11").split(":", 4);
            String pin = p[2].startsWith("@") ? Files.readString(Path.of(p[2].substring(1)), StandardCharsets.UTF_8).trim() : p[2];
            hsm = new Pkcs11Hsm(p[0], Integer.parseInt(p[1]), pin.toCharArray(), p[3]);
        } else if (a.containsKey("--lab-seed-file")) {
            System.err.println("LAB KEYS: never use --lab-seed-file with real customers.");
            hsm = SoftHsm.fromLabSeed(Files.readString(Path.of(a.get("--lab-seed-file")), StandardCharsets.UTF_8).trim().getBytes(StandardCharsets.UTF_8));
        } else {
            throw new IllegalArgumentException("give --pkcs11 (HSM) or --lab-seed-file (lab)");
        }
        KeyService s = new KeyService(new HsmKeys(hsm, Path.of(banks)), Path.of(socket), a.get("--client"));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                s.close();
            } catch (java.io.IOException ignored) {
                // stopping anyway
            }
        }));
        System.out.println("SecureOTP key service at " + socket);
        Thread.currentThread().join();
    }
}
