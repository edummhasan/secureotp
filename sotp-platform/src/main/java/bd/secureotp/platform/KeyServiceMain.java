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
 *   --key-file /var/lib/secureotp-keys/platform.key   the platform's master key, closed with a passphrase: the same file on every node
 *   --passphrase-file FILE                 otherwise it asks at the keyboard. Never keep it beside backups of the key file
 *   --create-key-file FILE                 makes the key file, once for the whole platform, and stops
 *   --pkcs11 library:slot:pin:alias        instead of a key file, for those who have an HSM. Not needed
 *   --lab-seed-file FILE                   lab only, instead of a key file: the same file for every node
 * </pre>
 */
public final class KeyServiceMain {
    private KeyServiceMain() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> a = new HashMap<>();
        for (int i = 0; i + 1 < args.length; i += 2) a.put(args[i], args[i + 1]);
        if (a.containsKey("--create-key-file")) {
            KeyFile.create(Path.of(a.get("--create-key-file")), passphrase(a, true));
            System.out.println("Created " + a.get("--create-key-file") + ". Copy it to every node, keep a backup, and keep the passphrase somewhere else:"
                    + " without both, every SIM must be replaced.");
            return;
        }
        String socket = a.get("--socket"), banks = a.get("--banks");
        if (args.length % 2 != 0 || socket == null || banks == null) throw new IllegalArgumentException("--socket and --banks are needed");
        Hsm hsm;
        if (a.containsKey("--key-file")) {
            hsm = KeyFile.open(Path.of(a.get("--key-file")), passphrase(a, false));
        } else if (a.containsKey("--pkcs11")) {
            String[] p = a.get("--pkcs11").split(":", 4);
            String pin = p[2].startsWith("@") ? Files.readString(Path.of(p[2].substring(1)), StandardCharsets.UTF_8).trim() : p[2];
            hsm = new Pkcs11Hsm(p[0], Integer.parseInt(p[1]), pin.toCharArray(), p[3]);
        } else if (a.containsKey("--lab-seed-file")) {
            System.err.println("LAB KEYS: never use --lab-seed-file with real customers.");
            hsm = SoftHsm.fromLabSeed(Files.readString(Path.of(a.get("--lab-seed-file")), StandardCharsets.UTF_8).trim().getBytes(StandardCharsets.UTF_8));
        } else {
            throw new IllegalArgumentException("give --key-file, or --lab-seed-file (lab)");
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

    private static char[] passphrase(Map<String, String> a, boolean twice) throws java.io.IOException {
        if (a.containsKey("--passphrase-file")) return Files.readString(Path.of(a.get("--passphrase-file")), StandardCharsets.UTF_8).trim().toCharArray();
        java.io.Console console = System.console();
        if (console == null) throw new IllegalArgumentException("no keyboard here: give --passphrase-file");
        char[] p = console.readPassword("Passphrase of the key file: ");
        if (p == null || twice && !java.util.Arrays.equals(p, console.readPassword("Once more: "))) throw new IllegalArgumentException("the two do not match");
        return p;
    }
}
