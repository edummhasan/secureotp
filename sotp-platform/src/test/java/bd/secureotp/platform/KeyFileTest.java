package bd.secureotp.platform;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import bd.secureotp.protocol.Hex;

/** The platform's keys without any hardware: one file and a passphrase. */
class KeyFileTest {
    private static final char[] PASS = "correct horse battery".toCharArray();

    @Test
    void theSameKeysOnEveryNodeAndNoneWithoutThePassphrase(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("platform.key");
        KeyFile.create(f, PASS);
        Hsm one = KeyFile.open(f, PASS), two = KeyFile.open(Files.copy(f, dir.resolve("copy")), PASS);
        assertArrayEquals(one.rootPublicKey(), two.rootPublicKey());
        byte[] psk = one.simPsk(new byte[8]);
        assertArrayEquals(psk, two.simPsk(new byte[8]));
        assertFalse(Hex.encode(Files.readAllBytes(f)).contains(Hex.encode(psk)));
        assertThrows(IOException.class, () -> KeyFile.open(f, "correct horse batterz".toCharArray()));
        assertThrows(IllegalArgumentException.class, () -> KeyFile.create(dir.resolve("weak"), "short".toCharArray()));
        assertThrows(IOException.class, () -> KeyFile.create(f, PASS), "never overwritten");
        assertArrayEquals(psk, KeyFile.open(f, PASS).simPsk(new byte[8]));
    }

    @Test
    void aChangedFileIsRefused(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("platform.key");
        KeyFile.create(f, PASS);
        byte[] b = Files.readAllBytes(f);
        for (int at : new int[] {0, 8, 24, 40, b.length - 1}) {
            byte[] c = b.clone();
            c[at] ^= 1;
            Files.write(f, c);
            assertThrows(IOException.class, () -> KeyFile.open(f, PASS), "byte " + at);
        }
    }
}
