package bd.secureotp.applet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;

import bd.secureotp.lab.ScreenTexts;

/** The texts the SIM carries, against their source and against the size of a phone's screen command. */
class ScreenTextsTest {
    private static Path root() {
        Path dir = Path.of("").toAbsolutePath();
        while (!Files.exists(dir.resolve("sotp-applet/screens"))) dir = dir.getParent();
        return dir;
    }

    @Test
    void theAppletCarriesTheTextsOfTheTwoFiles() throws Exception {
        assertEquals(ScreenTexts.javaSource(root().resolve("sotp-applet/screens")),
                Files.readString(root().resolve("sotp-applet/src/main/java/bd/secureotp/applet/Txt.java")), "run bd.secureotp.lab.ScreenTexts");
    }

    @Test
    void everyPartOfATextFitsAScreenWithTheLongestNames() throws Exception {
        for (String lang : new String[] {"en", "bn"}) {
            Map<String, String> texts = ScreenTexts.read(root().resolve("sotp-applet/screens"), lang);
            for (Map.Entry<String, String> e : texts.entrySet()) {
                String full = e.getValue().replace("{acct}", texts.get("acct")).replace("{bank}", "B".repeat(40)).replace("{hint}", "4821")
                        .replace("{amount}", "42,949,672.95 Taka").replace("{payee}", "P".repeat(24)).replace("{label}", "L".repeat(24))
                        .replace("{code}", "4821 3977").replace("{n}", "16").replace("{state}", texts.get("st_shown")).replace("\\n", "\n");
                int max = lang.equals("bn") || e.getValue().contains("{payee}") ? 116 : 232;
                for (String part : full.split("\\| ")) assertTrue(part.length() <= max, lang + " " + e.getKey() + ": " + part.length());
            }
        }
    }
}
