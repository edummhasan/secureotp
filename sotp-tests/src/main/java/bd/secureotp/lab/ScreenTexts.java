package bd.secureotp.lab;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns the SIM's screen texts (sotp-applet/screens/en.txt and bn.txt) into the applet's Txt.java. Run it in the project folder
 * after changing a text: a SIM has no strings, so the applet carries one byte for each character.
 *
 * A byte from 20 to 7E is itself; 80 to FF is a Bangla letter (U+0980 to U+09FF); 0E is the Bangla full stop (U+0964); 0A is a new
 * line; 0C marks where a long text may go on to a second screen; the others stand for what the SIM fills in.
 */
public final class ScreenTexts {
    private ScreenTexts() {}

    private static final Map<String, Integer> MARKS = marks();
    private static final Path DIR = Path.of("sotp-applet/screens");
    private static final Path OUT = Path.of("sotp-applet/src/main/java/bd/secureotp/applet/Txt.java");

    private static Map<String, Integer> marks() {
        Map<String, Integer> m = new LinkedHashMap<>();
        m.put("{bank}", 1);
        m.put("{acct}", 2);
        m.put("{amount}", 3);
        m.put("{payee}", 4);
        m.put("{code}", 5);
        m.put("{label}", 6);
        m.put("{n}", 7);
        m.put("{state}", 8);
        m.put("{hint}", 11);
        m.put("\\n", 10);
        m.put("|", 12);
        m.put("\u0964", 14);
        return m;
    }

    /** Key to text, in the order of the file. lang: en or bn. */
    public static Map<String, String> read(Path dir, String lang) throws IOException {
        Map<String, String> out = new LinkedHashMap<>();
        for (String line : Files.readAllLines(dir.resolve(lang + ".txt"), StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) continue;
            int eq = line.indexOf(" = ");
            if (eq < 0) throw new IllegalArgumentException("not 'key = text': " + line);
            String text = line.substring(eq + 3);
            if (text.length() > 1 && text.startsWith("\"") && text.endsWith("\"")) text = text.substring(1, text.length() - 1);
            if (out.put(line.substring(0, eq), text) != null) throw new IllegalArgumentException("twice: " + line);
        }
        return out;
    }

    public static byte[] encode(String text) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < text.length(); ) {
            int at = i;
            String mark = MARKS.keySet().stream().filter(m -> text.startsWith(m, at)).findFirst().orElse(null);
            char c = text.charAt(i);
            if (mark != null) {
                out.write(MARKS.get(mark));
                i += mark.length();
                continue;
            }
            if (c >= 0x20 && c < 0x7F) out.write(c);
            else if (c >= 0x0980 && c <= 0x09FF) out.write(c - 0x0900);
            else throw new IllegalArgumentException("character U+" + Integer.toHexString(c) + " in: " + text);
            i++;
        }
        if (out.size() > 255) throw new IllegalArgumentException("too long: " + text);
        return out.toByteArray();
    }

    public static String javaSource(Path dir) throws IOException {
        Map<String, String> en = read(dir, "en"), bn = read(dir, "bn");
        List<String> keys = new ArrayList<>(en.keySet());
        if (!keys.equals(new ArrayList<>(bn.keySet()))) throw new IllegalArgumentException("en.txt and bn.txt must have the same keys in the same order");
        StringBuilder b = new StringBuilder("""
                /*
                 * Screen texts in English and Bangla. Made by bd.secureotp.lab.ScreenTexts from sotp-applet/screens/en.txt and bn.txt:
                 * change those, not this file. Each text is its length and then one byte for each character (see ScreenTexts).
                 */
                package bd.secureotp.applet;

                final class Txt {
                    private Txt() {}

                """);
        for (int i = 0; i < keys.size(); i++) b.append("    static final byte ").append(keys.get(i).toUpperCase()).append(" = ").append(i).append(";\n");
        table(b, "EN", en);
        table(b, "BN", bn);
        return b.append("}\n").toString();
    }

    private static void table(StringBuilder b, String name, Map<String, String> texts) {
        b.append("\n    static final byte[] ").append(name).append(" = {\n");
        for (Map.Entry<String, String> e : texts.entrySet()) {
            byte[] t = encode(e.getValue());
            b.append("        // ").append(e.getKey()).append(": ").append(e.getValue().replace("\\", "/")).append("\n        ").append((byte) t.length).append(',');
            for (byte x : t) b.append(' ').append(x).append(',');
            b.append('\n');
        }
        b.append("    };\n");
    }

    public static void main(String[] args) throws IOException {
        Files.writeString(OUT, javaSource(DIR), StandardCharsets.UTF_8);
        System.out.println("wrote " + OUT);
    }
}
