package bd.secureotp.smppsim;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * A scripted customer for tests and demos. Queue answers with {@link #type} and {@link #choose}; every screen
 * is recorded. With no answer queued, inputs and menus are cancelled (the customer presses back).
 */
public final class ScriptedUser implements HandsetUser {
    private final Deque<Object> answers = new ArrayDeque<>();
    private final List<String> screens = Collections.synchronizedList(new ArrayList<>());
    private final boolean echo;
    private volatile String idleText;
    private volatile int tones, lastSeconds;

    public ScriptedUser(boolean echo) {
        this.echo = echo;
    }

    public ScriptedUser() {
        this(false);
    }

    /** Next GET INPUT answer. */
    public synchronized ScriptedUser type(String digits) {
        answers.add(digits);
        return this;
    }

    /**
     * Next GET INPUT answer, known only later (the setup code the bank shows in its own channel). Waits up to
     * 10 seconds for the supplier to return non-null, like a person reading the code off another screen.
     */
    public synchronized ScriptedUser typeWhenKnown(java.util.function.Supplier<String> digits) {
        answers.add(digits);
        return this;
    }

    /** Next SELECT ITEM answer, by the item's visible text (prefix match). */
    public synchronized ScriptedUser choose(String itemText) {
        answers.add(new Choice(itemText));
        return this;
    }

    public synchronized ScriptedUser cancel() {
        answers.add(Cancel.INSTANCE);
        return this;
    }

    public List<String> screens() {
        synchronized (screens) {
            return new ArrayList<>(screens);
        }
    }

    public String lastScreen() {
        synchronized (screens) {
            return screens.isEmpty() ? null : screens.get(screens.size() - 1);
        }
    }

    public synchronized int pendingAnswers() {
        return answers.size();
    }

    private void record(String s) {
        screens.add(s);
        if (echo) System.out.println("  [SIM screen] " + s.replace("\n", " / "));
    }

    /** The line on the idle screen, or null. */
    public String idleText() {
        return idleText;
    }

    /** How often the phone has sounded. */
    public int tones() {
        return tones;
    }

    /** Seconds the last text stays on screen; 0: until it is closed. */
    public int lastSeconds() {
        return lastSeconds;
    }

    @Override
    public void idleText(String text) {
        idleText = text;
        if (echo) System.out.println("  [idle screen] " + (text == null ? "(nothing)" : text));
    }

    @Override
    public synchronized void tone() {
        tones++;
    }

    @Override
    public void display(String text, int seconds) {
        lastSeconds = seconds;
        display(text);
    }

    @Override
    public void display(String text) {
        record(text);
    }

    @Override
    public synchronized String getInput(String prompt, boolean hidden, int min, int max) {
        record(prompt);
        Object a = answers.poll();
        if (a instanceof java.util.function.Supplier<?> sup) {
            long end = System.currentTimeMillis() + 10_000;
            Object v;
            while ((v = sup.get()) == null && System.currentTimeMillis() < end) {
                try {
                    wait(20);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
            a = v;
        }
        if (a instanceof String s) {
            if (echo) System.out.println("  [customer types] " + (hidden ? "*".repeat(s.length()) : s));
            return s;
        }
        return null;
    }

    @Override
    public synchronized Integer selectItem(String title, LinkedHashMap<Integer, String> items) {
        record(title + " " + items.values());
        Object a = answers.poll();
        if (a instanceof Choice c) {
            for (var e : items.entrySet()) {
                if (e.getValue().startsWith(c.text)) {
                    if (echo) System.out.println("  [customer chooses] " + e.getValue());
                    return e.getKey();
                }
            }
            throw new IllegalStateException("no item '" + c.text + "' in " + items.values());
        }
        return null;
    }

    private record Choice(String text) {}

    private enum Cancel { INSTANCE }
}
