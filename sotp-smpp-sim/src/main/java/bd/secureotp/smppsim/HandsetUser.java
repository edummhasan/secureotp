package bd.secureotp.smppsim;

import java.util.LinkedHashMap;

/** The person holding the phone: answers SIM Toolkit screens. */
public interface HandsetUser {
    /** DISPLAY TEXT. */
    void display(String text);

    /** GET INPUT. Return null to cancel (back / end key). */
    String getInput(String prompt, boolean hidden, int min, int max);

    /** SELECT ITEM. Return the chosen item id, or null to cancel. */
    Integer selectItem(String title, LinkedHashMap<Integer, String> items);

    /** DISPLAY TEXT that goes away by itself after this many seconds; 0: when the person closes it. */
    default void display(String text, int seconds) {
        display(text);
    }

    /** PLAY TONE. */
    default void tone() {}

    /** SET UP IDLE MODE TEXT: a line on the idle screen, or null for none. */
    default void idleText(String text) {}
}
