package uicc.toolkit;

/** An applet's entry in the toolkit registry (TS 102 241 ToolkitRegistry, subset). */
public interface ToolkitRegistry {
    void setEvent(short event) throws ToolkitException;

    void clearEvent(short event) throws ToolkitException;

    boolean isEventSet(short event);

    byte initMenuEntry(byte[] menuEntry, short offset, short length, byte nextAction, boolean helpSupported,
            byte iconQualifier, short iconIdentifier) throws ToolkitException;

    void disableMenuEntry(byte id) throws ToolkitException;

    void enableMenuEntry(byte id) throws ToolkitException;

    byte allocateTimer() throws ToolkitException;

    void releaseTimer(byte timerIdentifier) throws ToolkitException;
}
