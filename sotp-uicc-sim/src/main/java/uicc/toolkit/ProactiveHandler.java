package uicc.toolkit;

/** Builds and sends one proactive command; send() returns when the terminal answered (TS 102 241, subset). */
public interface ProactiveHandler extends EditHandler {
    void init(byte type, byte qualifier, byte dstDevice) throws ToolkitException;

    /** Sends the command and waits for the TERMINAL RESPONSE. Returns its general result. */
    byte send() throws ToolkitException;
}
