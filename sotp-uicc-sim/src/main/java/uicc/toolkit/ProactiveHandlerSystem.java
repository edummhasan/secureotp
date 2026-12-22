package uicc.toolkit;

import bd.secureotp.uiccsim.UiccSimulator;

/** Simulator binding: answers from the {@link UiccSimulator} that is running the current applet. */
public final class ProactiveHandlerSystem {
    private ProactiveHandlerSystem() {}

    public static ProactiveHandler getTheHandler() throws ToolkitException {
        return UiccSimulator.current().getProactiveHandler();
    }
}
