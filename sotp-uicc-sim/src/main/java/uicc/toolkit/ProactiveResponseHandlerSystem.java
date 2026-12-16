package uicc.toolkit;

import bd.secureotp.uiccsim.UiccSimulator;

/** Simulator binding: answers from the {@link UiccSimulator} that is running the current applet. */
public final class ProactiveResponseHandlerSystem {
    private ProactiveResponseHandlerSystem() {}

    public static ProactiveResponseHandler getTheHandler() throws ToolkitException {
        return UiccSimulator.current().getProactiveResponseHandler();
    }
}
