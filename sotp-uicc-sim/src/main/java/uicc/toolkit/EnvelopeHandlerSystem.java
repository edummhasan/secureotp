package uicc.toolkit;

import bd.secureotp.uiccsim.UiccSimulator;

/** Simulator binding: answers from the {@link UiccSimulator} that is running the current applet. */
public final class EnvelopeHandlerSystem {
    private EnvelopeHandlerSystem() {}

    public static EnvelopeHandler getTheHandler() throws ToolkitException {
        return UiccSimulator.current().getEnvelopeHandler();
    }
}
