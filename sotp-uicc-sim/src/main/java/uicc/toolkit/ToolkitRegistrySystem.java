package uicc.toolkit;

import bd.secureotp.uiccsim.UiccSimulator;

/** Simulator binding: answers from the {@link UiccSimulator} that is running the current applet. */
public final class ToolkitRegistrySystem {
    private ToolkitRegistrySystem() {}

    public static ToolkitRegistry getEntry() throws ToolkitException {
        return UiccSimulator.current().getEntryRegistry();
    }
}
