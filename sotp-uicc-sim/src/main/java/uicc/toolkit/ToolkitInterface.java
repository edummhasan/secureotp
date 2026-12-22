package uicc.toolkit;

import javacard.framework.Shareable;

/** The entry point the toolkit framework calls for each event the applet registered for. */
public interface ToolkitInterface extends Shareable {
    void processToolkit(short event) throws ToolkitException;
}
