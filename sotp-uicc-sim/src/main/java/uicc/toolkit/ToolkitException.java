package uicc.toolkit;

import javacard.framework.CardRuntimeException;

/** TS 102 241 ToolkitException (subset of reason codes). */
public class ToolkitException extends CardRuntimeException {
    public static final short HANDLER_NOT_AVAILABLE = 1;
    public static final short UNAVAILABLE_ELEMENT = 3;
    public static final short OUT_OF_TLV_BOUNDARIES = 4;
    public static final short HANDLER_OVERFLOW = 5;
    public static final short BAD_INPUT_PARAMETER = 6;
    public static final short EVENT_NOT_SUPPORTED = 7;
    public static final short EVENT_ALREADY_REGISTERED = 8;
    public static final short MENU_ENTRY_NOT_FOUND = 9;
    public static final short ALLOWED_LENGTH_EXCEEDED = 10;
    public static final short REGISTRY_ERROR = 11;
    public static final short NO_TIMER_AVAILABLE = 13;
    public static final short INVALID_TIMER_ID = 14;

    public ToolkitException(short reason) {
        super(reason);
    }

    public static void throwIt(short reason) throws ToolkitException {
        throw new ToolkitException(reason);
    }
}
