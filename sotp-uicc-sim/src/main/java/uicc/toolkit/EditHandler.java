package uicc.toolkit;

/** Write access to a handler (TS 102 241 EditHandler, subset). */
public interface EditHandler extends ViewHandler {
    void clear() throws ToolkitException;

    void appendArray(byte[] buffer, short offset, short length) throws ToolkitException;

    void appendTLV(byte tag, byte value) throws ToolkitException;

    void appendTLV(byte tag, short value) throws ToolkitException;

    void appendTLV(byte tag, byte[] value, short valueOffset, short valueLength) throws ToolkitException;
}
