package uicc.toolkit;

/** Read access to a handler's list of simple TLVs (TS 102 241 ViewHandler, subset). */
public interface ViewHandler {
    short getLength() throws ToolkitException;

    short copy(short srcOffset, byte[] dstBuffer, short dstOffset, short dstLength) throws ToolkitException;

    byte findTLV(byte tag, byte occurrence) throws ToolkitException;

    short getValueLength() throws ToolkitException;

    byte getValueByte(short valueOffset) throws ToolkitException;

    short getValueShort(short valueOffset) throws ToolkitException;

    short copyValue(short valueOffset, byte[] dstBuffer, short dstOffset, short dstLength) throws ToolkitException;

    byte compareValue(short valueOffset, byte[] compareBuffer, short compareOffset, short compareLength) throws ToolkitException;

    short findAndCopyValue(byte tag, byte[] dstBuffer, short dstOffset) throws ToolkitException;
}
