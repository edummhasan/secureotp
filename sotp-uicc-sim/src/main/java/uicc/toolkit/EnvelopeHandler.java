package uicc.toolkit;

/** The ENVELOPE that triggered the current event (TS 102 241 EnvelopeHandler, subset). */
public interface EnvelopeHandler extends ViewHandler {
    byte getEnvelopeTag() throws ToolkitException;

    byte getItemIdentifier() throws ToolkitException;

    /** Offset of the secured data in the value of the first SMS TPDU TLV (use with findTLV + copyValue). */
    short getSecuredDataOffset() throws ToolkitException;

    /** Length of the secured data, without padding. */
    short getSecuredDataLength() throws ToolkitException;

    /** Offset of TP-UDL in the value of the first SMS TPDU TLV. */
    short getTPUDLOffset() throws ToolkitException;
}
