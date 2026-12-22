package uicc.toolkit;

/** The TERMINAL RESPONSE to the last proactive command (TS 102 241 ProactiveResponseHandler, subset). */
public interface ProactiveResponseHandler extends ViewHandler {
    byte getGeneralResult() throws ToolkitException;

    short getAdditionalInformationLength() throws ToolkitException;

    byte getItemIdentifier() throws ToolkitException;

    short getTextStringLength() throws ToolkitException;

    byte getTextStringCodingScheme() throws ToolkitException;

    short copyTextString(byte[] dstBuffer, short dstOffset) throws ToolkitException;
}
