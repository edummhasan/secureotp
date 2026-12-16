package uicc.toolkit;

/** Subset of the TS 102 241 / TS 102 223 constants that SecureOTP and the simulator use. */
public interface ToolkitConstants {
    // events
    short EVENT_PROFILE_DOWNLOAD = 1;
    short EVENT_FORMATTED_SMS_PP_ENV = 2;
    short EVENT_FORMATTED_SMS_PP_UPD = 3;
    short EVENT_UNFORMATTED_SMS_PP_ENV = 4;
    short EVENT_UNFORMATTED_SMS_PP_UPD = 5;
    short EVENT_UNFORMATTED_SMS_CB = 6;
    short EVENT_MENU_SELECTION = 7;
    short EVENT_MENU_SELECTION_HELP_REQUEST = 8;
    short EVENT_CALL_CONTROL_BY_NAA = 9;
    short EVENT_TIMER_EXPIRATION = 11;

    // BER-TLV tags
    byte BTAG_PROACTIVE_UICC_COMMAND = (byte) 0xD0;
    byte BTAG_SMS_PP_DOWNLOAD = (byte) 0xD1;
    byte BTAG_MENU_SELECTION = (byte) 0xD3;
    byte BTAG_TIMER_EXPIRATION = (byte) 0xD7;

    // simple TLV tags (comprehension required bit clear)
    byte TAG_COMMAND_DETAILS = 0x01;
    byte TAG_DEVICE_IDENTITIES = 0x02;
    byte TAG_RESULT = 0x03;
    byte TAG_ALPHA_IDENTIFIER = 0x05;
    byte TAG_ADDRESS = 0x06;
    byte TAG_SMS_TPDU = 0x0B;
    byte TAG_TEXT_STRING = 0x0D;
    byte TAG_ITEM = 0x0F;
    byte TAG_ITEM_IDENTIFIER = 0x10;
    byte TAG_RESPONSE_LENGTH = 0x11;
    byte TAG_TIMER_IDENTIFIER = 0x24;
    byte TAG_TIMER_VALUE = 0x25;
    byte TAG_SET_CR = (byte) 0x80;

    // findTLV results
    byte TLV_NOT_FOUND = 0;
    byte TLV_FOUND_CR_NOT_SET = 1;
    byte TLV_FOUND_CR_SET = 2;

    // proactive commands
    byte PRO_CMD_SEND_SHORT_MESSAGE = 0x13;
    byte PRO_CMD_DISPLAY_TEXT = 0x21;
    byte PRO_CMD_GET_INPUT = 0x23;
    byte PRO_CMD_SELECT_ITEM = 0x24;
    byte PRO_CMD_SET_UP_MENU = 0x25;
    byte PRO_CMD_TIMER_MANAGEMENT = 0x27;

    // device identities
    byte DEV_ID_KEYPAD = 0x01;
    byte DEV_ID_DISPLAY = 0x02;
    byte DEV_ID_UICC = (byte) 0x81;
    byte DEV_ID_TERMINAL = (byte) 0x82;
    byte DEV_ID_NETWORK = (byte) 0x83;

    // general results
    byte RES_CMD_PERF = 0x00;
    byte RES_CMD_PERF_SESSION_TERM_USER = 0x10;
    byte RES_CMD_PERF_BACKWARD_MOVE_REQ = 0x11;
    byte RES_CMD_PERF_NO_RESP_FROM_USER = 0x12;
    byte RES_ERROR_TERMINAL_UNABLE_PROCESS_COMMAND = 0x20;
    byte RES_ERROR_CMD_BEYOND_TERMINAL_CAPAB = 0x30;
}
