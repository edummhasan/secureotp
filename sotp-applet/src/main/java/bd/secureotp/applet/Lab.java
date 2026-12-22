package bd.secureotp.applet;

/**
 * LAB builds let a PC drive the applet with plain APDUs (ENVELOPE, FETCH, TERMINAL RESPONSE, INS 30 state) and accept
 * unsecured command packets. A production build must not: "ant cap" sets ENABLED to false, the compiler then drops
 * that code, and messages reach the applet only through uicc.toolkit after the card OS has checked their security.
 */
final class Lab {
    private Lab() {}

    static final boolean ENABLED = true;
}
