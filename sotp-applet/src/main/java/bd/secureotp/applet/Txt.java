/*
 * Screen text (English). Same wording as reference-python/secureotp/screens.py.
 * Bangla (UCS2) is a TODO: open issue #20 decides what fits on a screen.
 */
package bd.secureotp.applet;

final class Txt {
    private Txt() {}

    /** Set up SecureOTP for  */
    static final byte[] SETUP1 = {'S', 'e', 't', ' ', 'u', 'p', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'f', 'o', 'r', ' '};
    /**  account ending  */
    static final byte[] ACCT = {' ', 'a', 'c', 'c', 'o', 'u', 'n', 't', ' ', 'e', 'n', 'd', 'i', 'n', 'g', ' '};
    /** . Enter the setup code from  */
    static final byte[] SETUP2 = {'.', ' ', 'E', 'n', 't', 'e', 'r', ' ', 't', 'h', 'e', ' ', 's', 'e', 't', 'u', 'p', ' ', 'c', 'o', 'd', 'e', ' ', 'f', 'r', 'o', 'm', ' '};
    /** . It is not your PIN. */
    static final byte[] SETUP3 = {'.', ' ', 'I', 't', ' ', 'i', 's', ' ', 'n', 'o', 't', ' ', 'y', 'o', 'u', 'r', ' ', 'P', 'I', 'N', '.'};
    /** Add  */
    static final byte[] ADD1 = {'A', 'd', 'd', ' '};
    /**  to SecureOTP. Enter the setup code from  */
    static final byte[] ADD2 = {' ', 't', 'o', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', '.', ' ', 'E', 'n', 't', 'e', 'r', ' ', 't', 'h', 'e', ' ', 's', 'e', 't', 'u', 'p', ' ', 'c', 'o', 'd', 'e', ' ', 'f', 'r', 'o', 'm', ' '};
    /** . */
    static final byte[] DOT = {'.'};
    /** Choose a 4-6 digit SecureOTP PIN. Keep it secret. */
    static final byte[] CHOOSE_PIN = {'C', 'h', 'o', 'o', 's', 'e', ' ', 'a', ' ', '4', '-', '6', ' ', 'd', 'i', 'g', 'i', 't', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'P', 'I', 'N', '.', ' ', 'K', 'e', 'e', 'p', ' ', 'i', 't', ' ', 's', 'e', 'c', 'r', 'e', 't', '.'};
    /** Enter the same PIN again */
    static final byte[] PIN_AGAIN = {'E', 'n', 't', 'e', 'r', ' ', 't', 'h', 'e', ' ', 's', 'a', 'm', 'e', ' ', 'P', 'I', 'N', ' ', 'a', 'g', 'a', 'i', 'n'};
    /** The PINs did not match. Nothing was set up. Start again from  */
    static final byte[] PIN_MISMATCH = {'T', 'h', 'e', ' ', 'P', 'I', 'N', 's', ' ', 'd', 'i', 'd', ' ', 'n', 'o', 't', ' ', 'm', 'a', 't', 'c', 'h', '.', ' ', 'N', 'o', 't', 'h', 'i', 'n', 'g', ' ', 'w', 'a', 's', ' ', 's', 'e', 't', ' ', 'u', 'p', '.', ' ', 'S', 't', 'a', 'r', 't', ' ', 'a', 'g', 'a', 'i', 'n', ' ', 'f', 'r', 'o', 'm', ' '};
    /** Setup sent. Waiting for  */
    static final byte[] SETUP_SENT1 = {'S', 'e', 't', 'u', 'p', ' ', 's', 'e', 'n', 't', '.', ' ', 'W', 'a', 'i', 't', 'i', 'n', 'g', ' ', 'f', 'o', 'r', ' '};
    /**  to confirm. You can close this screen. */
    static final byte[] SETUP_SENT2 = {' ', 't', 'o', ' ', 'c', 'o', 'n', 'f', 'i', 'r', 'm', '.', ' ', 'Y', 'o', 'u', ' ', 'c', 'a', 'n', ' ', 'c', 'l', 'o', 's', 'e', ' ', 't', 'h', 'i', 's', ' ', 's', 'c', 'r', 'e', 'e', 'n', '.'};
    /**  is ready. Codes from  */
    static final byte[] READY1 = {' ', 'i', 's', ' ', 'r', 'e', 'a', 'd', 'y', '.', ' ', 'C', 'o', 'd', 'e', 's', ' ', 'f', 'r', 'o', 'm', ' '};
    /**  will now come here. */
    static final byte[] READY2 = {' ', 'w', 'i', 'l', 'l', ' ', 'n', 'o', 'w', ' ', 'c', 'o', 'm', 'e', ' ', 'h', 'e', 'r', 'e', '.'};
    /**  is ready. Because your SIM changed,  */
    static final byte[] COOL1 = {' ', 'i', 's', ' ', 'r', 'e', 'a', 'd', 'y', '.', ' ', 'B', 'e', 'c', 'a', 'u', 's', 'e', ' ', 'y', 'o', 'u', 'r', ' ', 'S', 'I', 'M', ' ', 'c', 'h', 'a', 'n', 'g', 'e', 'd', ',', ' '};
    /**  may ask for extra checks for 48 hours. */
    static final byte[] COOL2 = {' ', 'm', 'a', 'y', ' ', 'a', 's', 'k', ' ', 'f', 'o', 'r', ' ', 'e', 'x', 't', 'r', 'a', ' ', 'c', 'h', 'e', 'c', 'k', 's', ' ', 'f', 'o', 'r', ' ', '4', '8', ' ', 'h', 'o', 'u', 'r', 's', '.'};
    /** Approve this change on your old SIM. If you no longer have it, contact  */
    static final byte[] WAIT_OLD = {'A', 'p', 'p', 'r', 'o', 'v', 'e', ' ', 't', 'h', 'i', 's', ' ', 'c', 'h', 'a', 'n', 'g', 'e', ' ', 'o', 'n', ' ', 'y', 'o', 'u', 'r', ' ', 'o', 'l', 'd', ' ', 'S', 'I', 'M', '.', ' ', 'I', 'f', ' ', 'y', 'o', 'u', ' ', 'n', 'o', ' ', 'l', 'o', 'n', 'g', 'e', 'r', ' ', 'h', 'a', 'v', 'e', ' ', 'i', 't', ',', ' ', 'c', 'o', 'n', 't', 'a', 'c', 't', ' '};
    /**  was not added to this SIM. If this was you, contact  */
    static final byte[] BLOCKED1 = {' ', 'w', 'a', 's', ' ', 'n', 'o', 't', ' ', 'a', 'd', 'd', 'e', 'd', ' ', 't', 'o', ' ', 't', 'h', 'i', 's', ' ', 'S', 'I', 'M', '.', ' ', 'I', 'f', ' ', 't', 'h', 'i', 's', ' ', 'w', 'a', 's', ' ', 'y', 'o', 'u', ',', ' ', 'c', 'o', 'n', 't', 'a', 'c', 't', ' '};
    /** The setup code did not match. Nothing was added. Ask  */
    static final byte[] FAILED1 = {'T', 'h', 'e', ' ', 's', 'e', 't', 'u', 'p', ' ', 'c', 'o', 'd', 'e', ' ', 'd', 'i', 'd', ' ', 'n', 'o', 't', ' ', 'm', 'a', 't', 'c', 'h', '.', ' ', 'N', 'o', 't', 'h', 'i', 'n', 'g', ' ', 'w', 'a', 's', ' ', 'a', 'd', 'd', 'e', 'd', '.', ' ', 'A', 's', 'k', ' '};
    /**  for a new code. */
    static final byte[] FAILED2 = {' ', 'f', 'o', 'r', ' ', 'a', ' ', 'n', 'e', 'w', ' ', 'c', 'o', 'd', 'e', '.'};
    /**  has moved to your new SIM. This SIM no longer gets  */
    static final byte[] MOVED1 = {' ', 'h', 'a', 's', ' ', 'm', 'o', 'v', 'e', 'd', ' ', 't', 'o', ' ', 'y', 'o', 'u', 'r', ' ', 'n', 'e', 'w', ' ', 'S', 'I', 'M', '.', ' ', 'T', 'h', 'i', 's', ' ', 'S', 'I', 'M', ' ', 'n', 'o', ' ', 'l', 'o', 'n', 'g', 'e', 'r', ' ', 'g', 'e', 't', 's', ' '};
    /**  codes. */
    static final byte[] MOVED2 = {' ', 'c', 'o', 'd', 'e', 's', '.'};
    /**  was removed from SecureOTP. */
    static final byte[] REMOVED = {' ', 'w', 'a', 's', ' ', 'r', 'e', 'm', 'o', 'v', 'e', 'd', ' ', 'f', 'r', 'o', 'm', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', '.'};
    /** SecureOTP:  */
    static final byte[] NOTIFY = {'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ':', ' '};
    /**  request */
    static final byte[] REQUEST = {' ', 'r', 'e', 'q', 'u', 'e', 's', 't'};
    /**  payment code */
    static final byte[] PAYMENT_CODE = {' ', 'p', 'a', 'y', 'm', 'e', 'n', 't', ' ', 'c', 'o', 'd', 'e'};
    /** Show code */
    static final byte[] SHOW = {'S', 'h', 'o', 'w', ' ', 'c', 'o', 'd', 'e'};
    /** Later */
    static final byte[] LATER = {'L', 'a', 't', 'e', 'r'};
    /** I didn't request this */
    static final byte[] NOT_ME = {'I', ' ', 'd', 'i', 'd', 'n', '\'', 't', ' ', 'r', 'e', 'q', 'u', 'e', 's', 't', ' ', 't', 'h', 'i', 's'};
    /**  sign-in. Enter your SecureOTP PIN to see your code. */
    static final byte[] PIN_SIGNIN = {' ', 's', 'i', 'g', 'n', '-', 'i', 'n', '.', ' ', 'E', 'n', 't', 'e', 'r', ' ', 'y', 'o', 'u', 'r', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'P', 'I', 'N', ' ', 't', 'o', ' ', 's', 'e', 'e', ' ', 'y', 'o', 'u', 'r', ' ', 'c', 'o', 'd', 'e', '.'};
    /** : pay  */
    static final byte[] PAY = {':', ' ', 'p', 'a', 'y', ' '};
    /**  to  */
    static final byte[] TO = {' ', 't', 'o', ' '};
    /** . Enter your SecureOTP PIN to see your code. */
    static final byte[] PIN_PAY2 = {'.', ' ', 'E', 'n', 't', 'e', 'r', ' ', 'y', 'o', 'u', 'r', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'P', 'I', 'N', ' ', 't', 'o', ' ', 's', 'e', 'e', ' ', 'y', 'o', 'u', 'r', ' ', 'c', 'o', 'd', 'e', '.'};
    /** \nEnter this code on the  */
    static final byte[] CODE1 = {'\n', 'E', 'n', 't', 'e', 'r', ' ', 't', 'h', 'i', 's', ' ', 'c', 'o', 'd', 'e', ' ', 'o', 'n', ' ', 't', 'h', 'e', ' '};
    /**  screen. Never tell anyone this code. */
    static final byte[] CODE2 = {' ', 's', 'c', 'r', 'e', 'e', 'n', '.', ' ', 'N', 'e', 'v', 'e', 'r', ' ', 't', 'e', 'l', 'l', ' ', 'a', 'n', 'y', 'o', 'n', 'e', ' ', 't', 'h', 'i', 's', ' ', 'c', 'o', 'd', 'e', '.'};
    /** \nFor  */
    static final byte[] FOR = {'\n', 'F', 'o', 'r', ' '};
    /**  at  */
    static final byte[] AT = {' ', 'a', 't', ' '};
    /** . Never tell anyone this code. */
    static final byte[] NEVER = {'.', ' ', 'N', 'e', 'v', 'e', 'r', ' ', 't', 'e', 'l', 'l', ' ', 'a', 'n', 'y', 'o', 'n', 'e', ' ', 't', 'h', 'i', 's', ' ', 'c', 'o', 'd', 'e', '.'};
    /** This code request expired. Ask  */
    static final byte[] EXPIRED = {'T', 'h', 'i', 's', ' ', 'c', 'o', 'd', 'e', ' ', 'r', 'e', 'q', 'u', 'e', 's', 't', ' ', 'e', 'x', 'p', 'i', 'r', 'e', 'd', '.', ' ', 'A', 's', 'k', ' '};
    /** Reported to  */
    static final byte[] REPORTED = {'R', 'e', 'p', 'o', 'r', 't', 'e', 'd', ' ', 't', 'o', ' '};
    /** . Do not share any code. */
    static final byte[] REPORTED2 = {'.', ' ', 'D', 'o', ' ', 'n', 'o', 't', ' ', 's', 'h', 'a', 'r', 'e', ' ', 'a', 'n', 'y', ' ', 'c', 'o', 'd', 'e', '.'};
    /** Wrong PIN.  */
    static final byte[] WRONG_PIN = {'W', 'r', 'o', 'n', 'g', ' ', 'P', 'I', 'N', '.', ' '};
    /**  tries left. */
    static final byte[] TRIES_LEFT = {' ', 't', 'r', 'i', 'e', 's', ' ', 'l', 'e', 'f', 't', '.'};
    /** SecureOTP locked. Contact your bank. */
    static final byte[] LOCKED = {'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'l', 'o', 'c', 'k', 'e', 'd', '.', ' ', 'C', 'o', 'n', 't', 'a', 'c', 't', ' ', 'y', 'o', 'u', 'r', ' ', 'b', 'a', 'n', 'k', '.'};
    /** SecureOTP */
    static final byte[] MAIN = {'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P'};
    /** Pending requests */
    static final byte[] PENDING = {'P', 'e', 'n', 'd', 'i', 'n', 'g', ' ', 'r', 'e', 'q', 'u', 'e', 's', 't', 's'};
    /** Settings */
    static final byte[] SETTINGS = {'S', 'e', 't', 't', 'i', 'n', 'g', 's'};
    /** No requests. */
    static final byte[] NO_PENDING = {'N', 'o', ' ', 'r', 'e', 'q', 'u', 'e', 's', 't', 's', '.'};
    /** SecureOTP: pending requests */
    static final byte[] PENDING_TITLE = {'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ':', ' ', 'p', 'e', 'n', 'd', 'i', 'n', 'g', ' ', 'r', 'e', 'q', 'u', 'e', 's', 't', 's'};
    /**  sign-in:  */
    static final byte[] SIGNIN_KIND = {' ', 's', 'i', 'g', 'n', '-', 'i', 'n', ':', ' '};
    /**  payment:  */
    static final byte[] PAYMENT_KIND = {' ', 'p', 'a', 'y', 'm', 'e', 'n', 't', ':', ' '};
    /** waiting for you */
    static final byte[] ST_NEW = {'w', 'a', 'i', 't', 'i', 'n', 'g', ' ', 'f', 'o', 'r', ' ', 'y', 'o', 'u'};
    /** code shown */
    static final byte[] ST_SHOWN = {'c', 'o', 'd', 'e', ' ', 's', 'h', 'o', 'w', 'n'};
    /** expired */
    static final byte[] ST_EXPIRED = {'e', 'x', 'p', 'i', 'r', 'e', 'd'};
    /** reported */
    static final byte[] ST_REPORTED = {'r', 'e', 'p', 'o', 'r', 't', 'e', 'd'};
    /** Enter your SecureOTP PIN to change settings. */
    static final byte[] PIN_SETTINGS = {'E', 'n', 't', 'e', 'r', ' ', 'y', 'o', 'u', 'r', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'P', 'I', 'N', ' ', 't', 'o', ' ', 'c', 'h', 'a', 'n', 'g', 'e', ' ', 's', 'e', 't', 't', 'i', 'n', 'g', 's', '.'};
    /** When codes are deleted from the SIM */
    static final byte[] SET_KEEP = {'W', 'h', 'e', 'n', ' ', 'c', 'o', 'd', 'e', 's', ' ', 'a', 'r', 'e', ' ', 'd', 'e', 'l', 'e', 't', 'e', 'd', ' ', 'f', 'r', 'o', 'm', ' ', 't', 'h', 'e', ' ', 'S', 'I', 'M'};
    /** 5 minutes after they arrive */
    static final byte[] KP_5 = {'5', ' ', 'm', 'i', 'n', 'u', 't', 'e', 's', ' ', 'a', 'f', 't', 'e', 'r', ' ', 't', 'h', 'e', 'y', ' ', 'a', 'r', 'r', 'i', 'v', 'e'};
    /** 10 minutes after they arrive */
    static final byte[] KP_10 = {'1', '0', ' ', 'm', 'i', 'n', 'u', 't', 'e', 's', ' ', 'a', 'f', 't', 'e', 'r', ' ', 't', 'h', 'e', 'y', ' ', 'a', 'r', 'r', 'i', 'v', 'e'};
    /** Saved. */
    static final byte[] SAVED = {'S', 'a', 'v', 'e', 'd', '.'};
    /**  has checked it's you. Choose a new 4-6 digit SecureOTP PIN. */
    static final byte[] UNLOCK1 = {' ', 'h', 'a', 's', ' ', 'c', 'h', 'e', 'c', 'k', 'e', 'd', ' ', 'i', 't', '\'', 's', ' ', 'y', 'o', 'u', '.', ' ', 'C', 'h', 'o', 'o', 's', 'e', ' ', 'a', ' ', 'n', 'e', 'w', ' ', '4', '-', '6', ' ', 'd', 'i', 'g', 'i', 't', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'P', 'I', 'N', '.'};
    /** PIN changed. */
    static final byte[] PIN_CHANGED = {'P', 'I', 'N', ' ', 'c', 'h', 'a', 'n', 'g', 'e', 'd', '.'};
    /** Tk  */
    static final byte[] TK = {'T', 'k', ' '};

    // move to a new SIM (old SIM)
    /** : move SecureOTP to  */
    static final byte[] MOVE_Q = {':', ' ', 'm', 'o', 'v', 'e', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 't', 'o', ' '};
    /** ? */
    static final byte[] Q = {'?'};
    /** Approve move */
    static final byte[] APPROVE_MOVE = {'A', 'p', 'p', 'r', 'o', 'v', 'e', ' ', 'm', 'o', 'v', 'e'};
    /** Approve moving  */
    static final byte[] PIN_MOVE1 = {'A', 'p', 'p', 'r', 'o', 'v', 'e', ' ', 'm', 'o', 'v', 'i', 'n', 'g', ' '};
    /** . Enter your SecureOTP PIN. */
    static final byte[] PIN_MOVE3 = {'.', ' ', 'E', 'n', 't', 'e', 'r', ' ', 'y', 'o', 'u', 'r', ' ', 'S', 'e', 'c', 'u', 'r', 'e', 'O', 'T', 'P', ' ', 'P', 'I', 'N', '.'};
    /** Approved. Waiting for  */
    static final byte[] MOVE_SENT1 = {'A', 'p', 'p', 'r', 'o', 'v', 'e', 'd', '.', ' ', 'W', 'a', 'i', 't', 'i', 'n', 'g', ' ', 'f', 'o', 'r', ' '};
    /**  to confirm the move. */
    static final byte[] MOVE_SENT2 = {' ', 't', 'o', ' ', 'c', 'o', 'n', 'f', 'i', 'r', 'm', ' ', 't', 'h', 'e', ' ', 'm', 'o', 'v', 'e', '.'};
    /** Blocked.  */
    static final byte[] MOVE_BLOCKED1 = {'B', 'l', 'o', 'c', 'k', 'e', 'd', '.', ' '};
    /**  has been told this was not you. */
    static final byte[] MOVE_BLOCKED2 = {' ', 'h', 'a', 's', ' ', 'b', 'e', 'e', 'n', ' ', 't', 'o', 'l', 'd', ' ', 't', 'h', 'i', 's', ' ', 'w', 'a', 's', ' ', 'n', 'o', 't', ' ', 'y', 'o', 'u', '.'};

    /** :  */
    static final byte[] COLON = {':', ' '};
}
