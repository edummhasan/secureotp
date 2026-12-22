package bd.secureotp.probe;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * Card compatibility probe (lab only, own CAP: ant probe-cap). Tells, before the SecureOTP Classic-384 applet is loaded,
 * whether a card can run it: which algorithms exist, whether SHA-384, AES-256 and P-384 give the right answers (checked by
 * the host), how much memory is free, and timing loops. Many SIMs stop at P-256, so the P-384 lines matter most. The host
 * side is bd.secureotp.lab.CardProbe.
 *
 * INS 01 INFO    -> JC version(2) persistent free(4) transient-reset free(4) transient-deselect free(4)
 * INS 02 ALGS    -> one result byte per algorithm in ALG order: 00 ok, 01 not supported, 02 other error
 * INS 03 SHA384  data -> digest (48)
 * INS 04 AES256  data = key (32) || block (16) -> encrypted block (16)
 * INS 05 LOOP    P1 = operation (0 SHA-384 of 128 bytes, 1 AES-256 ECB 128 bytes, 2 ECDH, 3 nothing, 4 public key from a private
 *                one, 5 ECDSA sign, 6 ECDSA verify; 2 and 4 to 6 on P-384), P2 = repetitions; the host times the APDU
 * INS 06 EC      data = private key (48) || peer public key (97) -> own public key (97) || ECDH X (48)
 * INS 07 SIGN    data = private key (48) || message -> ECDSA-SHA-384 signature, DER
 */
public final class SotpProbeApplet extends Applet {
    static final byte INS_INFO = 0x01, INS_ALGS = 0x02, INS_SHA384 = 0x03, INS_AES256 = 0x04, INS_LOOP = 0x05,
            INS_EC = 0x06, INS_SIGN = 0x07;
    static final byte ALGS = 9;

    private final short[] mem;
    private final byte[] tmp;
    private MessageDigest sha;
    private Cipher aes;
    private AESKey aesKey;
    private ECPrivateKey priv;
    private ECPublicKey pub;
    private KeyAgreement x, xy;
    private Signature ecdsa;

    private SotpProbeApplet() {
        mem = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_RESET);
        tmp = JCSystem.makeTransientByteArray((short) 256, JCSystem.CLEAR_ON_RESET);
    }

    public static void install(byte[] b, short off, byte len) {
        new SotpProbeApplet().register(b, (short) (off + 1), b[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();
        short off = ISO7816.OFFSET_CDATA;
        switch (buf[ISO7816.OFFSET_INS]) {
            case INS_INFO: {
                Util.setShort(buf, (short) 0, JCSystem.getVersion());
                short o = 2;
                o = memory(buf, o, JCSystem.MEMORY_TYPE_PERSISTENT);
                o = memory(buf, o, JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
                o = memory(buf, o, JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
                apdu.setOutgoingAndSend((short) 0, o);
                return;
            }
            case INS_ALGS:
                apdu.setOutgoingAndSend((short) 0, algs(buf));
                return;
            case INS_SHA384:
                apdu.setOutgoingAndSend((short) 0, sha().doFinal(buf, off, len, buf, (short) 0));
                return;
            case INS_AES256:
                if (len != 48) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                aes(buf, off);
                apdu.setOutgoingAndSend((short) 0, aes.doFinal(buf, (short) (off + 32), (short) 16, buf, (short) 0));
                return;
            case INS_EC:
                if (len != (short) (P384.LEN + P384.POINT)) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                Util.arrayCopyNonAtomic(buf, off, tmp, (short) 0, len);
                publicKey(tmp, buf, (short) 0);
                ecdh(tmp, tmp, P384.LEN, buf, P384.POINT);
                apdu.setOutgoingAndSend((short) 0, (short) (P384.POINT + P384.LEN));
                return;
            case INS_SIGN:
                if (len <= P384.LEN) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                Util.arrayCopyNonAtomic(buf, off, tmp, (short) 0, P384.LEN);
                signInit(tmp);
                apdu.setOutgoingAndSend((short) 0, ecdsa.sign(buf, (short) (off + P384.LEN), (short) (len - P384.LEN), buf, (short) 0));
                return;
            case INS_LOOP:
                loop(buf[ISO7816.OFFSET_P1], (short) (buf[ISO7816.OFFSET_P2] & 0xFF));
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private short memory(byte[] buf, short o, byte type) {
        try {
            JCSystem.getAvailableMemory(mem, (short) 0, type);
            Util.setShort(buf, o, mem[0]);
            Util.setShort(buf, (short) (o + 2), mem[1]);
        } catch (Exception e) {        // Java Card before 3.0.1: 16-bit value, capped at 32767
            Util.setShort(buf, o, (short) 0);
            Util.setShort(buf, (short) (o + 2), JCSystem.getAvailableMemory(type));
        }
        return (short) (o + 4);
    }

    private MessageDigest sha() {
        if (sha == null) sha = MessageDigest.getInstance(MessageDigest.ALG_SHA_384, false);
        return sha;
    }

    private void aes(byte[] key, short off) {
        if (aes == null) {
            aes = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
            aesKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_256, false);
        }
        aesKey.setKey(key, off);
        aes.init(aesKey, Cipher.MODE_ENCRYPT);
    }

    /** ALG order (the host's CardProbe.ALGS must match). */
    private short algs(byte[] buf) {
        for (byte a = 0; a < ALGS; a++) {
            byte r = 0;
            try {
                switch (a) {
                    case 0: MessageDigest.getInstance(MessageDigest.ALG_SHA_384, false); break;
                    case 1: Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false); break;
                    case 2: KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false); break;
                    case 3: KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_256, false); break;
                    case 4: RandomData.getInstance(RandomData.ALG_SECURE_RANDOM); break;
                    case 5: keys(); break;
                    case 6: KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false); break;
                    case 7: KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY, false); break;
                    default: Signature.getInstance(Signature.ALG_ECDSA_SHA_384, false); break;
                }
            } catch (CryptoException e) {
                r = e.getReason() == CryptoException.NO_SUCH_ALGORITHM ? (byte) 1 : (byte) 2;
            } catch (Exception e) {
                r = 2;
            }
            buf[a] = r;
        }
        return ALGS;
    }

    // ------------------------------------------------------------------ P-384, used the way the SecureOTP applet uses it
    private void keys() {
        if (priv != null) return;
        ECPublicKey q = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_384, false);
        ECPrivateKey d = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_384, false);
        P384.setCurve(q);
        P384.setCurve(d);
        pub = q;
        priv = d;
    }

    /** out = scalar * G, uncompressed. The scalar is d[0..48]. */
    private void publicKey(byte[] d, byte[] out, short off) {
        keys();
        if (xy == null) xy = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY, false);
        priv.setS(d, (short) 0, P384.LEN);
        xy.init(priv);
        short n = xy.generateSecret(P384.G, (short) 0, P384.POINT, out, off);
        if (n == (short) (P384.POINT - 1)) {        // some cards return X || Y without the 04 in front
            Util.arrayCopyNonAtomic(out, off, out, (short) (off + 1), n);
            out[off] = 0x04;
        }
    }

    private void ecdh(byte[] d, byte[] peer, short pOff, byte[] out, short off) {
        keys();
        if (x == null) x = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        priv.setS(d, (short) 0, P384.LEN);
        x.init(priv);
        x.generateSecret(peer, pOff, P384.POINT, out, off);
    }

    private void signInit(byte[] d) {
        keys();
        if (ecdsa == null) ecdsa = Signature.getInstance(Signature.ALG_ECDSA_SHA_384, false);
        priv.setS(d, (short) 0, P384.LEN);
        ecdsa.init(priv, Signature.MODE_SIGN);
    }

    private void loop(byte op, short reps) {
        Util.arrayFillNonAtomic(tmp, (short) 0, (short) 128, (byte) 0x5A);       // also a valid private key
        if (op == 0) {
            for (short i = 0; i < reps; i++) sha().doFinal(tmp, (short) 0, (short) 128, tmp, (short) 0);
        } else if (op == 1) {
            aes(tmp, (short) 0);
            for (short i = 0; i < reps; i++) aes.doFinal(tmp, (short) 0, (short) 128, tmp, (short) 0);
        } else if (op == 2) {
            for (short i = 0; i < reps; i++) ecdh(tmp, P384.G, (short) 0, tmp, (short) 128);
        } else if (op == 4) {
            for (short i = 0; i < reps; i++) publicKey(tmp, tmp, (short) 128);
        } else if (op == 5) {
            for (short i = 0; i < reps; i++) {
                signInit(tmp);
                ecdsa.sign(tmp, (short) 0, (short) 128, tmp, (short) 128);
            }
        } else if (op == 6) {
            publicKey(tmp, tmp, (short) 128);
            pub.setW(tmp, (short) 128, P384.POINT);
            signInit(tmp);
            short n = ecdsa.sign(tmp, (short) 0, (short) 128, tmp, (short) 128);
            for (short i = 0; i < reps; i++) {
                ecdsa.init(pub, Signature.MODE_VERIFY);
                if (!ecdsa.verify(tmp, (short) 0, (short) 128, tmp, (short) 128, n)) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
        } else if (op != 3) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }
}
