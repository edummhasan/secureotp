package bd.secureotp.probe;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.ECKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * Card compatibility probe (lab only, own CAP: ant probe-cap). Tells, before the SecureOTP applet is loaded,
 * whether a card can run it and how fast: which algorithms exist, whether P-256 key agreement gives the right
 * answer (open issue #19, checked by the host against BouncyCastle), how much memory is free, and timing loops
 * for open issue #18. The host side is bd.secureotp.lab.CardProbe.
 *
 * INS 01 INFO    -> JC version(2) persistent free(4) transient-reset free(4) transient-deselect free(4)
 * INS 02 ALGS    -> one result byte per algorithm in ALG order: 00 ok, 01 not supported, 02 other error
 * INS 03 ECDH    P1=1 PLAIN_XY / 0 PLAIN, data = host public point (65) -> card public (65) || secret
 * INS 04 SIGN    data = message -> card public (65) || ECDSA-SHA256 signature (DER)
 * INS 05 LOOP    P1 = operation (0 ECDH_XY, 1 ECDH_X, 2 ECDSA sign, 3 SHA-256 of 128 bytes, 4 AES-256 ECB 128 bytes,
 *                5 P-256 key pair generation), P2 = repetitions; the host times the APDU
 */
public final class SotpProbeApplet extends Applet {
    static final byte INS_INFO = 0x01, INS_ALGS = 0x02, INS_ECDH = 0x03, INS_SIGN = 0x04, INS_LOOP = 0x05;

    private static final byte[] P = {
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x01,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    private static final byte[] A = {
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x01,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFC};
    private static final byte[] B = {
            (byte) 0x5A, (byte) 0xC6, (byte) 0x35, (byte) 0xD8, (byte) 0xAA, (byte) 0x3A, (byte) 0x93, (byte) 0xE7,
            (byte) 0xB3, (byte) 0xEB, (byte) 0xBD, (byte) 0x55, (byte) 0x76, (byte) 0x98, (byte) 0x86, (byte) 0xBC,
            (byte) 0x65, (byte) 0x1D, (byte) 0x06, (byte) 0xB0, (byte) 0xCC, (byte) 0x53, (byte) 0xB0, (byte) 0xF6,
            (byte) 0x3B, (byte) 0xCE, (byte) 0x3C, (byte) 0x3E, (byte) 0x27, (byte) 0xD2, (byte) 0x60, (byte) 0x4B};
    private static final byte[] G = {
            (byte) 0x04, (byte) 0x6B, (byte) 0x17, (byte) 0xD1, (byte) 0xF2, (byte) 0xE1, (byte) 0x2C, (byte) 0x42,
            (byte) 0x47, (byte) 0xF8, (byte) 0xBC, (byte) 0xE6, (byte) 0xE5, (byte) 0x63, (byte) 0xA4, (byte) 0x40,
            (byte) 0xF2, (byte) 0x77, (byte) 0x03, (byte) 0x7D, (byte) 0x81, (byte) 0x2D, (byte) 0xEB, (byte) 0x33,
            (byte) 0xA0, (byte) 0xF4, (byte) 0xA1, (byte) 0x39, (byte) 0x45, (byte) 0xD8, (byte) 0x98, (byte) 0xC2,
            (byte) 0x96, (byte) 0x4F, (byte) 0xE3, (byte) 0x42, (byte) 0xE2, (byte) 0xFE, (byte) 0x1A, (byte) 0x7F,
            (byte) 0x9B, (byte) 0x8E, (byte) 0xE7, (byte) 0xEB, (byte) 0x4A, (byte) 0x7C, (byte) 0x0F, (byte) 0x9E,
            (byte) 0x16, (byte) 0x2B, (byte) 0xCE, (byte) 0x33, (byte) 0x57, (byte) 0x6B, (byte) 0x31, (byte) 0x5E,
            (byte) 0xCE, (byte) 0xCB, (byte) 0xB6, (byte) 0x40, (byte) 0x68, (byte) 0x37, (byte) 0xBF, (byte) 0x51,
            (byte) 0xF5};
    private static final byte[] N = {
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
            (byte) 0xBC, (byte) 0xE6, (byte) 0xFA, (byte) 0xAD, (byte) 0xA7, (byte) 0x17, (byte) 0x9E, (byte) 0x84,
            (byte) 0xF3, (byte) 0xB9, (byte) 0xCA, (byte) 0xC2, (byte) 0xFC, (byte) 0x63, (byte) 0x25, (byte) 0x51};


    private final short[] mem;
    private final byte[] tmp;
    private KeyPair kp;
    private KeyAgreement kaXY, kaX;
    private Signature ecdsa;
    private MessageDigest sha;
    private Cipher aes;
    private AESKey aesKey;

    private SotpProbeApplet() {
        mem = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_RESET);
        tmp = JCSystem.makeTransientByteArray((short) 160, JCSystem.CLEAR_ON_RESET);
    }

    public static void install(byte[] b, short off, byte len) {
        new SotpProbeApplet().register(b, (short) (off + 1), b[off]);
    }

    private static void curve(ECKey k) {
        k.setFieldFP(P, (short) 0, (short) 32);
        k.setA(A, (short) 0, (short) 32);
        k.setB(B, (short) 0, (short) 32);
        k.setG(G, (short) 0, (short) 65);
        k.setR(N, (short) 0, (short) 32);
        k.setK((short) 1);
    }

    private KeyPair keyPair() {
        if (kp == null) {
            kp = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
            curve((ECKey) kp.getPublic());
            curve((ECKey) kp.getPrivate());
        }
        return kp;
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
            case INS_ECDH: {
                boolean xy = buf[ISO7816.OFFSET_P1] == 1;
                Util.arrayCopyNonAtomic(buf, off, tmp, (short) 0, (short) 65);
                KeyPair k = keyPair();
                k.genKeyPair();
                KeyAgreement ka = xy ? xy() : x();
                ka.init(k.getPrivate());
                short n = ((ECPublicKey) k.getPublic()).getW(buf, (short) 0);
                n += ka.generateSecret(tmp, (short) 0, (short) 65, buf, n);
                apdu.setOutgoingAndSend((short) 0, n);
                return;
            }
            case INS_SIGN: {
                Util.arrayCopyNonAtomic(buf, off, tmp, (short) 0, len);
                KeyPair k = keyPair();
                k.genKeyPair();
                Signature s = sig();
                s.init(k.getPrivate(), Signature.MODE_SIGN);
                short n = ((ECPublicKey) k.getPublic()).getW(buf, (short) 0);
                n += s.sign(tmp, (short) 0, len, buf, n);
                apdu.setOutgoingAndSend((short) 0, n);
                return;
            }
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

    private KeyAgreement xy() {
        if (kaXY == null) kaXY = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY, false);
        return kaXY;
    }

    private KeyAgreement x() {
        if (kaX == null) kaX = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        return kaX;
    }

    private Signature sig() {
        if (ecdsa == null) ecdsa = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        return ecdsa;
    }

    /** ALG order (the host's CardProbe.ALGS must match). */
    private short algs(byte[] buf) {
        short i = 0;
        for (byte a = 0; a < 15; a++) {
            byte r = 0;
            try {
                switch (a) {
                    case 0: MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false); break;
                    case 1: MessageDigest.getInstance(MessageDigest.ALG_SHA_384, false); break;
                    case 2: MessageDigest.getInstance(MessageDigest.ALG_SHA_512, false); break;
                    case 3: Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false); break;
                    case 4: KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false); break;
                    case 5: KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_256, false); break;
                    case 6: KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_256, false); break;
                    case 7: keyPair().genKeyPair(); break;
                    case 8: x(); break;
                    case 9: xy(); break;
                    case 10: sig(); break;
                    case 11: RandomData.getInstance(RandomData.ALG_SECURE_RANDOM); break;
                    case 12: Signature.getInstance(Signature.ALG_HMAC_SHA_256, false); break;
                    case 13: KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT, KeyBuilder.LENGTH_EC_FP_256, false); break;
                    default: Signature.getInstance(Signature.ALG_AES_CMAC_128, false); break;
                }
            } catch (CryptoException e) {
                r = e.getReason() == CryptoException.NO_SUCH_ALGORITHM ? (byte) 1 : (byte) 2;
            } catch (Exception e) {
                r = 2;
            }
            buf[i] = r;
            i++;
        }
        return i;
    }

    private void loop(byte op, short reps) {
        KeyPair k = keyPair();
        if (op <= 2) k.genKeyPair();
        if (op == 0 || op == 1) {
            KeyAgreement ka = op == 0 ? xy() : x();
            ka.init(k.getPrivate());
            ((ECPublicKey) k.getPublic()).getW(tmp, (short) 0);
            for (short i = 0; i < reps; i++) ka.generateSecret(tmp, (short) 0, (short) 65, tmp, (short) 65);
        } else if (op == 2) {
            Signature s = sig();
            s.init(k.getPrivate(), Signature.MODE_SIGN);
            for (short i = 0; i < reps; i++) s.sign(tmp, (short) 0, (short) 32, tmp, (short) 64);
        } else if (op == 3) {
            if (sha == null) sha = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
            for (short i = 0; i < reps; i++) sha.doFinal(tmp, (short) 0, (short) 128, tmp, (short) 0);
        } else if (op == 4) {
            if (aes == null) {
                aes = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
                aesKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET, KeyBuilder.LENGTH_AES_256, false);
                aesKey.setKey(tmp, (short) 0);
            }
            aes.init(aesKey, Cipher.MODE_ENCRYPT);
            for (short i = 0; i < reps; i++) aes.doFinal(tmp, (short) 0, (short) 128, tmp, (short) 0);
        } else if (op == 5) {
            for (short i = 0; i < reps; i++) k.genKeyPair();
        } else {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }
}
