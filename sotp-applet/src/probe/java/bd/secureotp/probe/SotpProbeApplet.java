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
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

/**
 * Card compatibility probe (lab only, own CAP: ant probe-cap). Tells, before the SecureOTP applet is loaded,
 * whether a card can run it: which algorithms exist, whether SHA-384 and AES-256 give the right answers (checked by the
 * host), how much memory is free, and timing loops. A setup needs ECDH on P-256, done by the card's chip, and ML-KEM-768, which runs as ordinary applet code, so the card's plain 16-bit speed matters most. The host side is
 * bd.secureotp.lab.CardProbe.
 *
 * INS 01 INFO    -> JC version(2) persistent free(4) transient-reset free(4) transient-deselect free(4)
 * INS 02 ALGS    -> one result byte per algorithm in ALG order: 00 ok, 01 not supported, 02 other error
 * INS 03 SHA384  data -> digest (48)
 * INS 04 AES256  data = key (32) || block (16) -> encrypted block (16)
 * INS 05 LOOP    P1 = operation (0 SHA-384 of 128 bytes, 1 AES-256 ECB 128 bytes, 2 a thousand 16-bit steps in RAM, the
 *                work ML-KEM is made of, 3 nothing, 4 a P-256 key pair and one ECDH), P2 = repetitions; the host times the APDU
 */
public final class SotpProbeApplet extends Applet {
    static final byte INS_INFO = 0x01, INS_ALGS = 0x02, INS_SHA384 = 0x03, INS_AES256 = 0x04, INS_LOOP = 0x05;
    static final byte ALGS = 8;

    private final short[] mem;
    private final byte[] tmp;
    private final short[] words;
    private MessageDigest sha;
    private Cipher aes;
    private AESKey aesKey;
    private KeyPair pair;
    private KeyAgreement agree;

    private SotpProbeApplet() {
        mem = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_RESET);
        tmp = JCSystem.makeTransientByteArray((short) 160, JCSystem.CLEAR_ON_RESET);
        words = JCSystem.makeTransientShortArray((short) 128, JCSystem.CLEAR_ON_RESET);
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
                    case 5: MessageDigest.getInstance(MessageDigest.ALG_SHA3_256, false); break;
                    case 6: KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false); break;
                    default: ecdh(); break;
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

    /** What a setup does on P-256: a new key pair, then ECDH (here with its own public key). */
    private void ecdh() {
        if (pair == null) {
            ECPublicKey pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
            ECPrivateKey priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_256, false);
            P256.setCurve(pub);
            P256.setCurve(priv);
            pair = new KeyPair(pub, priv);
            agree = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        }
        pair.genKeyPair();
        short n = ((ECPublicKey) pair.getPublic()).getW(tmp, (short) 0);
        agree.init(pair.getPrivate());
        agree.generateSecret(tmp, (short) 0, n, tmp, (short) 80);
    }

    private void loop(byte op, short reps) {
        if (op == 0) {
            for (short i = 0; i < reps; i++) sha().doFinal(tmp, (short) 0, (short) 128, tmp, (short) 0);
        } else if (op == 1) {
            aes(tmp, (short) 0);
            for (short i = 0; i < reps; i++) aes.doFinal(tmp, (short) 0, (short) 128, tmp, (short) 0);
        } else if (op == 2) {
            for (short i = 0; i < reps; i++) steps();
        } else if (op == 4) {
            for (short i = 0; i < reps; i++) ecdh();
        } else if (op != 3) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    /** 1,000 times: read two words, rotate one, xor, write. */
    private void steps() {
        short[] x = words;
        short j = 0;
        for (short i = 0; i < 1000; i++) {
            short y = x[(short) ((short) (j + 41) & 127)];
            x[j] ^= (short) ((short) (y << 3) | (short) ((short) (y >> 13) & 7));
            j = (short) ((short) (j + 1) & 127);
        }
    }
}
