package bd.secureotp.protocol;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.math.ec.ECPoint;

/**
 * Host-side crypto for SecureOTP Classic-384 (docs/PROTOCOL.md section 2):
 * <ul>
 *   <li>ECDH on P-384: the SIM agrees one key with the bank at the setup, and every message has a one-time key on top.</li>
 *   <li>ECDSA P-384 with SHA-384: the bank signs setups, the SIM signs its reports and answers, the platform signs the
 *       catalog and webhooks. Signatures are r || s, 96 bytes.</li>
 *   <li>AES-256-CCM with a 128-bit tag, HMAC-SHA-384 and HKDF-SHA-384.</li>
 * </ul>
 * Only the SIM and the bank can work out a customer's key. The platform between them has none, and no part of one.
 * testvectors/classic384.json holds known answers.
 *
 * <p>P-384 is NOT safe against a large quantum computer. The post-quantum edition of SecureOTP is a separate version.
 */
public final class SotpCrypto {
    private SotpCrypto() {}

    private static final SecureRandom RNG = new SecureRandom();

    /** A private key, a public key as 04 || X || Y, a signature as r || s, and the X coordinate an ECDH gives. */
    public static final int SECRET_LEN = 48, PUB_LEN = 97, SIG_LEN = 96, SHARED_LEN = 48;
    /** What the SIM sends of its keys at a setup: sign_pub || box_pub. */
    public static final int SIM_KEYS_LEN = 2 * PUB_LEN;

    public static final byte[] LBL_BANK = ascii("SOTP C384 bank");
    public static final byte[] LBL_MSG = ascii("SOTP C384 msg");
    public static final byte[] LBL_SLOT_PROOF = ascii("SOTP C384 slot proof");
    public static final byte[] CTX_CATALOG = ascii("SOTP-C384-CATALOG");
    public static final byte[] CTX_ENTRY = ascii("SOTP-C384-ENTRY");
    public static final byte[] CTX_ACTIVATE = ascii("SOTP-C384-ACTIVATE");
    public static final byte[] CTX_SLOT_PROOF = ascii("SOTP-C384-SLOT");
    public static final byte[] CTX_READY = ascii("SOTP-C384-READY");
    public static final byte[] CTX_NOTICE = ascii("SOTP-C384-NOTICE");
    public static final byte[] CTX_MO = ascii("SOTP-C384-MO");
    public static final byte[] CTX_HANDOVER = ascii("SOTP-C384-HANDOVER");

    public static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    // ------------------------------------------------------------------ P-384
    private static final ECDomainParameters P384 = new ECDomainParameters(CustomNamedCurves.getByName("P-384"));

    /** A P-384 key pair: the private key as 48 bytes, the public key as 97. */
    public record KeyPair(byte[] secret, byte[] pub) {
        public static KeyPair of(byte[] secret) {
            return new KeyPair(secret.clone(), P384.getG().multiply(scalar(secret)).getEncoded(false));
        }

        public static KeyPair generate() {
            while (true) {
                byte[] b = random(SECRET_LEN);
                BigInteger k = new BigInteger(1, b);
                if (k.signum() > 0 && k.compareTo(P384.getN()) < 0) return of(b);
            }
        }

        /** The X coordinate both sides reach, 48 bytes. A public key that is not a point of the curve is refused. */
        public byte[] ecdh(byte[] peerPub) {
            return Hex.slice(point(peerPub).multiply(scalar(secret)).getEncoded(false), 1, 1 + SHARED_LEN);
        }

        /** ECDSA with SHA-384 and a deterministic nonce (RFC 6979), so a weak random generator cannot give the key away. */
        public byte[] sign(byte[] message) {
            ECDSASigner s = new ECDSASigner(new HMacDSAKCalculator(new SHA384Digest()));
            s.init(true, new ECPrivateKeyParameters(scalar(secret), P384));
            BigInteger[] rs = s.generateSignature(sha384(message));
            return Hex.concat(fixed(rs[0]), fixed(rs[1]));
        }
    }

    private static byte[] fixed(BigInteger v) {
        return org.bouncycastle.util.BigIntegers.asUnsignedByteArray(SECRET_LEN, v);
    }

    private static BigInteger scalar(byte[] b) {
        BigInteger k = new BigInteger(1, b);
        if (b.length != SECRET_LEN || k.signum() == 0 || k.compareTo(P384.getN()) >= 0) throw new IllegalArgumentException("not a P-384 private key");
        return k;
    }

    /** decodePoint refuses anything that is not on the curve; P-384 has no small subgroups. */
    private static ECPoint point(byte[] pub) {
        if (pub == null || pub.length != PUB_LEN || pub[0] != 4) throw new IllegalArgumentException("not a P-384 public key");
        return P384.getCurve().decodePoint(pub);
    }

    /** True for 97 bytes that are a point of the curve. */
    public static boolean isPublicKey(byte[] pub) {
        try {
            point(pub);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static boolean verify(byte[] pub, byte[] message, byte[] sig) {
        if (sig == null || sig.length != SIG_LEN) return false;
        try {
            ECDSASigner s = new ECDSASigner();
            s.init(false, new ECPublicKeyParameters(point(pub), P384));
            return s.verifySignature(sha384(message), new BigInteger(1, Hex.slice(sig, 0, 48)), new BigInteger(1, Hex.slice(sig, 48, 96)));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The two halves of what the SIM sends at a setup. */
    public static byte[] signPubOf(byte[] simKeys) {
        return Hex.slice(simKeys, 0, PUB_LEN);
    }

    public static byte[] boxPubOf(byte[] simKeys) {
        return Hex.slice(simKeys, PUB_LEN, SIM_KEYS_LEN);
    }

    // ------------------------------------------------------------------ hashes, HKDF, HMAC
    public static byte[] sha384(byte[] data) {
        return digest("SHA-384", data);
    }

    public static byte[] sha256(byte[] data) {
        return digest("SHA-256", data);
    }

    private static byte[] digest(String alg, byte[] data) {
        try {
            return MessageDigest.getInstance(alg).digest(data);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The catalog's fingerprint of a bank's key: SHA-384(institution_pub)[0..32]. */
    public static byte[] bankKeyHash(byte[] institutionPub) {
        return Hex.slice(sha384(institutionPub), 0, 32);
    }

    /** Names a slot's keys: SHA-384(sign_pub || box_pub)[0..16]. */
    public static byte[] slotKeyHash(byte[] simKeys) {
        return Hex.slice(sha384(simKeys), 0, 16);
    }

    /** RFC 5869 HKDF-SHA-384. salt null = 48 zero bytes. */
    public static byte[] hkdf384(byte[] ikm, byte[] info, int length, byte[] salt) {
        HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA384Digest());
        g.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[length];
        g.generateBytes(out, 0, length);
        return out;
    }

    public static byte[] hmacSha384(byte[] key, byte[] data) {
        HMac m = new HMac(new SHA384Digest());
        m.init(new KeyParameter(key));
        m.update(data, 0, data.length);
        byte[] out = new byte[48];
        m.doFinal(out, 0);
        return out;
    }

    private static byte[] hmac(byte[] key, int length, byte[]... data) {
        return Hex.slice(hmacSha384(key, Hex.concat(data)), 0, length);
    }

    public static boolean equal(byte[] a, byte[] b) {
        return a != null && b != null && MessageDigest.isEqual(a, b);
    }

    // ------------------------------------------------------------------ key schedule (section 2)
    static byte[] svc(long serviceId, int keyVersion) {
        return Hex.concat(Hex.u32(serviceId), new byte[] {(byte) keyVersion});
    }

    /**
     * The key only the bank and the SIM can work out: HKDF(ikm = ECDH(K_box, institution key),
     * "SOTP C384 bank" || sim_id || sid || ver || SHA-384(institution_pub || sign_pub || box_pub), 32).
     */
    public static byte[] bankKey(byte[] shared, byte[] simId, long serviceId, int keyVersion, byte[] institutionPub, byte[] simKeys) {
        if (shared.length != SHARED_LEN) throw new IllegalArgumentException("ECDH result expected");
        return hkdf384(shared, Hex.concat(LBL_BANK, simId, svc(serviceId, keyVersion), sha384(Hex.concat(institutionPub, simKeys))), 32, null);
    }

    /**
     * One key per message: HKDF(ikm = ECDH(one-time key, K_box) || bank key,
     * "SOTP C384 msg" || sim_id || sid || ver || header || eph_pub, 32). The first half needs the SIM's private key or the one-time
     * key, which the bank forgets at once: a bank key stolen later opens no recorded message. The second half needs the bank: nobody
     * else can seal, although box_pub is no secret.
     */
    public static byte[] messageKey(byte[] ephShared, byte[] bankKey, byte[] simId, long serviceId, int keyVersion, byte[] header, byte[] ephPub) {
        return hkdf384(Hex.concat(ephShared, bankKey), Hex.concat(LBL_MSG, simId, svc(serviceId, keyVersion), header, ephPub), 32, null);
    }

    /** Proof that the person typed the bank's setup code on this SIM (32 bytes, carried in SLOT_PROOF). Binds both keys of the SIM. */
    public static byte[] slotProof(byte[] bankKey, String setupCode, byte[] simId, long serviceId, int keyVersion, byte[] simKeys,
                                   String hint, int policy) {
        byte[] k = hkdf384(bankKey, LBL_SLOT_PROOF, 32, ascii(setupCode));
        return hmac(k, 32, CTX_SLOT_PROOF, simId, svc(serviceId, keyVersion), sha384(simKeys),
                Sop.encodeHint(hint), new byte[] {(byte) policy});
    }

    /** The bank's acceptance of a setup. The SIM will not say "ready" without it, whatever the platform sends. */
    public static byte[] confirmTag(byte[] bankKey, byte[] simId, long serviceId, int keyVersion) {
        return hmac(bankKey, 16, CTX_READY, simId, svc(serviceId, keyVersion));
    }

    /**
     * The bank's word that this SIM's setup has ended: status is Sop.ST_BLOCKED, ST_FAILED, ST_MOVED or REVOKE_SLOT. The platform
     * carries it and cannot make one. Each setup has a new key, so an old notice cannot be used again.
     */
    public static byte[] noticeTag(byte[] bankKey, byte[] simId, long serviceId, int keyVersion, int status) {
        return hmac(bankKey, 16, CTX_NOTICE, simId, svc(serviceId, keyVersion), new byte[] {(byte) status});
    }

    /** What the SIM signs (K_sign) on a report: header || body. */
    public static byte[] moSigningMessage(byte[] simId, long serviceId, int keyVersion, byte[] headerAndBody) {
        return Hex.concat(CTX_MO, simId, svc(serviceId, keyVersion), headerAndBody);
    }

    /** What the OLD SIM signs (K_sign) on its answer to a move. */
    public static byte[] handoverSigningMessage(byte[] oldSimId, long serviceId, int keyVersion, long counter, byte[] requestBody, int decision) {
        return Hex.concat(CTX_HANDOVER, oldSimId, svc(serviceId, keyVersion), Hex.u32(counter), Hex.slice(requestBody, 0, 25),
                new byte[] {(byte) decision});
    }

    // ------------------------------------------------------------------ AES-256-CCM, 16-byte tag, 13-byte nonce
    public static byte[] ccmEncrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        try {
            return ccm(true, key, nonce, plaintext, aad);
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Returns null if the tag does not verify. */
    public static byte[] ccmDecrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
        if (ciphertext.length < 16) return null;
        try {
            return ccm(false, key, nonce, ciphertext, aad);
        } catch (InvalidCipherTextException e) {
            return null;
        }
    }

    private static byte[] ccm(boolean enc, byte[] key, byte[] nonce, byte[] in, byte[] aad) throws InvalidCipherTextException {
        if (key.length != 32) throw new IllegalArgumentException("AES-256 key expected");
        CCMBlockCipher c = (CCMBlockCipher) CCMBlockCipher.newInstance(AESEngine.newInstance());
        c.init(enc, new AEADParameters(new KeyParameter(key), 128, nonce, aad));
        return c.processPacket(in, 0, in.length);
    }
}
