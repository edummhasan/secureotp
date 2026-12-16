package bd.secureotp.protocol;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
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
import org.bouncycastle.util.BigIntegers;

/**
 * Host-side crypto for protocol 2.0 (docs/PROTOCOL.md section 2). Mirrors reference-python/secureotp/crypto.py
 * and the applet's own implementation, so all three can be checked against testvectors/vectors.json.
 *
 * P-256 everywhere; public keys are 65-byte uncompressed points, signatures raw r||s (64 bytes).
 */
public final class SotpCrypto {
    private SotpCrypto() {}

    public static final X9ECParameters CURVE = CustomNamedCurves.getByName("secp256r1");
    public static final ECDomainParameters DOMAIN =
            new ECDomainParameters(CURVE.getCurve(), CURVE.getG(), CURVE.getN(), CURVE.getH());
    public static final BigInteger N = CURVE.getN();
    private static final SecureRandom RNG = new SecureRandom();

    public static final byte[] LBL_SIGN = ascii("SIGN");
    public static final byte[] LBL_BOX = ascii("BOX");
    public static final byte[] LBL_STORAGE = ascii("SOTP v1 storage");
    public static final byte[] LBL_BOX_MT = ascii("SOTP v2 box");
    public static final byte[] LBL_SLOT_PROOF2 = ascii("SOTP v2 slot proof");
    public static final byte[] CTX_CATALOG = ascii("SOTP-CATALOG");
    public static final byte[] CTX_ACTIVATE2 = ascii("SOTP-ACTIVATE-2");
    public static final byte[] CTX_SLOT_PROOF2 = ascii("SOTP-SLOT-2");
    public static final byte[] CTX_MO2 = ascii("SOTP-MO-2");
    public static final byte[] CTX_UNLOCK2 = ascii("SOTP-UNLOCK-2");
    public static final byte[] CTX_HANDOVER = ascii("SOTP-HANDOVER");
    public static final byte[] CTX_WORDING = ascii("SOTP-WORDING");

    public static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    // ------------------------------------------------------------------ EC
    /** A P-256 key pair held as a scalar. Only test code and the mock bank / platform HSM keep these. */
    public record KeyPair(BigInteger d, byte[] pub) {
        public static KeyPair of(BigInteger d) {
            return new KeyPair(d, pubFromScalar(d));
        }

        public static KeyPair of(byte[] scalar32) {
            return of(new BigInteger(1, scalar32));
        }

        public static KeyPair generate() {
            BigInteger d;
            do {
                d = new BigInteger(256, RNG);
            } while (d.signum() == 0 || d.compareTo(N) >= 0);
            return of(d);
        }
    }

    public static byte[] pubFromScalar(BigInteger d) {
        return DOMAIN.getG().multiply(d).normalize().getEncoded(false);
    }

    public static ECPoint decodePoint(byte[] pub) {
        if (pub.length != 65 || pub[0] != 0x04) throw new IllegalArgumentException("expected 65-byte uncompressed P-256 point");
        ECPoint p = CURVE.getCurve().decodePoint(pub);
        if (!p.isValid()) throw new IllegalArgumentException("point not on P-256");
        return p;
    }

    /** ECDH shared secret: the 32-byte X coordinate (Java Card ALG_EC_SVDP_DH_PLAIN). */
    public static byte[] ecdh(BigInteger d, byte[] peerPub) {
        ECPoint s = decodePoint(peerPub).multiply(d).normalize();
        return BigIntegers.asUnsignedByteArray(32, s.getAffineXCoord().toBigInteger());
    }

    /** ECDSA-P256-SHA256, deterministic k (RFC 6979), returned as raw r||s. */
    public static byte[] sign(BigInteger d, byte[] message) {
        ECDSASigner s = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        s.init(true, new ECPrivateKeyParameters(d, DOMAIN));
        BigInteger[] rs = s.generateSignature(sha256(message));
        return Hex.concat(BigIntegers.asUnsignedByteArray(32, rs[0]), BigIntegers.asUnsignedByteArray(32, rs[1]));
    }

    public static boolean verify(byte[] pub, byte[] message, byte[] sig) {
        if (sig == null || sig.length != 64) return false;
        try {
            ECDSASigner s = new ECDSASigner();
            s.init(false, new ECPublicKeyParameters(decodePoint(pub), DOMAIN));
            return s.verifySignature(sha256(message), new BigInteger(1, Hex.slice(sig, 0, 32)), new BigInteger(1, Hex.slice(sig, 32, 64)));
        } catch (RuntimeException e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ hashes, HKDF, HMAC
    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** First 16 bytes of SHA-256: H16 in the spec. */
    public static byte[] h16(byte[] data) {
        return Hex.slice(sha256(data), 0, 16);
    }

    /** RFC 5869 HKDF-SHA-256. salt null = 32 zero bytes. */
    public static byte[] hkdf(byte[] ikm, byte[] info, int length, byte[] salt) {
        HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA256Digest());
        g.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[length];
        g.generateBytes(out, 0, length);
        return out;
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        HMac m = new HMac(new SHA256Digest());
        m.init(new KeyParameter(key));
        m.update(data, 0, data.length);
        byte[] out = new byte[32];
        m.doFinal(out, 0);
        return out;
    }

    /** 16-byte truncated HMAC used for proofs. */
    public static byte[] proof(byte[] key, byte[] data) {
        return Hex.slice(hmacSha256(key, data), 0, 16);
    }

    // ------------------------------------------------------------------ key derivation (section 2)
    private static byte[] svcInfo(byte[] label, long serviceId, int keyVersion) {
        return Hex.concat(label, Hex.u32(serviceId), new byte[] {(byte) keyVersion});
    }

    /** scalar = HKDF(card_secret, label || sid || ver, 40) mod (n-1) + 1. */
    public static BigInteger slotScalar(byte[] cardSecret, byte[] label, long serviceId, int keyVersion) {
        BigInteger raw = new BigInteger(1, hkdf(cardSecret, svcInfo(label, serviceId, keyVersion), 40, null));
        return raw.mod(N.subtract(BigInteger.ONE)).add(BigInteger.ONE);
    }

    public static byte[] storageKey(byte[] cardSecret) {
        return hkdf(cardSecret, LBL_STORAGE, 16, null);
    }

    public static byte[] boxKey(byte[] shared, byte[] ephPub, byte[] boxPub) {
        return hkdf(shared, Hex.concat(LBL_BOX_MT, ephPub, boxPub), 16, null);
    }

    public static byte[] slotProofKey(byte[] sharedWithBank, String setupCode) {
        return hkdf(sharedWithBank, LBL_SLOT_PROOF2, 32, ascii(setupCode));
    }

    // ------------------------------------------------------------------ hybrid (protocol 2.1): SIM keys + per-SIM AES-256 key
    /*
     * Every slot key now needs BOTH secrets:
     *   - the SIM's own ECDH key (never leaves the SIM; the platform does not have it), and
     *   - a 256-bit pre-shared key per SIM, derived in the platform HSM and loaded at personalisation
     *     (a quantum computer that breaks P-256 on recorded SMS still lacks it).
     * Derivations use HKDF/HMAC-SHA-384; messages use AES-256-CCM. A bank gets only its own slot's key.
     */
    public static final byte[] LBL_SIM_PSK = ascii("SOTP v3 SIM psk");
    public static final byte[] LBL_SLOT_PSK = ascii("SOTP v3 slot psk");
    public static final byte[] LBL_BOX3 = ascii("SOTP v3 box");
    public static final byte[] LBL_SLOT_PROOF3 = ascii("SOTP v3 slot proof");
    public static final byte[] CTX_MAC = ascii("SOTP-MAC");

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

    /** The per-SIM key, computed INSIDE the HSM: HMAC-SHA-384(master, "SOTP v3 SIM psk" || sim_id)[0..32]. */
    public static byte[] simPsk(byte[] master, byte[] simId) {
        return Hex.slice(hmacSha384(master, Hex.concat(LBL_SIM_PSK, simId)), 0, 32);
    }

    /** A slot's share of it, the only part a bank ever gets: HKDF-SHA-384(sim_psk, label || sid || ver, 32). */
    public static byte[] slotPsk(byte[] simPsk, long serviceId, int keyVersion) {
        return hkdf384(simPsk, svcInfo(LBL_SLOT_PSK, serviceId, keyVersion), 32, null);
    }

    /** AES-256 message key: HKDF-SHA-384(salt = slot psk, ikm = ECDH, "SOTP v3 box" || eph_pub || box_pub, 32). */
    public static byte[] boxKey3(byte[] shared, byte[] slotPsk, byte[] ephPub, byte[] boxPub) {
        return hkdf384(shared, Hex.concat(LBL_BOX3, ephPub, boxPub), 32, slotPsk);
    }

    /** Setup proof key: HKDF-SHA-384(salt = setup code, ikm = ECDH(K_box, bank) || slot psk, "SOTP v3 slot proof", 32). */
    public static byte[] slotProofKey3(byte[] sharedWithBank, byte[] slotPsk, String setupCode) {
        return hkdf384(Hex.concat(sharedWithBank, slotPsk), LBL_SLOT_PROOF3, 32, ascii(setupCode));
    }

    /** 16-byte truncated HMAC-SHA-384. */
    public static byte[] proof3(byte[] key, byte[] data) {
        return Hex.slice(hmacSha384(key, data), 0, 16);
    }

    /** MAC on every plain or MO message: HMAC-SHA-384(slot psk, "SOTP-MAC" || sim_id || message)[0..16]. */
    public static byte[] mac(byte[] slotPsk, byte[] simId, byte[] message) {
        return proof3(slotPsk, Hex.concat(CTX_MAC, simId, message));
    }

    // ------------------------------------------------------------------ AES-CCM (128 or 256), 8-byte tag, 13-byte nonce
    public static byte[] ccmEncrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        return ccm(true, key, nonce, plaintext, aad);
    }

    /** Returns null if the tag does not verify. */
    public static byte[] ccmDecrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
        try {
            return ccm(false, key, nonce, ciphertext, aad);
        } catch (IllegalStateException e) {
            return null;
        }
    }

    private static byte[] ccm(boolean enc, byte[] key, byte[] nonce, byte[] in, byte[] aad) {
        CCMBlockCipher c = new CCMBlockCipher(AESEngine.newInstance());
        c.init(enc, new AEADParameters(new KeyParameter(key), 64, nonce, aad));
        byte[] out = new byte[c.getOutputSize(in.length)];
        try {
            int n = c.processBytes(in, 0, in.length, out, 0);
            n += c.doFinal(out, n);
            return n == out.length ? out : Hex.slice(out, 0, n);
        } catch (org.bouncycastle.crypto.InvalidCipherTextException e) {
            throw new IllegalStateException("bad tag", e);
        }
    }
}
