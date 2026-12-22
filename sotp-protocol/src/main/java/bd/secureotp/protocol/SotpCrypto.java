package bd.secureotp.protocol;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.math.ec.ECPoint;

/**
 * Host-side crypto for protocol 3.1 (docs/PROTOCOL.md section 2):
 * <ul>
 *   <li>ML-KEM-768 (FIPS 203) together with ECDH on P-256: once per bank setup the SIM agrees a fresh secret with the bank.
 *       Both have to be broken to read a code, so this is never weaker than the P-256 of protocol 2.</li>
 *   <li>ML-DSA-65 (FIPS 204): banks sign setups and the platform signs the catalog and webhooks. Off the card only:
 *       a signature is about 25 SMS long.</li>
 *   <li>AES-256-CCM with a 128-bit tag, HMAC-SHA-384 and HKDF-SHA-384 for everything after the setup.</li>
 * </ul>
 * Only the SIM and the bank have a customer's key. The platform between them has none, and no part of one.
 * testvectors/v31.json holds known answers.
 */
public final class SotpCrypto {
    private SotpCrypto() {}

    private static final SecureRandom RNG = new SecureRandom();

    /** ML-KEM-768 alone, and a P-256 point as X || Y. */
    private static final int ML_PUB = 1184, ML_CT = 1088, POINT = 64;
    /** The bank's key for setups: ML-KEM-768 key || P-256 key. The SIM's answer: ML-KEM-768 ciphertext || one-time P-256 key. */
    public static final int KEM_PUB_LEN = ML_PUB + POINT, KEM_CT_LEN = ML_CT + POINT, KEM_SEED_LEN = 64 + 32, SECRET_LEN = 64;
    public static final int DSA_PUB_LEN = 1952, DSA_SIG_LEN = 3309;

    public static final byte[] LBL_ISSUER = ascii("SOTP v4 issuer");
    public static final byte[] LBL_BANK = ascii("SOTP v4 bank");
    public static final byte[] LBL_MSG = ascii("SOTP v4 msg");
    public static final byte[] LBL_SLOT_PROOF = ascii("SOTP v4 slot proof");
    public static final byte[] CTX_CATALOG = ascii("SOTP-CATALOG-4");
    public static final byte[] CTX_ENTRY = ascii("SOTP-ENTRY-4");
    public static final byte[] CTX_ACTIVATE = ascii("SOTP-ACTIVATE-4");
    public static final byte[] CTX_SLOT_PROOF = ascii("SOTP-SLOT-4");
    public static final byte[] CTX_READY = ascii("SOTP-READY-4");
    public static final byte[] CTX_NOTICE = ascii("SOTP-NOTICE-4");
    public static final byte[] CTX_MO = ascii("SOTP-MO-4");
    public static final byte[] CTX_HANDOVER = ascii("SOTP-HANDOVER-4");

    public static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    // ------------------------------------------------------------------ ML-KEM-768 with P-256
    private static final org.bouncycastle.asn1.x9.X9ECParameters P256 = CustomNamedCurves.getByName("P-256");

    /** A bank's key pair for setups, held as ML-KEM-768 seed (d || z, 64 bytes) || P-256 private key (32 bytes). */
    public record KemKeyPair(byte[] seed, byte[] pub) {
        public static KemKeyPair of(byte[] seed) {
            if (seed.length != KEM_SEED_LEN) throw new IllegalArgumentException("a setup key's seed has " + KEM_SEED_LEN + " bytes");
            byte[] ml = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Hex.slice(seed, 0, 64)).getPublicKey();
            return new KemKeyPair(seed.clone(), Hex.concat(ml, point(P256.getG().multiply(scalar(Hex.slice(seed, 64, 96))))));
        }

        public static KemKeyPair generate() {
            return of(Hex.concat(random(64), randomScalar()));
        }

        /**
         * The 64-byte shared secret, ML-KEM secret || ECDH secret. A forged ML-KEM part gives an unrelated secret (implicit
         * rejection); a P-256 part that is not a point of the curve is refused.
         */
        public byte[] decapsulate(byte[] ct) {
            if (ct.length != KEM_CT_LEN) throw new IllegalArgumentException("the SIM's key message must be " + KEM_CT_LEN + " bytes");
            byte[] ml = new MLKEMExtractor(new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Hex.slice(seed, 0, 64)))
                    .extractSecret(Hex.slice(ct, 0, ML_CT));
            return Hex.concat(ml, ecdh(Hex.slice(seed, 64, 96), Hex.slice(ct, ML_CT, KEM_CT_LEN)));
        }
    }

    /**
     * {shared secret, ciphertext} for the 32 random bytes m and the one-time P-256 private key. The SIM does this itself; tests and
     * vectors use this one.
     */
    public static byte[][] encapsulate(byte[] kemPub, byte[] m, byte[] oneTimeKey) {
        SecretWithEncapsulation s = MLKEMGenerator.internalGenerateEncapsulated(
                new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, Hex.slice(kemPub, 0, ML_PUB)), m);
        return new byte[][] {Hex.concat(s.getSecret(), ecdh(oneTimeKey, Hex.slice(kemPub, ML_PUB, KEM_PUB_LEN))),
                Hex.concat(s.getEncapsulation(), point(P256.getG().multiply(scalar(oneTimeKey))))};
    }

    /** A random P-256 private key, 32 bytes. */
    public static byte[] randomScalar() {
        while (true) {
            byte[] b = random(32);
            BigInteger k = new BigInteger(1, b);
            if (k.signum() > 0 && k.compareTo(P256.getN()) < 0) return b;
        }
    }

    private static BigInteger scalar(byte[] b) {
        BigInteger k = new BigInteger(1, b);
        if (k.signum() == 0 || k.compareTo(P256.getN()) >= 0) throw new IllegalArgumentException("not a P-256 private key");
        return k;
    }

    private static byte[] point(ECPoint p) {
        return Hex.slice(p.getEncoded(false), 1, 1 + POINT);
    }

    /** X of k * (x, y). decodePoint refuses anything that is not on the curve; P-256 has no small subgroups. */
    private static byte[] ecdh(byte[] privateKey, byte[] xy) {
        ECPoint peer = P256.getCurve().decodePoint(Hex.concat(new byte[] {4}, xy));
        return Hex.slice(point(peer.multiply(scalar(privateKey))), 0, 32);
    }

    // ------------------------------------------------------------------ ML-DSA-65
    /** An ML-DSA-65 key pair, held as its 32-byte seed. */
    public record DsaKeyPair(byte[] seed, byte[] pub) {
        public static DsaKeyPair of(byte[] seed) {
            return new DsaKeyPair(seed.clone(), new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed).getPublicKey());
        }

        public static DsaKeyPair generate() {
            return of(random(32));
        }

        public byte[] sign(byte[] message) {
            MLDSASigner s = new MLDSASigner();
            s.init(true, new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed));
            s.update(message, 0, message.length);
            try {
                return s.generateSignature();
            } catch (org.bouncycastle.crypto.CryptoException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    public static boolean verify(byte[] dsaPub, byte[] message, byte[] sig) {
        if (dsaPub == null || dsaPub.length != DSA_PUB_LEN || sig == null || sig.length != DSA_SIG_LEN) return false;
        try {
            MLDSASigner s = new MLDSASigner();
            s.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, dsaPub));
            s.update(message, 0, message.length);
            return s.verifySignature(sig);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * A bank's two keys. The public half is one 3,200-byte string, setup key (ML-KEM-768 || P-256) || ML-DSA key: the SIMs use the
     * first part (its hash is in the catalog), the platform checks the bank's signatures with the second.
     */
    public record BankKeys(KemKeyPair kem, DsaKeyPair dsa) {
        public static BankKeys generate() {
            return new BankKeys(KemKeyPair.generate(), DsaKeyPair.generate());
        }

        public byte[] pub() {
            return Hex.concat(kem.pub(), dsa.pub());
        }
    }

    public static byte[] kemPubOf(byte[] bankPub) {
        requireBankPub(bankPub);
        return Hex.slice(bankPub, 0, KEM_PUB_LEN);
    }

    public static byte[] dsaPubOf(byte[] bankPub) {
        requireBankPub(bankPub);
        return Hex.slice(bankPub, KEM_PUB_LEN, bankPub.length);
    }

    private static void requireBankPub(byte[] b) {
        if (b == null || b.length != KEM_PUB_LEN + DSA_PUB_LEN) {
            throw new IllegalArgumentException("a bank's public key is ML-KEM-768 (1184 bytes), P-256 (64) and ML-DSA-65 (1952)");
        }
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

    /** The catalog's fingerprint of a bank's setup key: SHA-384(ek)[0..32]. */
    public static byte[] kemKeyHash(byte[] kemPub) {
        return Hex.slice(sha384(kemPub), 0, 32);
    }

    /** Names a slot's key set without revealing it: SHA-384(the SIM's key message)[0..16]. */
    public static byte[] slotKeyHash(byte[] kemCt) {
        return Hex.slice(sha384(kemCt), 0, 16);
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
     * The card issuer's own key for a SIM: HMAC-SHA-384(issuer master, "SOTP v4 issuer" || sim_id)[0..32]. Optional: only for
     * cards whose list of banks the issuer wants to extend after they were sold. The platform never has it.
     */
    public static byte[] issuerKey(byte[] issuerMaster, byte[] simId) {
        return hmac(issuerMaster, 32, LBL_ISSUER, simId);
    }

    /** MAC of a CATALOG_ENTRY message: HMAC-SHA-384(issuer key, "SOTP-ENTRY-4" || sim_id || message)[0..16]. */
    public static byte[] entryMac(byte[] issuerKey, byte[] simId, byte[] message) {
        return hmac(issuerKey, 16, CTX_ENTRY, simId, message);
    }

    /**
     * The key only the bank and the SIM have: HKDF(ikm = ML-KEM secret || ECDH secret,
     * "SOTP v4 bank" || sim_id || sid || ver || SHA-384(ek || ct), 32).
     */
    public static byte[] bankKey(byte[] shared, byte[] simId, long serviceId, int keyVersion, byte[] kemPub, byte[] kemCt) {
        if (shared.length != SECRET_LEN) throw new IllegalArgumentException("both secrets expected");
        return hkdf384(shared, Hex.concat(LBL_BANK, simId, svc(serviceId, keyVersion), sha384(Hex.concat(kemPub, kemCt))), 32, null);
    }

    /** One key per message: HKDF(salt = the message's 16 random bytes, ikm = key, "SOTP v4 msg" || sim_id || sid || ver || header, 32). */
    public static byte[] messageKey(byte[] key, byte[] simId, long serviceId, int keyVersion, byte[] header, byte[] salt) {
        return hkdf384(key, Hex.concat(LBL_MSG, simId, svc(serviceId, keyVersion), header), 32, salt);
    }

    /** Proof that the person typed the bank's setup code on this SIM (32 bytes, carried in SLOT_PROOF). */
    public static byte[] slotProof(byte[] bankKey, String setupCode, byte[] simId, long serviceId, int keyVersion, byte[] kemCt,
                                   String hint, int policy) {
        byte[] k = hkdf384(bankKey, LBL_SLOT_PROOF, 32, ascii(setupCode));
        return hmac(k, 32, CTX_SLOT_PROOF, simId, svc(serviceId, keyVersion), sha384(kemCt), Sop.encodeHint(hint), new byte[] {(byte) policy});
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

    /** 32-byte MAC of the SIM on a report, checked by the bank: header || body. */
    public static byte[] moTag(byte[] bankKey, byte[] simId, long serviceId, int keyVersion, byte[] headerAndBody) {
        return hmac(bankKey, 32, CTX_MO, simId, svc(serviceId, keyVersion), headerAndBody);
    }

    /** 32-byte MAC of the OLD SIM on its answer to a move, checked by the bank. */
    public static byte[] handoverTag(byte[] bankKey, byte[] oldSimId, long serviceId, int keyVersion, long counter, byte[] requestBody, int decision) {
        return hmac(bankKey, 32, CTX_HANDOVER, oldSimId, svc(serviceId, keyVersion), Hex.u32(counter), Hex.slice(requestBody, 0, 25),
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
