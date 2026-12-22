package bd.secureotp.protocol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA384Digest;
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

/**
 * Host-side crypto for protocol 3.0 (docs/PROTOCOL.md section 2). No elliptic curves and no RSA anywhere:
 * <ul>
 *   <li>ML-KEM-768 (FIPS 203): once per bank setup the SIM encapsulates a fresh secret to the bank's key.</li>
 *   <li>ML-DSA-65 (FIPS 204): banks sign setups and the platform signs the catalog and webhooks. Off the card only:
 *       a signature is about 25 SMS long.</li>
 *   <li>AES-256-CCM with a 128-bit tag, HMAC-SHA-384 and HKDF-SHA-384 for everything after the setup.</li>
 * </ul>
 * The slot's bank key needs both the ML-KEM secret and the per-SIM key loaded at personalisation, so breaking
 * ML-KEM alone, or the platform alone, opens nothing. testvectors/v30.json holds known answers.
 */
public final class SotpCrypto {
    private SotpCrypto() {}

    private static final SecureRandom RNG = new SecureRandom();

    public static final int KEM_PUB_LEN = 1184, KEM_CT_LEN = 1088, DSA_PUB_LEN = 1952, DSA_SIG_LEN = 3309;

    public static final byte[] LBL_SIM_PSK = ascii("SOTP v4 SIM psk");
    public static final byte[] LBL_ISSUER = ascii("SOTP v4 issuer");
    public static final byte[] LBL_WRAP = ascii("SOTP v4 slot key wrap");
    public static final byte[] LBL_SLOT_PSK = ascii("SOTP v4 slot psk");
    public static final byte[] LBL_PLATFORM = ascii("SOTP v4 platform");
    public static final byte[] LBL_BANK = ascii("SOTP v4 bank");
    public static final byte[] LBL_MSG = ascii("SOTP v4 msg");
    public static final byte[] LBL_SLOT_PROOF = ascii("SOTP v4 slot proof");
    public static final byte[] CTX_MAC = ascii("SOTP-MAC-4");
    public static final byte[] CTX_CATALOG = ascii("SOTP-CATALOG-4");
    public static final byte[] CTX_ENTRY = ascii("SOTP-ENTRY-4");
    public static final byte[] CTX_ACTIVATE = ascii("SOTP-ACTIVATE-4");
    public static final byte[] CTX_SLOT_PROOF = ascii("SOTP-SLOT-4");
    public static final byte[] CTX_READY = ascii("SOTP-READY-4");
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

    // ------------------------------------------------------------------ ML-KEM-768
    /** An ML-KEM-768 key pair, held as its 64-byte seed (d || z). */
    public record KemKeyPair(byte[] seed, byte[] pub) {
        public static KemKeyPair of(byte[] seed) {
            return new KemKeyPair(seed.clone(), new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed).getPublicKey());
        }

        public static KemKeyPair generate() {
            return of(random(64));
        }

        /** The 32-byte shared secret. A forged ciphertext gives an unrelated secret (implicit rejection), never an error. */
        public byte[] decapsulate(byte[] ct) {
            if (ct.length != KEM_CT_LEN) throw new IllegalArgumentException("ML-KEM-768 ciphertext must be " + KEM_CT_LEN + " bytes");
            return new MLKEMExtractor(new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed)).extractSecret(ct);
        }
    }

    /** {shared secret, ciphertext} for the 32 random bytes m. The SIM does this itself; tests and vectors use this one. */
    public static byte[][] encapsulate(byte[] kemPub, byte[] m) {
        SecretWithEncapsulation s = MLKEMGenerator.internalGenerateEncapsulated(
                new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, kemPub), m);
        return new byte[][] {s.getSecret(), s.getEncapsulation()};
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
     * A bank's two keys. The public half is one 3,136-byte string, ML-KEM key || ML-DSA key: the SIMs use the first
     * part (its hash is in the catalog), the platform checks the bank's signatures with the second.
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
            throw new IllegalArgumentException("a bank's public key is ML-KEM-768 (1184 bytes) followed by ML-DSA-65 (1952 bytes)");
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

    /** The catalog's fingerprint of a bank's ML-KEM key: SHA-384(ek)[0..32]. */
    public static byte[] kemKeyHash(byte[] kemPub) {
        return Hex.slice(sha384(kemPub), 0, 32);
    }

    /** Names a slot's key set without revealing it: SHA-384(ML-KEM ciphertext)[0..16]. */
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

    /** The per-SIM key, computed in the key service: HMAC-SHA-384(master, "SOTP v4 SIM psk" || sim_id)[0..32]. */
    public static byte[] simPsk(byte[] master, byte[] simId) {
        return hmac(master, 32, LBL_SIM_PSK, simId);
    }

    /**
     * The card issuer's own key for a SIM: HMAC-SHA-384(issuer master, "SOTP v4 issuer" || sim_id)[0..32]. It guards the bank
     * catalog of cards already in use. The issuer's master is not the platform's: the platform cannot compute it.
     */
    public static byte[] issuerKey(byte[] issuerMaster, byte[] simId) {
        return hmac(issuerMaster, 32, LBL_ISSUER, simId);
    }

    /** MAC of a CATALOG_ENTRY message: HMAC-SHA-384(issuer key, "SOTP-ENTRY-4" || sim_id || message)[0..16]. */
    public static byte[] entryMac(byte[] issuerKey, byte[] simId, byte[] message) {
        return hmac(issuerKey, 16, CTX_ENTRY, simId, message);
    }

    /**
     * A slot's key on its way to the bank, closed for everyone in between, the platform included: ML-KEM ciphertext ||
     * AES-256-CCM(slot psk) under HKDF(ML-KEM secret, "SOTP v4 slot key wrap" || sim_id || sid || ver || SHA-384(ek || ct)).
     * The ML-KEM randomness is HMAC-SHA-384(slot psk, "SOTP v4 slot key wrap" || ek)[0..32], secret and different for every
     * slot, so every node of a cluster makes the same bytes.
     */
    public static byte[] wrapSlotKey(byte[] kemPub, byte[] simId, long serviceId, int keyVersion, byte[] slotPsk) {
        byte[][] kem = encapsulate(kemPub, hmac(slotPsk, 32, LBL_WRAP, kemPub));
        return Hex.concat(kem[1], ccmEncrypt(wrapKey(kem[0], kemPub, kem[1], simId, serviceId, keyVersion), new byte[13], slotPsk, new byte[0]));
    }

    /** The bank opens {@link #wrapSlotKey}. Null if it is not for this bank, SIM, service and key version. */
    public static byte[] unwrapSlotKey(KemKeyPair bank, byte[] simId, long serviceId, int keyVersion, byte[] wrapped) {
        if (wrapped == null || wrapped.length != KEM_CT_LEN + 48) return null;
        byte[] ct = Hex.slice(wrapped, 0, KEM_CT_LEN);
        return ccmDecrypt(wrapKey(bank.decapsulate(ct), bank.pub(), ct, simId, serviceId, keyVersion), new byte[13],
                Hex.slice(wrapped, KEM_CT_LEN, wrapped.length), new byte[0]);
    }

    private static byte[] wrapKey(byte[] shared, byte[] kemPub, byte[] ct, byte[] simId, long serviceId, int keyVersion) {
        return hkdf384(shared, Hex.concat(LBL_WRAP, simId, svc(serviceId, keyVersion), sha384(Hex.concat(kemPub, ct))), 32, null);
    }

    /** A slot's share of it, the only part a bank ever gets: HKDF(sim_psk, "SOTP v4 slot psk" || sid || ver, 32). */
    public static byte[] slotPsk(byte[] simPsk, long serviceId, int keyVersion) {
        return hkdf384(simPsk, Hex.concat(LBL_SLOT_PSK, svc(serviceId, keyVersion)), 32, null);
    }

    /** Seals the platform's own notices (status, remove, move). Never a code, and a bank cannot derive it. */
    public static byte[] platformKey(byte[] simPsk, long serviceId, int keyVersion) {
        return hkdf384(simPsk, Hex.concat(LBL_PLATFORM, svc(serviceId, keyVersion)), 32, null);
    }

    /**
     * The key only the bank and the SIM share: HKDF(salt = slot psk, ikm = ML-KEM secret,
     * "SOTP v4 bank" || sim_id || sid || ver || SHA-384(ek || ct), 32).
     */
    public static byte[] bankKey(byte[] shared, byte[] slotPsk, byte[] simId, long serviceId, int keyVersion, byte[] kemPub, byte[] kemCt) {
        return hkdf384(shared, Hex.concat(LBL_BANK, simId, svc(serviceId, keyVersion), sha384(Hex.concat(kemPub, kemCt))), 32, slotPsk);
    }

    /** One key per message: HKDF(salt = the message's 16 random bytes, ikm = key, "SOTP v4 msg" || sim_id || sid || ver || header, 32). */
    public static byte[] messageKey(byte[] key, byte[] simId, long serviceId, int keyVersion, byte[] header, byte[] salt) {
        return hkdf384(key, Hex.concat(LBL_MSG, simId, svc(serviceId, keyVersion), header), 32, salt);
    }

    /** Proof that the person typed the bank's setup code on this SIM (32 bytes, carried in SLOT_PROOF). */
    public static byte[] slotProof(byte[] bankKey, String setupCode, byte[] simId, long serviceId, int keyVersion, byte[] kemCt) {
        byte[] k = hkdf384(bankKey, LBL_SLOT_PROOF, 32, ascii(setupCode));
        return hmac(k, 32, CTX_SLOT_PROOF, simId, svc(serviceId, keyVersion), sha384(kemCt));
    }

    /** The bank's acceptance of a setup. The SIM will not say "ready" without it, whatever the platform sends. */
    public static byte[] confirmTag(byte[] bankKey, byte[] simId, long serviceId, int keyVersion) {
        return hmac(bankKey, 16, CTX_READY, simId, svc(serviceId, keyVersion));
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

    /** MAC on every plain or MO message: HMAC-SHA-384(slot psk, "SOTP-MAC-4" || sim_id || message)[0..16]. */
    public static byte[] mac(byte[] slotPsk, byte[] simId, byte[] message) {
        return hmac(slotPsk, 16, CTX_MAC, simId, message);
    }

    /** What a SIM checks at personalisation instead of a signature: HMAC-SHA-384(sim_psk, "SOTP-CATALOG-4" || catalog)[0..32]. */
    public static byte[] catalogMac(byte[] simPsk, byte[] catalog) {
        return hmac(simPsk, 32, CTX_CATALOG, catalog);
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
