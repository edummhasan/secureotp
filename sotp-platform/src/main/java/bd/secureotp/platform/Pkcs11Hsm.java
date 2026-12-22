package bd.secureotp.platform;

import java.security.Key;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform master key in a PKCS#11 token through the JDK's SunPKCS11 provider. In the lab that token is SoftHSM2;
 * an operator that has a network HSM can use that. Nobody needs one: {@link KeyFile} does the same job in software. See docs/LAB_SETUP.md.
 *
 * The master must exist: opening a token without it fails. Creating one on the fly would hide a wrong slot or a lost
 * key, and every SIM already personalised would stop working. Create it once with {@link #createMaster}.
 */
public final class Pkcs11Hsm implements Hsm {
    private final Provider provider;
    private final Key master;
    private final SotpCrypto.DsaKeyPair signing;

    /**
     * @param library   path to the PKCS#11 module, e.g. /usr/lib/softhsm/libsofthsm2.so
     * @param slotIndex token slot index
     * @param pin       user PIN of the token
     * @param alias     label of the master key
     */
    public Pkcs11Hsm(String library, int slotIndex, char[] pin, String alias) throws Exception {
        provider = provider(library, slotIndex);
        KeyStore ks = open(provider, pin);
        master = ks.getKey(alias, null);
        if (master == null) throw new IllegalStateException("no master key '" + alias + "' in the token; create it once with createMaster");
        signing = Hsm.super.signingKey();
    }

    /** Creates the master key inside the token. Refuses to replace an existing one. */
    public static void createMaster(String library, int slotIndex, char[] pin, String alias) throws Exception {
        Provider p = provider(library, slotIndex);
        KeyStore ks = open(p, pin);
        if (ks.containsAlias(alias)) throw new IllegalStateException("the token already has a key '" + alias + "'");
        KeyGenerator g = KeyGenerator.getInstance("HmacSHA384", p);
        g.init(384);
        ks.setEntry(alias, new KeyStore.SecretKeyEntry(g.generateKey()), null);
    }

    private static Provider provider(String library, int slotIndex) {
        return Security.getProvider("SunPKCS11").configure("--name = SecureOTP\nlibrary = " + library + "\nslotListIndex = " + slotIndex + "\n");
    }

    private static KeyStore open(Provider p, char[] pin) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS11", p);
        ks.load(null, pin);
        return ks;
    }

    private byte[] hmac(byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA384", provider);
            mac.init(master);
            return Hex.slice(mac.doFinal(data), 0, 32);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public byte[] simPsk(byte[] simId) {
        return hmac(Hex.concat(SotpCrypto.LBL_SIM_PSK, simId));
    }

    @Override
    public byte[] deriveKey(String purpose) {
        return hmac(SotpCrypto.ascii("SOTP v4 derive " + purpose));
    }

    @Override
    public SotpCrypto.DsaKeyPair signingKey() {
        return signing;
    }
}
