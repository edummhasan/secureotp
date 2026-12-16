package bd.secureotp.platform;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;

import bd.secureotp.protocol.Hex;

/**
 * Root key in a PKCS#11 token through the JDK's SunPKCS11 provider. In the lab that token is SoftHSM2;
 * in production it is the platform's network HSM. See docs/LAB_SETUP.md for creating the key with
 * softhsm2-util / pkcs11-tool and keytool.
 *
 * @param library path to the PKCS#11 module, e.g. /usr/lib/softhsm/libsofthsm2.so
 * @param slotIndex token slot index
 * @param pin user PIN of the token
 * @param alias label of the key entry (private key + certificate)
 */
public final class Pkcs11Hsm implements Hsm {
    private final Provider provider;
    private final PrivateKey key;
    private final byte[] pub;
    private final java.security.Key pskMaster;

    public Pkcs11Hsm(String library, int slotIndex, String pin, String alias) throws Exception {
        Path cfg = Files.createTempFile("sotp-pkcs11", ".cfg");
        Files.writeString(cfg, "name = SecureOTP\nlibrary = " + library + "\nslotListIndex = " + slotIndex + "\n");
        provider = Security.getProvider("SunPKCS11").configure(cfg.toString());
        KeyStore ks = KeyStore.getInstance("PKCS11", provider);
        ks.load(null, pin.toCharArray());
        key = (PrivateKey) ks.getKey(alias, null);
        Certificate cert = ks.getCertificate(alias);
        if (key == null || cert == null) throw new IllegalStateException("no key/certificate '" + alias + "' in the token");
        ECPublicKey ec = (ECPublicKey) cert.getPublicKey();
        pub = Hex.concat(new byte[] {4}, fixed(ec.getW().getAffineX()), fixed(ec.getW().getAffineY()));
        // Hybrid 2.1: the PSK master is a generic secret in the token, used only through HMAC-SHA-384 inside it.
        String pskAlias = alias + "-psk";
        java.security.Key m = ks.getKey(pskAlias, null);
        if (m == null) {
            javax.crypto.KeyGenerator g = javax.crypto.KeyGenerator.getInstance("HmacSHA384", provider);
            g.init(384);
            javax.crypto.SecretKey fresh = g.generateKey();
            ks.setEntry(pskAlias, new KeyStore.SecretKeyEntry(fresh), null);
            m = ks.getKey(pskAlias, null);
            if (m == null) m = fresh;
        }
        pskMaster = m;
    }

    @Override
    public byte[] simPsk(byte[] simId) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA384", provider);
            mac.init(pskMaster);
            return Hex.slice(mac.doFinal(Hex.concat(bd.secureotp.protocol.SotpCrypto.LBL_SIM_PSK, simId)), 0, 32);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] fixed(BigInteger v) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[32];
        int n = Math.min(32, b.length);
        System.arraycopy(b, b.length - n, out, 32 - n, n);
        return out;
    }

    @Override
    public byte[] rootPublicKey() {
        return pub.clone();
    }

    @Override
    public byte[] signWithRoot(byte[] message) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA", provider);
            s.initSign(key);
            s.update(message);
            return derToRaw(s.sign());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] derToRaw(byte[] der) {
        int p = 2 + ((der[1] & 0xFF) == 0x81 ? 1 : 0);
        byte[] out = new byte[64];
        for (int part = 0; part < 2; part++) {
            int l = der[p + 1] & 0xFF;
            int v = p + 2;
            while (l > 32) { v++; l--; }
            System.arraycopy(der, v, out, part * 32 + 32 - l, l);
            p = p + 2 + (der[p + 1] & 0xFF);
        }
        return out;
    }
}
