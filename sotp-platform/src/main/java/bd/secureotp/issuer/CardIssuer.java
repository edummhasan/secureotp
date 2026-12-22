package bd.secureotp.issuer;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The system that personalises SIMs (the operator, or its card vendor). It is not part of the platform and does not trust
 * it for one thing: which key belongs to which bank. Whoever could slip a key of their own under a bank's name into the
 * catalog could sit between that bank and every new SIM.
 *
 * <p>So each bank signs its own entry, and this system checks the signature with the bank's P-384 key, which it got from
 * the bank itself (at onboarding, in person or over a channel that does not pass through the platform).
 *
 * <p>It loads no secret into a SIM: a customer's keys are made on the SIM. The list of banks is fixed when the SIM is made.
 */
public final class CardIssuer {
    /** What goes into one SIM besides its id: all of it public. */
    public record Card(byte[] platformKey, byte[] catalog, byte[] platformSignature) {}

    private final byte[] platformKey;
    private final Map<String, byte[]> banks = new HashMap<>();

    /** @param platformKey the platform's pinned P-384 key */
    public CardIssuer(byte[] platformKey) {
        if (!SotpCrypto.isPublicKey(platformKey)) throw new IllegalArgumentException("not a P-384 public key");
        this.platformKey = platformKey.clone();
    }

    /** @param institutionPub the bank's P-384 key, from the bank itself and not from the platform */
    public synchronized void trustBank(String name, byte[] institutionPub) {
        if (!SotpCrypto.isPublicKey(institutionPub)) throw new IllegalArgumentException("not a P-384 public key");
        if (banks.putIfAbsent(name, institutionPub.clone()) != null) throw new IllegalArgumentException(name + " is already known");
    }

    /**
     * Checks the platform's catalog before it goes into a SIM.
     *
     * @param entrySignatures each bank's signature over its own entry, in catalog order
     * @throws SecurityException if any bank did not sign exactly the entry the catalog has for it
     */
    public synchronized Card personalise(byte[] catalog, byte[] platformSignature, List<byte[]> entrySignatures) {
        if (!SotpCrypto.verify(platformKey, Sop.catalogSigningMessage(catalog), platformSignature)) {
            throw new SecurityException("the bank catalog is not signed by the platform");
        }
        List<Sop.CatalogEntry> list = Sop.decodeCatalog(catalog);
        if (list.size() != entrySignatures.size()) throw new SecurityException("a bank's signature is missing");
        Set<String> names = new HashSet<>();
        for (int i = 0; i < list.size(); i++) {
            Sop.CatalogEntry e = list.get(i);
            if (!names.add(e.name())) throw new SecurityException("two entries for " + e.name());
            byte[] key = banks.get(e.name());
            if (key == null) throw new SecurityException(e.name() + " has not given us its key");
            if (!SotpCrypto.equal(e.keyHash(), SotpCrypto.bankKeyHash(key)) || !SotpCrypto.verify(key, Sop.entrySigningMessage(e), entrySignatures.get(i))) {
                throw new SecurityException("the entry for " + e.name() + " is not signed by the bank");
            }
        }
        return new Card(platformKey.clone(), catalog.clone(), platformSignature.clone());
    }
}
