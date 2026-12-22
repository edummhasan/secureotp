package bd.secureotp.issuer;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The system that personalises SIMs (the operator, or its card vendor). It is not part of the platform and does not trust
 * it for one thing: which setup key belongs to which bank. Whoever could slip a key of their own under a bank's name into the
 * catalog could sit between that bank and every new SIM.
 *
 * <p>So each bank signs its own entry, and this system checks the signature with the bank's ML-DSA-65 key, which it got from
 * the bank itself (at onboarding, in person or over a channel that does not pass through the platform).
 *
 * <p>It loads no key into a SIM: a customer's keys are made between the SIM and the bank. The list of banks is then fixed when
 * the SIM is made.
 *
 * <p>Optional, off unless a master key is given: each SIM also gets a key of the issuer, and accepts additions to its list of banks
 * under that key ({@link #entryFor}). The platform carries those messages and cannot write them.
 */
public final class CardIssuer {
    /** What goes into one SIM besides its id. issuerKey is null unless the issuer wants to extend the list later. */
    public record Card(byte[] issuerKey, byte[] catalog, byte[] catalogHash) {}

    private final byte[] master;
    private final byte[] platformKey;
    private final Map<String, byte[]> banks = new HashMap<>();
    private final Map<String, List<String>> entries = new HashMap<>();       // bank -> every key hash it signed, oldest first
    private long lastCounter;

    /** The usual issuer: no key in the SIM, and a list of banks that stays as it is. */
    public CardIssuer(byte[] platformKey) {
        this.master = null;
        this.platformKey = platformKey.clone();
    }

    /**
     * An issuer that can add banks to SIMs already sold.
     *
     * @param master      48 random bytes, kept off line by the issuer; never shared with the platform
     * @param platformKey the platform's pinned ML-DSA-65 key
     */
    public CardIssuer(byte[] master, byte[] platformKey) {
        if (master.length != 48) throw new IllegalArgumentException("the issuer's master key has 48 bytes");
        this.master = master.clone();
        this.platformKey = platformKey.clone();
    }

    /** @param dsaPub the bank's ML-DSA-65 key, from the bank itself and not from the platform */
    public synchronized void trustBank(String name, byte[] dsaPub) {
        if (dsaPub.length != SotpCrypto.DSA_PUB_LEN) throw new IllegalArgumentException("an ML-DSA-65 key has " + SotpCrypto.DSA_PUB_LEN + " bytes");
        if (banks.putIfAbsent(name, dsaPub.clone()) != null) throw new IllegalArgumentException(name + " is already known");
    }

    /**
     * Checks the platform's catalog and prepares it for one SIM.
     *
     * @param entrySignatures each bank's signature over its own entry, in catalog order
     * @throws SecurityException if any bank did not sign exactly the entry the catalog has for it
     */
    public synchronized Card personalise(byte[] simId, byte[] catalog, byte[] platformSignature, List<byte[]> entrySignatures) {
        if (!SotpCrypto.verify(platformKey, Sop.catalogSigningMessage(catalog), platformSignature)) {
            throw new SecurityException("the bank catalog is not signed by the platform");
        }
        List<Sop.CatalogEntry> list = Sop.decodeCatalog(catalog);
        if (list.size() != entrySignatures.size()) throw new SecurityException("a bank's signature is missing");
        List<String> names = new ArrayList<>();
        for (int i = 0; i < list.size(); i++) {
            if (names.contains(list.get(i).name())) throw new SecurityException("two entries for " + list.get(i).name());
            names.add(list.get(i).name());
            check(list.get(i), entrySignatures.get(i));
        }
        return new Card(master == null ? null : SotpCrypto.issuerKey(master, simId), catalog.clone(), Hex.slice(SotpCrypto.sha384(catalog), 0, 32));
    }

    /**
     * A bank joined after this SIM was issued, or has a new setup key: the message that tells the SIM (one SMS, carried by
     * the platform). Safe to repeat if an SMS was lost.
     *
     * @param nameIdx       the bank's place in the catalog
     * @param bankSignature the bank's signature over the entry
     */
    public synchronized byte[] entryFor(byte[] simId, int nameIdx, Sop.CatalogEntry entry, byte[] bankSignature) {
        if (master == null) throw new IllegalStateException("the list of banks on these SIMs is fixed");
        check(entry, bankSignature);
        long now = System.currentTimeMillis() / 1000;
        lastCounter = Math.max(lastCounter + 1, now);              // only ever grows, also across restarts
        return Sop.catalogEntryMessage(SotpCrypto.issuerKey(master, simId), simId, lastCounter, now, nameIdx, entry);
    }

    private void check(Sop.CatalogEntry e, byte[] signature) {
        byte[] key = banks.get(e.name());
        if (key == null) throw new SecurityException(e.name() + " has not given us its key");
        if (!SotpCrypto.verify(key, Sop.entrySigningMessage(e), signature)) {
            throw new SecurityException("the entry for " + e.name() + " is not signed by the bank");
        }
        String hash = Hex.encode(e.kemKeyHash());
        List<String> known = entries.computeIfAbsent(e.name(), k -> new ArrayList<>());
        int at = known.indexOf(hash);
        if (at >= 0 && at < known.size() - 1) throw new SecurityException("the entry for " + e.name() + " has a key the bank has replaced");
        if (at < 0) known.add(hash);
    }
}
