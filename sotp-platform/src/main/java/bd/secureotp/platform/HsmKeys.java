package bd.secureotp.platform;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.Sop;
import bd.secureotp.protocol.SotpCrypto;

/** {@link PlatformKeys} on top of the HSM. Keys derived for one request are erased right after it. */
public final class HsmKeys implements PlatformKeys {
    private static final byte[] WEBHOOK = SotpCrypto.ascii("SOTP webhook v1\0");

    private final Hsm hsm;
    private final Path file;
    private final Map<Long, List<byte[]>> banks = new HashMap<>();    // service -> the bank's public keys, newest last

    public HsmKeys(Hsm hsm) {
        this.hsm = hsm;
        this.file = null;
    }

    /** @param file where the banks' public keys are remembered across restarts */
    public HsmKeys(Hsm hsm, Path file) throws IOException {
        this.hsm = hsm;
        this.file = file;
        if (Files.exists(file)) {
            for (String line : Files.readAllLines(file, StandardCharsets.US_ASCII)) {
                String[] f = line.split(" ");
                if (f.length == 2) banks.computeIfAbsent(Long.parseLong(f[0]), k -> new ArrayList<>()).add(Hex.decode(f[1]));
            }
        }
    }

    @Override
    public byte[] rootPublicKey() {
        return hsm.rootPublicKey();
    }

    @Override
    public byte[] signCatalog(byte[] catalog) {
        return hsm.signWithRoot(Sop.catalogSigningMessage(catalog));
    }

    @Override
    public byte[] signWebhook(byte[] message) {
        if (message.length < WEBHOOK.length || !Arrays.equals(message, 0, WEBHOOK.length, WEBHOOK, 0, WEBHOOK.length)) {
            throw new IllegalArgumentException("not a webhook");
        }
        return hsm.signWithRoot(message);
    }

    @Override
    public byte[] macToSim(byte[] simId, long serviceId, int keyVersion, byte[] message) {
        int type = Sop.Header.decode(message).type();
        if (type != Sop.ACTIVATE_SLOT && type != Sop.BANK_KEY) throw new IllegalArgumentException("no plain message of type " + type);
        byte[] k = slotPsk(simId, serviceId, keyVersion);
        try {
            return Sop.withMac(k, simId, message);
        } finally {
            Arrays.fill(k, (byte) 0);
        }
    }

    @Override
    public byte[] checkFromSim(byte[] simId, long serviceId, int keyVersion, byte[] messageWithMac) {
        byte[] k = slotPsk(simId, serviceId, keyVersion);
        try {
            return Sop.checkMac(k, simId, messageWithMac);
        } finally {
            Arrays.fill(k, (byte) 0);
        }
    }

    @Override
    public byte[] sealNotice(byte[] simId, long serviceId, int keyVersion, Sop.Header header, byte[] body) {
        int type = header.type();
        if (type != Sop.SLOT_STATUS && type != Sop.REVOKE_SLOT && type != Sop.HANDOVER_REQUEST) {
            throw new IllegalArgumentException("the platform does not seal messages of type " + type);
        }
        byte[] sim = hsm.simPsk(simId), k = SotpCrypto.platformKey(sim, serviceId, keyVersion);
        try {
            return Sop.seal(k, new Sop.Address(simId, serviceId, keyVersion), header, body);
        } finally {
            Arrays.fill(sim, (byte) 0);
            Arrays.fill(k, (byte) 0);
        }
    }

    @Override
    public synchronized void bank(long serviceId, String name, byte[] bankPub, byte[] signature) {
        byte[] kem = SotpCrypto.kemPubOf(bankPub);
        List<byte[]> all = banks.computeIfAbsent(serviceId, k -> new ArrayList<>());
        for (byte[] k : all) if (Arrays.equals(k, bankPub)) return;          // known, or replaced since: never go back to it
        byte[] known = all.isEmpty() ? null : all.get(all.size() - 1);
        if (known != null && (!Arrays.equals(SotpCrypto.dsaPubOf(known), SotpCrypto.dsaPubOf(bankPub))
                || !SotpCrypto.verify(SotpCrypto.dsaPubOf(known), Sop.entrySigningMessage(name, kem), signature))) {
            throw new IllegalArgumentException("new keys for service " + serviceId + " are not signed by the bank");
        }
        if (file != null) {
            try {
                Files.writeString(file, serviceId + " " + Hex.encode(bankPub) + "\n", StandardCharsets.US_ASCII,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.SYNC);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }
        all.add(bankPub.clone());
    }

    @Override
    public byte[] wrapSlotKey(byte[] simId, long serviceId, int keyVersion) {
        byte[] pub;
        synchronized (this) {
            List<byte[]> all = banks.getOrDefault(serviceId, List.of());
            pub = all.isEmpty() ? null : all.get(all.size() - 1);
        }
        if (pub == null) throw new IllegalArgumentException("no bank known for service " + serviceId);
        byte[] k = slotPsk(simId, serviceId, keyVersion);
        try {
            return SotpCrypto.wrapSlotKey(SotpCrypto.kemPubOf(pub), simId, serviceId, keyVersion, k);
        } finally {
            Arrays.fill(k, (byte) 0);
        }
    }

    @Override
    public byte[] storageKey() {
        return hsm.deriveKey("raft log");
    }

    private byte[] slotPsk(byte[] simId, long serviceId, int keyVersion) {
        byte[] sim = hsm.simPsk(simId);
        try {
            return SotpCrypto.slotPsk(sim, serviceId, keyVersion);
        } finally {
            Arrays.fill(sim, (byte) 0);
        }
    }
}
