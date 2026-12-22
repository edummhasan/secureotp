package bd.secureotp.cluster.raft;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32C;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Raft state on disk, plain JDK NIO.
 *
 * <ul>
 * <li>{@code meta}: term and vote, replaced atomically (write a temporary file, fsync, rename).</li>
 * <li>{@code log}: header "SOTPLOG2" + base index, then records [int length][long term][byte type][data][int CRC32C],
 *     fsynced before append returns (one fsync per batch). A torn or corrupt tail (a crash in the middle of a
 *     write) is cut off on start, which Raft allows: an entry that was not durable was never acknowledged.</li>
 * <li>{@code snapshot}: the latest snapshot, replaced atomically. After a snapshot the log is rewritten without the
 *     entries it covers (compaction); a crash between the two steps is finished on the next start.</li>
 * </ul>
 *
 * <p>Encryption at rest (recommended, required in production): with a 32-byte key, every log record and the
 * snapshot are AES-256-GCM encrypted (random 96-bit nonce, authenticated with the record's term and type).
 * Codes are sealed by the bank, but numbers and bank events are in the log and the snapshot, so a stolen disk must reveal nothing.
 * The key comes from the node's key file at start and is never written to disk in the clear.
 */
public final class FileStorage implements RaftStorage {
    private static final byte[] MAGIC = "SOTPLOG2".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER = 16;

    private final Path dir;
    private final SecretKey key;
    private final SecureRandom rng = new SecureRandom();
    private FileChannel logFile;
    private final List<LogEntry> log = new ArrayList<>();
    private final List<Long> offsets = new ArrayList<>();
    private long base;
    private Snapshot snapshot;
    private long term;
    private String votedFor;

    /** Plain storage (lab only). */
    public FileStorage(Path dir) {
        this(dir, null);
    }

    /** @param key32 AES-256 key for encryption at rest, or null for none */
    public FileStorage(Path dir, byte[] key32) {
        this.dir = dir;
        if (key32 != null && key32.length != 32) throw new IllegalArgumentException("key must be 32 bytes");
        this.key = key32 == null ? null : new SecretKeySpec(key32, "AES");
        try {
            Files.createDirectories(dir);
            loadMeta();
            loadSnapshot();
            loadLog();
        } catch (IOException e) {
            throw new UncheckedIOException("cannot open Raft storage in " + dir + ": " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------ loading

    private void loadMeta() throws IOException {
        Path meta = dir.resolve("meta");
        if (!Files.exists(meta)) return;
        String[] parts = Files.readString(meta, StandardCharsets.UTF_8).trim().split("\n", -1);
        term = Long.parseLong(parts[0].trim());
        votedFor = parts.length > 1 && !parts[1].isBlank() ? parts[1].trim() : null;
    }

    private void loadSnapshot() throws IOException {
        Path p = dir.resolve("snapshot");
        if (!Files.exists(p)) return;
        byte[] all = Files.readAllBytes(p);
        if (all.length < 4) throw new IOException("snapshot file is truncated");
        CRC32C c = new CRC32C();
        c.update(all, 0, all.length - 4);
        if ((int) c.getValue() != ByteBuffer.wrap(all, all.length - 4, 4).getInt()) throw new IOException("snapshot checksum mismatch");
        DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(all, 0, all.length - 4));
        long index = in.readLong(), t = in.readLong();
        ClusterConfig cfg = ClusterConfig.decode(Wire.readBytes(in));
        byte[] data = open(aad(t, 0xFF), Wire.readBytes(in));
        snapshot = new Snapshot(index, t, cfg, data);
        base = index;
    }

    private void loadLog() throws IOException {
        Path p = dir.resolve("log");
        boolean fresh = !Files.exists(p) || Files.size(p) == 0;
        logFile = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
        if (fresh) {
            writeHeader(logFile, base);
            logFile.force(true);
            logFile.position(HEADER);
            return;
        }
        ByteBuffer h = ByteBuffer.allocate(HEADER);
        readFully(h, 0);
        h.flip();
        byte[] magic = new byte[8];
        h.get(magic);
        if (!java.util.Arrays.equals(magic, MAGIC)) {
            throw new IOException("log file has an older format; delete " + dir + " and let the node catch up from the others");
        }
        long fileBase = h.getLong();
        if (snapshot == null && fileBase != 0) throw new IOException("log starts at " + fileBase + " but the snapshot is missing");
        long size = logFile.size(), pos = HEADER;
        List<LogEntry> read = new ArrayList<>();
        List<Long> readOffsets = new ArrayList<>();
        ByteBuffer head = ByteBuffer.allocate(13);
        while (pos + 17 <= size) {
            head.clear();
            if (readFully(head, pos) < 13) break;
            head.flip();
            int len = head.getInt();
            long t = head.getLong();
            int type = head.get() & 0xFF;
            if (len < 0 || pos + 13 + len + 4 > size || t < 1 || type >= LogEntry.Type.values().length) break;
            ByteBuffer body = ByteBuffer.allocate(len + 4);
            if (readFully(body, pos + 13) < len + 4) break;
            body.flip();
            byte[] stored = new byte[len];
            body.get(stored);
            if (body.getInt() != crc(t, type, stored)) break;
            readOffsets.add(pos);
            read.add(new LogEntry(t, LogEntry.Type.values()[type], open(aad(t, type), stored)));
            pos += 13 + len + 4;
        }
        if (pos != size) {
            logFile.truncate(pos);                            // torn tail from a crash
            logFile.force(true);
        }
        logFile.position(pos);
        if (fileBase == base) {
            log.addAll(read);
            offsets.addAll(readOffsets);
        } else {
            // A snapshot was saved but the log was not yet rewritten (crash in between): finish the compaction.
            long skip = base - fileBase;
            boolean keep = skip >= 1 && skip <= read.size() && read.get((int) skip - 1).term() == snapshot.lastTerm();
            rewriteLog(keep ? read.subList((int) skip, read.size()) : List.of());
        }
    }

    private int readFully(ByteBuffer b, long at) throws IOException {
        int total = 0;
        while (b.hasRemaining()) {
            int n = logFile.read(b, at + total);
            if (n < 0) break;
            total += n;
        }
        return total;
    }

    private static void writeHeader(FileChannel ch, long base) throws IOException {
        ByteBuffer h = ByteBuffer.allocate(HEADER).put(MAGIC).putLong(base);
        h.flip();
        while (h.hasRemaining()) ch.write(h, HEADER - h.remaining());
    }

    // ------------------------------------------------------------------ encryption and checksums

    private static int crc(long term, int type, byte[] data) {
        CRC32C c = new CRC32C();
        c.update(ByteBuffer.allocate(9).putLong(0, term).put(8, (byte) type));
        c.update(data);
        return (int) c.getValue();
    }

    private static byte[] aad(long term, int type) {
        return ByteBuffer.allocate(9).putLong(term).put((byte) type).array();
    }

    private byte[] seal(byte[] aad, byte[] plain) {
        if (key == null) return plain;
        try {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            c.updateAAD(aad);
            byte[] ct = c.doFinal(plain);
            return ByteBuffer.allocate(12 + ct.length).put(nonce).put(ct).array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot encrypt", e);
        }
    }

    private byte[] open(byte[] aad, byte[] stored) throws IOException {
        if (key == null) return stored;
        try {
            if (stored.length < 28) throw new GeneralSecurityException("too short");
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, stored, 0, 12));
            c.updateAAD(aad);
            return c.doFinal(stored, 12, stored.length - 12);
        } catch (GeneralSecurityException e) {
            throw new IOException("data does not decrypt: wrong key, or the file was altered", e);
        }
    }

    // ------------------------------------------------------------------ RaftStorage

    @Override
    public long currentTerm() {
        return term;
    }

    @Override
    public String votedFor() {
        return votedFor;
    }

    @Override
    public void saveTermAndVote(long term, String votedFor) {
        try {
            atomicWrite("meta", (term + "\n" + (votedFor == null ? "" : votedFor) + "\n").getBytes(StandardCharsets.UTF_8));
            this.term = term;
            this.votedFor = votedFor;
        } catch (IOException e) {
            throw new UncheckedIOException("cannot save term", e);
        }
    }

    private void atomicWrite(String name, byte[] content) throws IOException {
        Path tmp = dir.resolve(name + ".tmp");
        try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            ByteBuffer b = ByteBuffer.wrap(content);
            while (b.hasRemaining()) ch.write(b);
            ch.force(true);
        }
        Files.move(tmp, dir.resolve(name), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    @Override
    public long lastIndex() {
        return base + log.size();
    }

    @Override
    public long snapshotIndex() {
        return base;
    }

    @Override
    public long termAt(long index) {
        if (index == base) return snapshot == null ? 0 : snapshot.lastTerm();
        if (index < base) throw new IllegalArgumentException("index " + index + " was compacted");
        return log.get((int) (index - base - 1)).term();
    }

    @Override
    public LogEntry entry(long index) {
        return log.get((int) (index - base - 1));
    }

    @Override
    public List<LogEntry> entries(long from, int max) {
        if (from <= base) throw new IllegalArgumentException("index " + from + " was compacted");
        int start = (int) (from - base - 1), end = (int) Math.min(log.size(), start + (long) max);
        return start >= end ? List.of() : new ArrayList<>(log.subList(start, end));
    }

    private byte[] records(List<LogEntry> entries, long startPos, List<Long> newOffsets) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bos);
        for (LogEntry e : entries) {
            newOffsets.add(startPos + bos.size());
            int type = e.type().ordinal();
            byte[] stored = seal(aad(e.term(), type), e.data());
            out.writeInt(stored.length);
            out.writeLong(e.term());
            out.writeByte(type);
            out.write(stored);
            out.writeInt(crc(e.term(), type, stored));
        }
        return bos.toByteArray();
    }

    @Override
    public void append(List<LogEntry> entries) {
        if (entries.isEmpty()) return;
        try {
            List<Long> newOffsets = new ArrayList<>(entries.size());
            ByteBuffer b = ByteBuffer.wrap(records(entries, logFile.position(), newOffsets));
            while (b.hasRemaining()) logFile.write(b);
            logFile.force(false);                             // group commit: one fsync for the whole batch
            offsets.addAll(newOffsets);
            log.addAll(entries);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot append to the Raft log", e);
        }
    }

    @Override
    public void truncateFrom(long index) {
        if (index > lastIndex()) return;
        if (index <= base) throw new IllegalArgumentException("cannot truncate into the snapshot");
        try {
            long at = offsets.get((int) (index - base - 1));
            logFile.truncate(at);
            logFile.force(true);
            logFile.position(at);
            while (lastIndex() >= index) {
                log.remove(log.size() - 1);
                offsets.remove(offsets.size() - 1);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("cannot truncate the Raft log", e);
        }
    }

    @Override
    public void saveSnapshot(Snapshot s) {
        if (s.lastIndex() <= base) return;
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            out.writeLong(s.lastIndex());
            out.writeLong(s.lastTerm());
            Wire.writeBytes(out, s.config().encode());
            Wire.writeBytes(out, seal(aad(s.lastTerm(), 0xFF), s.data()));
            CRC32C c = new CRC32C();
            c.update(bos.toByteArray());
            out.writeInt((int) c.getValue());
            atomicWrite("snapshot", bos.toByteArray());

            boolean keep = s.lastIndex() <= lastIndex() && termAt(s.lastIndex()) == s.lastTerm();
            List<LogEntry> rest = keep ? new ArrayList<>(log.subList((int) (s.lastIndex() - base), log.size())) : List.of();
            snapshot = s;
            base = s.lastIndex();
            rewriteLog(rest);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot save snapshot", e);
        }
    }

    /** Replaces the log file with one holding only these entries after the current base. */
    private void rewriteLog(List<LogEntry> rest) throws IOException {
        Path tmp = dir.resolve("log.tmp");
        List<Long> newOffsets = new ArrayList<>(rest.size());
        try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            writeHeader(ch, base);
            ch.position(HEADER);
            ByteBuffer b = ByteBuffer.wrap(records(rest, HEADER, newOffsets));
            while (b.hasRemaining()) ch.write(b);
            ch.force(true);
        }
        if (logFile != null) logFile.close();
        Files.move(tmp, dir.resolve("log"), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        logFile = FileChannel.open(dir.resolve("log"), StandardOpenOption.READ, StandardOpenOption.WRITE);
        logFile.position(logFile.size());
        List<LogEntry> copy = new ArrayList<>(rest);
        log.clear();
        log.addAll(copy);
        offsets.clear();
        offsets.addAll(newOffsets);
    }

    @Override
    public Snapshot snapshot() {
        return snapshot;
    }

    @Override
    public void close() {
        try {
            logFile.close();
        } catch (IOException ignored) {
        }
    }
}
