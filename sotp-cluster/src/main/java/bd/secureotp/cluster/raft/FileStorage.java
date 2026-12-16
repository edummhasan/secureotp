package bd.secureotp.cluster.raft;

import java.io.ByteArrayOutputStream;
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
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32C;

/**
 * Raft state on disk, plain JDK NIO.
 *
 * {@code meta}: term and vote, replaced atomically (write a temporary file, fsync, rename).
 * {@code log}: append-only records [int length][long term][command][int CRC32C], fsynced before append returns.
 * On start the log is read back; a torn or corrupt tail (a crash in the middle of a write) is cut off, which Raft
 * allows because an entry that was not durable was never acknowledged. Entries are also kept in memory for speed.
 *
 * <p>Encryption at rest (recommended, required in production): with a 32-byte key every command is stored as
 * AES-256-GCM (random 96-bit nonce, the entry's term as associated data). Simple-mode codes pass through the log,
 * so a stolen disk must not reveal them. The key should come from the HSM (wrapped) and never be written to disk.
 */
public final class FileStorage implements RaftStorage {
    private final Path dir;
    private final FileChannel logFile;
    private final List<LogEntry> log = new ArrayList<>();
    private final List<Long> offsets = new ArrayList<>();       // file offset of each entry
    private long term;
    private String votedFor;
    private final javax.crypto.SecretKey key;
    private final java.security.SecureRandom rng = new java.security.SecureRandom();

    /** Plain storage (lab only). */
    public FileStorage(Path dir) {
        this(dir, null);
    }

    /** @param key32 AES-256 key for encryption at rest, or null for none */
    public FileStorage(Path dir, byte[] key32) {
        this.dir = dir;
        if (key32 != null && key32.length != 32) throw new IllegalArgumentException("key must be 32 bytes");
        this.key = key32 == null ? null : new javax.crypto.spec.SecretKeySpec(key32, "AES");
        try {
            Files.createDirectories(dir);
            loadMeta();
            logFile = FileChannel.open(dir.resolve("log"), StandardOpenOption.CREATE, StandardOpenOption.READ,
                    StandardOpenOption.WRITE);
            loadLog();
        } catch (IOException e) {
            throw new UncheckedIOException("cannot open Raft storage in " + dir, e);
        }
    }

    private void loadMeta() throws IOException {
        Path meta = dir.resolve("meta");
        if (!Files.exists(meta)) return;
        String[] parts = Files.readString(meta, StandardCharsets.UTF_8).trim().split("\n", -1);
        term = Long.parseLong(parts[0].trim());
        votedFor = parts.length > 1 && !parts[1].isBlank() ? parts[1].trim() : null;
    }

    private void loadLog() throws IOException {
        long size = logFile.size(), pos = 0;
        ByteBuffer head = ByteBuffer.allocate(12);
        while (pos + 16 <= size) {
            head.clear();
            if (readFully(head, pos) < 12) break;
            head.flip();
            int len = head.getInt();
            long t = head.getLong();
            if (len < 0 || pos + 12 + len + 4 > size || t < 1) break;
            ByteBuffer body = ByteBuffer.allocate(len + 4);
            if (readFully(body, pos + 12) < len + 4) break;
            body.flip();
            byte[] cmd = new byte[len];
            body.get(cmd);
            int crc = body.getInt();
            if (crc != crc(t, cmd)) break;
            offsets.add(pos);
            log.add(new LogEntry(t, open(t, cmd)));
            pos += 12 + len + 4;
        }
        if (pos != size) {
            logFile.truncate(pos);                         // torn tail from a crash
            logFile.force(true);
        }
        logFile.position(pos);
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

    private static int crc(long term, byte[] cmd) {
        CRC32C c = new CRC32C();
        c.update(ByteBuffer.allocate(8).putLong(0, term));
        c.update(cmd);
        return (int) c.getValue();
    }

    private byte[] seal(long term, byte[] cmd) {
        if (key == null) return cmd;
        try {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, nonce));
            c.updateAAD(ByteBuffer.allocate(8).putLong(0, term).array());
            byte[] ct = c.doFinal(cmd);
            return ByteBuffer.allocate(12 + ct.length).put(nonce).put(ct).array();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("cannot encrypt log entry", e);
        }
    }

    private byte[] open(long term, byte[] stored) throws IOException {
        if (key == null) return stored;
        try {
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, stored, 0, 12));
            c.updateAAD(ByteBuffer.allocate(8).putLong(0, term).array());
            return c.doFinal(stored, 12, stored.length - 12);
        } catch (java.security.GeneralSecurityException e) {
            throw new IOException("log entry does not decrypt: wrong key, or the file was altered", e);
        }
    }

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
            Path tmp = dir.resolve("meta.tmp");
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                ch.write(ByteBuffer.wrap((term + "\n" + (votedFor == null ? "" : votedFor) + "\n").getBytes(StandardCharsets.UTF_8)));
                ch.force(true);
            }
            Files.move(tmp, dir.resolve("meta"), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            this.term = term;
            this.votedFor = votedFor;
        } catch (IOException e) {
            throw new UncheckedIOException("cannot save term", e);
        }
    }

    @Override
    public long lastIndex() {
        return log.size();
    }

    @Override
    public long termAt(long index) {
        return index == 0 ? 0 : log.get((int) index - 1).term();
    }

    @Override
    public LogEntry entry(long index) {
        return log.get((int) index - 1);
    }

    @Override
    public List<LogEntry> entries(long from, int max) {
        int start = (int) from - 1, end = (int) Math.min(log.size(), start + (long) max);
        return start >= end ? List.of() : new ArrayList<>(log.subList(start, end));
    }

    @Override
    public void append(List<LogEntry> entries) {
        if (entries.isEmpty()) return;
        try {
            long pos = logFile.position();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            List<Long> newOffsets = new ArrayList<>(entries.size());
            for (LogEntry e : entries) {
                newOffsets.add(pos + bos.size());
                byte[] stored = seal(e.term(), e.command());
                out.writeInt(stored.length);
                out.writeLong(e.term());
                out.write(stored);
                out.writeInt(crc(e.term(), stored));
            }
            ByteBuffer b = ByteBuffer.wrap(bos.toByteArray());
            while (b.hasRemaining()) logFile.write(b);
            logFile.force(false);                          // group commit: one fsync for the whole batch
            offsets.addAll(newOffsets);
            log.addAll(entries);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot append to the Raft log", e);
        }
    }

    @Override
    public void truncateFrom(long index) {
        if (index > log.size()) return;
        try {
            long at = offsets.get((int) index - 1);
            logFile.truncate(at);
            logFile.force(true);
            logFile.position(at);
            while (log.size() >= index) {
                log.remove(log.size() - 1);
                offsets.remove(offsets.size() - 1);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("cannot truncate the Raft log", e);
        }
    }

    @Override
    public void close() {
        try {
            logFile.close();
        } catch (IOException ignored) {
        }
    }
}
