package bd.secureotp.cluster.raft;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FileStorageTest {
    @TempDir
    Path dir;

    static LogEntry e(long term, String s) {
        return LogEntry.command(term, s.getBytes(StandardCharsets.UTF_8));
    }

    static String s(LogEntry e) {
        return new String(e.command(), StandardCharsets.UTF_8);
    }

    @Test
    void survivesRestartAndTruncation() {
        try (FileStorage f = new FileStorage(dir)) {
            f.saveTermAndVote(3, "n2");
            f.append(List.of(e(1, "a"), e(1, "b"), e(2, "c")));
            f.append(List.of(e(3, "d")));
            f.truncateFrom(3);
            f.append(List.of(e(3, "x")));
        }
        try (FileStorage f = new FileStorage(dir)) {
            assertEquals(3, f.currentTerm());
            assertEquals("n2", f.votedFor());
            assertEquals(3, f.lastIndex());
            assertEquals(List.of("a", "b", "x"), f.entries(1, 10).stream().map(FileStorageTest::s).toList());
            assertEquals(3, f.termAt(3));
            assertEquals(0, f.termAt(0));
        }
    }

    @Test
    void tornTailFromACrashIsCutOff() throws IOException {
        try (FileStorage f = new FileStorage(dir)) {
            f.append(List.of(e(1, "a"), e(1, "b")));
        }
        try (FileChannel ch = FileChannel.open(dir.resolve("log"), StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
            ch.write(java.nio.ByteBuffer.wrap(new byte[] {0, 0, 0, 9, 0, 0}));   // half a record
        }
        try (FileStorage f = new FileStorage(dir)) {
            assertEquals(2, f.lastIndex());
            f.append(List.of(e(2, "c")));
        }
        try (FileStorage f = new FileStorage(dir)) {
            assertEquals(List.of("a", "b", "c"), f.entries(1, 10).stream().map(FileStorageTest::s).toList());
        }
    }

    @Test
    void encryptedAtRestAndRefusesTheWrongKey() throws IOException {
        byte[] key = new byte[32];
        key[0] = 7;
        try (FileStorage f = new FileStorage(dir, key)) {
            f.append(List.of(e(1, "code 482913 for Tk 1250")));
        }
        String raw = new String(Files.readAllBytes(dir.resolve("log")), StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("482913"), "no code in clear on disk");
        try (FileStorage f = new FileStorage(dir, key)) {
            assertEquals("code 482913 for Tk 1250", s(f.entry(1)));
        }
        byte[] wrong = new byte[32];
        assertThrows(UncheckedIOException.class, () -> new FileStorage(dir, wrong));
        assertTrue(Files.size(dir.resolve("log")) > 0, "a wrong key never truncates the log");
    }

    @Test
    void snapshotCompactsTheLogAndSurvivesRestart() throws IOException {
        byte[] key = new byte[32];
        key[5] = 9;
        ClusterConfig cfg = ClusterConfig.ofIds(List.of("n1", "n2", "n3"));
        try (FileStorage f = new FileStorage(dir, key)) {
            f.append(List.of(e(1, "a"), e(1, "b"), e(2, "c"), e(2, "d"), e(2, "e")));
            f.saveSnapshot(new Snapshot(3, 2, cfg, "state after c".getBytes(StandardCharsets.UTF_8)));
            assertEquals(3, f.snapshotIndex());
            assertEquals(5, f.lastIndex());
            assertEquals(2, f.termAt(3));
            assertThrows(IllegalArgumentException.class, () -> f.termAt(2));
            f.append(List.of(e(3, "f")));
        }
        String raw = new String(Files.readAllBytes(dir.resolve("snapshot")), StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("state after c"), "snapshot encrypted at rest");
        try (FileStorage f = new FileStorage(dir, key)) {
            assertEquals(3, f.snapshotIndex());
            assertEquals("state after c", new String(f.snapshot().data(), StandardCharsets.UTF_8));
            assertEquals(cfg, f.snapshot().config());
            assertEquals(List.of("d", "e", "f"), f.entries(4, 10).stream().map(FileStorageTest::s).toList());
            // A leader's snapshot that does not match our log replaces all of it.
            f.saveSnapshot(new Snapshot(10, 7, cfg, new byte[] {1}));
            assertEquals(10, f.lastIndex());
            assertEquals(7, f.termAt(10));
        }
        try (FileStorage f = new FileStorage(dir, key)) {
            assertEquals(10, f.snapshotIndex());
            assertEquals(10, f.lastIndex());
        }
    }
}
