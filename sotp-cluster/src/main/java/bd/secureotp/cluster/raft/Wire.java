package bd.secureotp.cluster.raft;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Binary encoding of {@link RaftMessage}s: one type byte, then fixed fields in network byte order. Strings are
 * UTF-8 with a length (or -1 for null); byte arrays have an int length (or -1 for null). No Java serialization:
 * nothing from the network is ever turned into an arbitrary object.
 */
public final class Wire {
    private static final int MAX_ARRAY = 16 * 1024 * 1024;
    private static final int MAX_ENTRIES = 100_000;

    private Wire() {}

    public static byte[] encode(RaftMessage m) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(64);
        try (DataOutputStream out = new DataOutputStream(bos)) {
            if (m instanceof RaftMessage.RequestVote v) {
                out.writeByte(1);
                out.writeLong(v.term());
                writeString(out, v.candidateId());
                out.writeLong(v.lastLogIndex());
                out.writeLong(v.lastLogTerm());
                out.writeBoolean(v.preVote());
            } else if (m instanceof RaftMessage.VoteReply v) {
                out.writeByte(2);
                out.writeLong(v.term());
                out.writeBoolean(v.granted());
            } else if (m instanceof RaftMessage.AppendEntries a) {
                out.writeByte(3);
                out.writeLong(a.term());
                writeString(out, a.leaderId());
                out.writeLong(a.prevIndex());
                out.writeLong(a.prevTerm());
                out.writeLong(a.leaderCommit());
                out.writeInt(a.entries().size());
                for (LogEntry e : a.entries()) {
                    out.writeLong(e.term());
                    out.writeByte(e.type().ordinal());
                    writeBytes(out, e.data());
                }
            } else if (m instanceof RaftMessage.AppendReply r) {
                out.writeByte(4);
                out.writeLong(r.term());
                out.writeBoolean(r.success());
                out.writeLong(r.lastIndex());
            } else if (m instanceof RaftMessage.ClientCommand c) {
                out.writeByte(5);
                writeBytes(out, c.command());
            } else if (m instanceof RaftMessage.ClientReply r) {
                out.writeByte(6);
                out.writeByte(r.status().ordinal());
                writeBytes(out, r.result());
                writeString(out, r.leaderHint());
                writeString(out, r.errorType());
                writeString(out, r.errorMessage());
            } else if (m instanceof RaftMessage.InstallSnapshot i) {
                out.writeByte(7);
                out.writeLong(i.term());
                writeString(out, i.leaderId());
                out.writeLong(i.lastIndex());
                out.writeLong(i.lastTerm());
                writeBytes(out, i.config());
                out.writeLong(i.offset());
                writeBytes(out, i.chunk());
                out.writeBoolean(i.done());
            } else if (m instanceof RaftMessage.InstallSnapshotReply r) {
                out.writeByte(8);
                out.writeLong(r.term());
                out.writeLong(r.nextOffset());
                out.writeBoolean(r.installed());
            } else if (m instanceof RaftMessage.ClientQuery q) {
                out.writeByte(9);
                writeBytes(out, q.query());
            } else if (m instanceof RaftMessage.AdminRequest a) {
                out.writeByte(10);
                writeString(out, a.op());
                writeString(out, a.nodeId());
                writeString(out, a.address());
            } else {
                throw new IllegalArgumentException("unknown message " + m);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return bos.toByteArray();
    }

    public static RaftMessage decode(byte[] b) {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(b))) {
            int type = in.readUnsignedByte();
            return switch (type) {
                case 1 -> new RaftMessage.RequestVote(in.readLong(), readString(in), in.readLong(), in.readLong(), in.readBoolean());
                case 2 -> new RaftMessage.VoteReply(in.readLong(), in.readBoolean());
                case 3 -> {
                    long term = in.readLong();
                    String leader = readString(in);
                    long prevIndex = in.readLong(), prevTerm = in.readLong(), commit = in.readLong();
                    int n = in.readInt();
                    if (n < 0 || n > MAX_ENTRIES) throw new IOException("bad entry count " + n);
                    List<LogEntry> entries = new ArrayList<>(n);
                    for (int i = 0; i < n; i++) {
                        long t = in.readLong();
                        int et = in.readUnsignedByte();
                        if (et >= LogEntry.Type.values().length) throw new IOException("bad entry type " + et);
                        entries.add(new LogEntry(t, LogEntry.Type.values()[et], readBytes(in)));
                    }
                    yield new RaftMessage.AppendEntries(term, leader, prevIndex, prevTerm, entries, commit);
                }
                case 4 -> new RaftMessage.AppendReply(in.readLong(), in.readBoolean(), in.readLong());
                case 5 -> new RaftMessage.ClientCommand(readBytes(in));
                case 6 -> {
                    int st = in.readUnsignedByte();
                    RaftMessage.ClientReply.Status[] all = RaftMessage.ClientReply.Status.values();
                    if (st >= all.length) throw new IOException("bad status " + st);
                    yield new RaftMessage.ClientReply(all[st], readBytes(in), readString(in), readString(in), readString(in));
                }
                case 7 -> new RaftMessage.InstallSnapshot(in.readLong(), readString(in), in.readLong(), in.readLong(),
                        readBytes(in), in.readLong(), readBytes(in), in.readBoolean());
                case 8 -> new RaftMessage.InstallSnapshotReply(in.readLong(), in.readLong(), in.readBoolean());
                case 9 -> new RaftMessage.ClientQuery(readBytes(in));
                case 10 -> new RaftMessage.AdminRequest(readString(in), readString(in), readString(in));
                default -> throw new IOException("unknown message type " + type);
            };
        } catch (IOException e) {
            throw new IllegalArgumentException("malformed message: " + e.getMessage(), e);
        }
    }

    public static void writeString(DataOutputStream out, String s) throws IOException {
        if (s == null) {
            out.writeInt(-1);
            return;
        }
        writeBytes(out, s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public static String readString(DataInputStream in) throws IOException {
        byte[] b = readBytes(in);
        return b == null ? null : new String(b, java.nio.charset.StandardCharsets.UTF_8);
    }

    public static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        if (b == null) {
            out.writeInt(-1);
            return;
        }
        out.writeInt(b.length);
        out.write(b);
    }

    public static byte[] readBytes(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n == -1) return null;
        if (n < 0 || n > MAX_ARRAY) throw new IOException("bad length " + n);
        byte[] b = new byte[n];
        in.readFully(b);
        return b;
    }
}
