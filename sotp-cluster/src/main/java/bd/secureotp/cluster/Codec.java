package bd.secureotp.cluster;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

import bd.secureotp.cluster.raft.Wire;

/** Small helpers to write and read command arguments and results (no Java serialization anywhere). */
final class Codec {
    private Codec() {}

    /** The platform's own exceptions keep their type across the network and through snapshots. */
    static RuntimeException rebuild(String type, String message) {
        if (IllegalArgumentException.class.getName().equals(type)) return new IllegalArgumentException(message);
        if (IllegalStateException.class.getName().equals(type)) return new IllegalStateException(message);
        if (SecurityException.class.getName().equals(type)) return new SecurityException(message);
        if (UnsupportedOperationException.class.getName().equals(type)) return new UnsupportedOperationException(message);
        return new IllegalStateException(type + ": " + message);
    }

    /** Writer. */
    static final class Out {
        private final ByteArrayOutputStream bos = new ByteArrayOutputStream(128);
        private final DataOutputStream out = new DataOutputStream(bos);

        Out str(String s) {
            try {
                Wire.writeString(out, s);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return this;
        }

        Out bytes(byte[] b) {
            try {
                Wire.writeBytes(out, b);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return this;
        }

        Out i64(long v) {
            try {
                out.writeLong(v);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return this;
        }

        Out i32(int v) {
            try {
                out.writeInt(v);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return this;
        }

        Out u8(int v) {
            try {
                out.writeByte(v);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return this;
        }

        Out longs(List<Long> v) {
            i32(v.size());
            for (long x : v) i64(x);
            return this;
        }

        Out strs(List<String> v) {
            i32(v.size());
            for (String x : v) str(x);
            return this;
        }

        Out bool(boolean b) {
            return u8(b ? 1 : 0);
        }

        DataOutputStream stream() {
            return out;
        }

        byte[] done() {
            return bos.toByteArray();
        }
    }

    /** Reader. */
    static final class In {
        private final DataInputStream in;

        In(byte[] b) {
            this(b, 0);
        }

        In(byte[] b, int offset) {
            in = new DataInputStream(new ByteArrayInputStream(b, offset, b.length - offset));
        }

        String str() {
            try {
                return Wire.readString(in);
            } catch (IOException e) {
                throw new IllegalArgumentException("truncated command", e);
            }
        }

        byte[] bytes() {
            try {
                return Wire.readBytes(in);
            } catch (IOException e) {
                throw new IllegalArgumentException("truncated command", e);
            }
        }

        long i64() {
            try {
                return in.readLong();
            } catch (IOException e) {
                throw new IllegalArgumentException("truncated command", e);
            }
        }

        int i32() {
            try {
                return in.readInt();
            } catch (IOException e) {
                throw new IllegalArgumentException("truncated command", e);
            }
        }

        int u8() {
            try {
                return in.readUnsignedByte();
            } catch (IOException e) {
                throw new IllegalArgumentException("truncated command", e);
            }
        }

        boolean bool() {
            return u8() != 0;
        }

        DataInputStream stream() {
            return in;
        }

        List<Long> longs() {
            int n = i32();
            if (n < 0 || n > 10_000) throw new IllegalArgumentException("bad list length");
            List<Long> v = new ArrayList<>(n);
            for (int i = 0; i < n; i++) v.add(i64());
            return v;
        }

        List<String> strs() {
            int n = i32();
            if (n < 0 || n > 10_000_000) throw new IllegalArgumentException("bad list length");
            List<String> v = new ArrayList<>(n);
            for (int i = 0; i < n; i++) v.add(str());
            return v;
        }
    }
}
