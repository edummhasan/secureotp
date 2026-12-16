package bd.secureotp.cluster.raft;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Who is in the cluster: voters (count towards elections and commits) and learners (receive the log but do not
 * vote: a new node catches up as a learner before it becomes a voter, so adding it never stalls the cluster).
 * Each member has an address "host:port". Changed one node at a time (Raft thesis, section 4.1).
 */
public record ClusterConfig(Map<String, String> voters, Map<String, String> learners) {
    public ClusterConfig {
        voters = Collections.unmodifiableMap(new LinkedHashMap<>(voters));
        learners = Collections.unmodifiableMap(new LinkedHashMap<>(learners));
        for (String l : learners.keySet()) {
            if (voters.containsKey(l)) throw new IllegalArgumentException(l + " is both voter and learner");
        }
    }

    public static ClusterConfig ofVoters(Map<String, String> voters) {
        return new ClusterConfig(voters, Map.of());
    }

    /** Voters with no addresses (in-memory tests). */
    public static ClusterConfig ofIds(Iterable<String> ids) {
        Map<String, String> m = new LinkedHashMap<>();
        for (String id : ids) m.put(id, "");
        return ofVoters(m);
    }

    public static ClusterConfig empty() {
        return new ClusterConfig(Map.of(), Map.of());
    }

    public boolean isVoter(String id) {
        return voters.containsKey(id);
    }

    public boolean contains(String id) {
        return voters.containsKey(id) || learners.containsKey(id);
    }

    public Set<String> members() {
        Set<String> s = new LinkedHashSet<>(voters.keySet());
        s.addAll(learners.keySet());
        return s;
    }

    public Map<String, String> addresses() {
        Map<String, String> m = new LinkedHashMap<>(voters);
        m.putAll(learners);
        return m;
    }

    public int majority() {
        return voters.size() / 2 + 1;
    }

    public ClusterConfig withLearner(String id, String address) {
        Map<String, String> l = new LinkedHashMap<>(learners);
        l.put(id, address);
        return new ClusterConfig(voters, l);
    }

    public ClusterConfig promote(String id) {
        Map<String, String> l = new LinkedHashMap<>(learners);
        String a = l.remove(id);
        if (a == null) throw new IllegalArgumentException(id + " is not a learner");
        Map<String, String> v = new LinkedHashMap<>(voters);
        v.put(id, a);
        return new ClusterConfig(v, l);
    }

    public ClusterConfig without(String id) {
        Map<String, String> v = new LinkedHashMap<>(voters), l = new LinkedHashMap<>(learners);
        v.remove(id);
        l.remove(id);
        return new ClusterConfig(v, l);
    }

    public byte[] encode() {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bos)) {
            write(out, voters);
            write(out, learners);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return bos.toByteArray();
    }

    public static ClusterConfig decode(byte[] b) {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(b))) {
            return new ClusterConfig(read(in), read(in));
        } catch (IOException e) {
            throw new IllegalArgumentException("bad cluster config", e);
        }
    }

    private static void write(DataOutputStream out, Map<String, String> m) throws IOException {
        out.writeInt(m.size());
        for (Map.Entry<String, String> e : m.entrySet()) {
            Wire.writeString(out, e.getKey());
            Wire.writeString(out, e.getValue());
        }
    }

    private static Map<String, String> read(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > 1000) throw new IOException("bad member count");
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < n; i++) m.put(Wire.readString(in), Wire.readString(in));
        return m;
    }

    @Override
    public String toString() {
        return "voters " + voters.keySet() + (learners.isEmpty() ? "" : ", learners " + learners.keySet());
    }
}
