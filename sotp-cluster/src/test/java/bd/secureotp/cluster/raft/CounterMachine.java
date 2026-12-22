package bd.secureotp.cluster.raft;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/** Test state machine: commands "client:seq:value" append value once per (client, seq). */
final class CounterMachine implements StateMachine {
    final List<String> values = new CopyOnWriteArrayList<>();
    private final Set<String> seen = new HashSet<>();
    volatile long lastIndex;
    volatile boolean leaderReady;

    static byte[] cmd(String client, long seq, String value) {
        return (client + ":" + seq + ":" + value).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public synchronized byte[] apply(long index, byte[] command) {
        lastIndex = index;
        String[] p = new String(command, StandardCharsets.UTF_8).split(":", 3);
        if (p[2].equals("fail")) throw new IllegalArgumentException("asked to fail");
        if (seen.add(p[0] + ":" + p[1])) values.add(p[2]);
        return String.valueOf(values.size()).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public byte[] query(byte[] q) {
        return String.valueOf(values.size()).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public synchronized byte[] snapshot() {
        return (String.join("\n", seen) + "\u0000" + String.join("\n", values)).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public synchronized void restore(long index, byte[] data) {
        String[] parts = new String(data, StandardCharsets.UTF_8).split("\u0000", -1);
        seen.clear();
        values.clear();
        if (!parts[0].isEmpty()) seen.addAll(List.of(parts[0].split("\n")));
        if (!parts[1].isEmpty()) values.addAll(List.of(parts[1].split("\n")));
        lastIndex = index;
        restores++;
    }

    volatile int restores;

    @Override
    public void onLeaderReady(long term) {
        leaderReady = true;
    }

    @Override
    public void onFollower() {
        leaderReady = false;
    }
}
