package bd.secureotp.guard;

import java.util.Random;

/**
 * Isolation forest (Liu, Ting and Zhou, 2008): many random trees, each cutting a small sample of normal payments into
 * pieces at random. An unusual payment is cut off after few steps, an ordinary one after many. No labels needed,
 * which matters because a bank has few confirmed fraud cases at the start.
 *
 * Immutable after training, so any number of threads may score at once. The same data and seed give the same forest.
 */
public final class IsolationForest {
    private record Node(int feature, double cut, Node left, Node right, int size) {}

    private final Node[] trees;
    private final double typicalDepth;

    private IsolationForest(Node[] trees, double typicalDepth) {
        this.trees = trees;
        this.typicalDepth = typicalDepth;
    }

    public static IsolationForest train(double[][] data, int trees, int sample, long seed) {
        if (data.length < 2) throw new IllegalArgumentException("training needs at least 2 rows");
        Random rnd = new Random(seed);
        int n = Math.min(sample, data.length);
        int maxDepth = (int) Math.ceil(Math.log(n) / Math.log(2));
        Node[] t = new Node[trees];
        for (int i = 0; i < trees; i++) {
            double[][] s = new double[n][];
            for (int j = 0; j < n; j++) s[j] = data[rnd.nextInt(data.length)];
            t[i] = grow(s, 0, n, 0, maxDepth, rnd);
        }
        return new IsolationForest(t, averageDepth(n));
    }

    private static Node grow(double[][] s, int from, int to, int depth, int maxDepth, Random rnd) {
        int n = to - from;
        if (n <= 1 || depth >= maxDepth) return new Node(-1, 0, null, null, n);
        int dims = s[0].length, first = rnd.nextInt(dims);
        for (int k = 0; k < dims; k++) {                       // the first feature, from a random start, that varies here
            int f = (first + k) % dims;
            double min = Double.POSITIVE_INFINITY, max = Double.NEGATIVE_INFINITY;
            for (int i = from; i < to; i++) {
                min = Math.min(min, s[i][f]);
                max = Math.max(max, s[i][f]);
            }
            if (max <= min) continue;
            double cut = min + rnd.nextDouble() * (max - min);
            int mid = from;
            for (int i = from; i < to; i++) {
                if (s[i][f] < cut) {
                    double[] x = s[i];
                    s[i] = s[mid];
                    s[mid++] = x;
                }
            }
            return new Node(f, cut, grow(s, from, mid, depth + 1, maxDepth, rnd), grow(s, mid, to, depth + 1, maxDepth, rnd), n);
        }
        return new Node(-1, 0, null, null, n);
    }

    /** 0 to 1: about 0.4 to 0.5 for ordinary payments, towards 1 for unusual ones. */
    public double score(double[] x) {
        double sum = 0;
        for (Node t : trees) {
            Node n = t;
            int depth = 0;
            while (n.feature >= 0) {
                n = x[n.feature] < n.cut ? n.left : n.right;
                depth++;
            }
            sum += depth + averageDepth(n.size);
        }
        return Math.pow(2, -sum / trees.length / typicalDepth);
    }

    /** Average depth of an unsuccessful search in a binary search tree of n entries. */
    private static double averageDepth(int n) {
        if (n <= 1) return 0;
        if (n == 2) return 1;
        return 2 * (Math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n;
    }
}
