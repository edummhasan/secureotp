package bd.secureotp.applet;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import com.licel.jcardsim.base.Simulator;

import bd.secureotp.protocol.SotpCrypto;

/**
 * Does the applet's ML-KEM treat every secret the same? The compiled classes are loaded with a recorder built in that notes
 * every branch taken, every array position touched and the operands of every division. Two secrets with the same bank key
 * must leave exactly the same record. A SIM's chip can still leak through its power use: only a laboratory can measure that.
 */
class MlKemLeakTest {
    /** Called by the instrumented code. */
    public static final class Recorder {
        static long hash, events;

        public static void note(int x) {
            hash = (hash ^ x) * 0x9E3779B97F4A7C15L;
            hash ^= hash >>> 29;
            events++;
        }

        public static void index(Object array, int i) {
            note(i);
        }

        public static void division(int a, int b) {
            note(a);
            note(b);
        }
    }

    /** What the applet must not do. */
    static final class Leaky {
        static short branch(short secret) {
            return secret > 100 ? (short) (secret - 100) : secret;
        }

        static short table(short[] t, short secret) {
            return t[secret];
        }

        static short fine(short secret) {
            return (short) (secret * 3 + (short) ((secret >> 15) & 7));
        }
    }

    private static final class Loader extends ClassLoader {
        private final Set<String> watched;

        Loader(Class<?>... watched) {
            super(MlKemLeakTest.class.getClassLoader());
            this.watched = Set.of(java.util.Arrays.stream(watched).map(Class::getName).toArray(String[]::new));
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!watched.contains(name)) return super.loadClass(name, resolve);
            Class<?> c = findLoadedClass(name);
            if (c != null) return c;
            try (var in = getResourceAsStream(name.replace('.', '/') + ".class")) {
                ClassWriter w = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                new ClassReader(in).accept(new ClassVisitor(Opcodes.ASM9, w) {
                    @Override
                    public MethodVisitor visitMethod(int access, String n, String d, String s, String[] e) {
                        return new Watch(super.visitMethod(access, n, d, s, e));
                    }
                }, 0);
                byte[] b = w.toByteArray();
                return defineClass(name, b, 0, b.length);
            } catch (java.io.IOException e) {
                throw new ClassNotFoundException(name, e);
            }
        }
    }

    private static final class Watch extends MethodVisitor {
        private static final String RECORDER = Recorder.class.getName().replace('.', '/');
        private static int places;
        private boolean newBlock;

        Watch(MethodVisitor next) {
            super(Opcodes.ASM9, next);
        }

        private void call(String method, String desc) {
            super.visitMethodInsn(Opcodes.INVOKESTATIC, RECORDER, method, desc, false);
        }

        /** The start of a block: which one runs shows which way a branch went. */
        private void block() {
            if (!newBlock) return;
            newBlock = false;
            super.visitLdcInsn(++places);
            call("note", "(I)V");
        }

        @Override
        public void visitLabel(Label l) {
            super.visitLabel(l);
            newBlock = true;
        }

        @Override
        public void visitJumpInsn(int op, Label l) {
            block();
            super.visitJumpInsn(op, l);
            newBlock = op != Opcodes.GOTO;
        }

        @Override
        public void visitInsn(int op) {
            block();
            if (op == Opcodes.BALOAD || op == Opcodes.SALOAD || op == Opcodes.AALOAD || op == Opcodes.IALOAD) {
                super.visitInsn(Opcodes.DUP2);
                call("index", "(Ljava/lang/Object;I)V");
            } else if (op == Opcodes.BASTORE || op == Opcodes.SASTORE || op == Opcodes.IASTORE) {   // array, index, value
                super.visitInsn(Opcodes.DUP_X2);
                super.visitInsn(Opcodes.POP);
                super.visitInsn(Opcodes.DUP2);
                call("index", "(Ljava/lang/Object;I)V");
                super.visitInsn(Opcodes.DUP2_X1);
                super.visitInsn(Opcodes.POP2);
            } else if (op == Opcodes.IDIV || op == Opcodes.IREM) {
                super.visitInsn(Opcodes.DUP2);
                call("division", "(II)V");
            }
            super.visitInsn(op);
        }

        @Override public void visitIntInsn(int op, int v) { block(); super.visitIntInsn(op, v); }
        @Override public void visitVarInsn(int op, int v) { block(); super.visitVarInsn(op, v); }
        @Override public void visitTypeInsn(int op, String t) { block(); super.visitTypeInsn(op, t); }
        @Override public void visitFieldInsn(int op, String o, String n, String d) { block(); super.visitFieldInsn(op, o, n, d); }
        @Override public void visitMethodInsn(int op, String o, String n, String d, boolean i) { block(); super.visitMethodInsn(op, o, n, d, i); }
        @Override public void visitInvokeDynamicInsn(String n, String d, Handle h, Object... a) { block(); super.visitInvokeDynamicInsn(n, d, h, a); }
        @Override public void visitLdcInsn(Object v) { block(); super.visitLdcInsn(v); }
        @Override public void visitIincInsn(int v, int by) { block(); super.visitIincInsn(v, by); }
    }

    private interface Run {
        void go() throws Exception;
    }

    private static long record(Run r) throws Exception {
        Recorder.hash = 1;
        Recorder.events = 0;
        r.go();
        return Recorder.hash;
    }

    @Test
    void everySecretTakesTheSameStepsAndTouchesTheSameMemory() throws Exception {
        new Simulator();
        Class<?> c = new Loader(MlKem.class, Keccak.class).loadClass(MlKem.class.getName());
        Constructor<?> make = c.getDeclaredConstructor(byte[].class, byte[].class, short.class);
        make.setAccessible(true);
        Object kem = make.newInstance(new byte[MlKem.POLY_LEN], new byte[MlKem.WORK_LEN], (short) 0);
        Method enc = c.getDeclaredMethod("encapsulate", byte[].class, short.class, byte[].class, short.class, byte[].class, short.class, byte[].class, short.class);
        enc.setAccessible(true);
        for (int key = 0; key < 2; key++) {
            byte[] ek = SotpCrypto.KemKeyPair.generate().pub();
            byte[] ones = new byte[32];
            java.util.Arrays.fill(ones, (byte) 0xFF);
            Long first = null;
            for (int i = 0; i < 12; i++) {
                byte[] m = i == 0 ? new byte[32] : i == 1 ? ones : SotpCrypto.random(32), ct = new byte[1088];
                long trace = record(() -> assertEquals(true, enc.invoke(kem, ek, (short) 0, m, (short) 0, ct, (short) 0, new byte[32], (short) 0)));
                assertTrue(Recorder.events > 100_000, "the recorder works: " + Recorder.events);
                if (first == null) first = trace;
                assertEquals(first, trace, "secret " + i + " takes another path or touches other memory");
            }
        }
    }

    @Test
    void theRecorderNoticesABranchAndATableLookUp() throws Exception {
        Class<?> c = new Loader(Leaky.class).loadClass(Leaky.class.getName());
        Method branch = c.getDeclaredMethod("branch", short.class), table = c.getDeclaredMethod("table", short[].class, short.class), fine = c.getDeclaredMethod("fine", short.class);
        for (Method m : new Method[] {branch, table, fine}) m.setAccessible(true);
        short[] t = new short[300];
        assertNotEquals(record(() -> branch.invoke(null, (short) 7)), record(() -> branch.invoke(null, (short) 200)));
        assertNotEquals(record(() -> table.invoke(null, t, (short) 7)), record(() -> table.invoke(null, t, (short) 200)));
        assertEquals(record(() -> fine.invoke(null, (short) 7)), record(() -> fine.invoke(null, (short) -200)));
    }
}
