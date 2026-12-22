package bd.secureotp.platform;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Set;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import bd.secureotp.protocol.Hex;
import bd.secureotp.protocol.SotpCrypto;

/**
 * The platform's master key in a file, closed with a passphrase: no hardware needed. Made once and copied to every node.
 *
 * <p>File: magic(8) || salt(16) || nonce(12) || AES-256-GCM(master, 48 bytes) under Argon2id(passphrase, salt), with magic and
 * salt authenticated. A stolen file or backup is of no use without the passphrase. Someone who controls a running node can
 * take the keys from its memory; with them they can sign as the platform and read its log, but open no code and write no message
 * of a bank.
 */
public final class KeyFile {
    private static final byte[] MAGIC = SotpCrypto.ascii("SOTPC384");
    private static final int SALT = 16, NONCE = 12, LENGTH = MAGIC.length + SALT + NONCE + 48 + 16;
    private static final int MEMORY_KB = 64 * 1024, PASSES = 3, MIN_PASSPHRASE = 16;

    private KeyFile() {}

    /** Makes a new random master. Never overwrites a file: banks and the card issuer have pinned the key in it. */
    public static void create(Path file, char[] passphrase) throws IOException {
        if (passphrase.length < MIN_PASSPHRASE) throw new IllegalArgumentException("the passphrase needs at least " + MIN_PASSPHRASE + " characters");
        byte[] salt = SotpCrypto.random(SALT), nonce = SotpCrypto.random(NONCE), master = SotpCrypto.random(48);
        byte[] head = Hex.concat(MAGIC, salt);
        FileAttribute<Set<PosixFilePermission>> ownerOnly = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
        boolean posix = file.toAbsolutePath().getFileSystem().supportedFileAttributeViews().contains("posix");
        try (var out = Files.newByteChannel(file, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.SYNC),
                posix ? new FileAttribute<?>[] {ownerOnly} : new FileAttribute<?>[0])) {
            ByteBuffer all = ByteBuffer.wrap(Hex.concat(head, nonce, gcm(Cipher.ENCRYPT_MODE, passphrase, salt, nonce, head, master)));
            while (all.hasRemaining()) out.write(all);
        } catch (FileAlreadyExistsException e) {
            throw new IOException(file + " exists already; it is never overwritten", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            Arrays.fill(master, (byte) 0);
        }
    }

    /** @throws IOException if the passphrase is wrong or the file was changed */
    public static PlatformKeys open(Path file, char[] passphrase) throws IOException {
        byte[] f = Files.readAllBytes(file);
        if (f.length != LENGTH || !Arrays.equals(Hex.slice(f, 0, MAGIC.length), MAGIC)) throw new IOException(file + " is not a SecureOTP key file");
        int nonceAt = MAGIC.length + SALT;
        byte[] master = null;
        try {
            master = gcm(Cipher.DECRYPT_MODE, passphrase, Hex.slice(f, MAGIC.length, nonceAt), Hex.slice(f, nonceAt, nonceAt + NONCE),
                    Hex.slice(f, 0, nonceAt), Hex.slice(f, nonceAt + NONCE, f.length));
            return new PlatformKeys(master);
        } catch (AEADBadTagException e) {
            throw new IOException("wrong passphrase, or " + file + " was changed");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            if (master != null) Arrays.fill(master, (byte) 0);
        }
    }

    private static byte[] gcm(int mode, char[] passphrase, byte[] salt, byte[] nonce, byte[] aad, byte[] data) throws GeneralSecurityException {
        byte[] secret = new String(passphrase).getBytes(StandardCharsets.UTF_8), key = new byte[32];
        Argon2BytesGenerator argon = new Argon2BytesGenerator();
        argon.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(MEMORY_KB).withIterations(PASSES).withParallelism(1).withSalt(salt).build());
        argon.generateBytes(secret, key);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            c.updateAAD(aad);
            return c.doFinal(data);
        } finally {
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(key, (byte) 0);
        }
    }
}
