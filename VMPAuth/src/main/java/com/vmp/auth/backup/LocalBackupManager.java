package com.vmp.auth.backup;

import com.vmp.auth.storage.AuthDatabase;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;
import java.util.stream.Stream;

/**
 * Local-only encrypted backups for the VMPAuth SQLite database.
 * No network clients or remote storage providers are used here.
 */
public final class LocalBackupManager {
    private static final byte[] MAGIC = "VMPAUTH1".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final DateTimeFormatter FILE_TIME =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS").withZone(ZoneOffset.UTC);

    private final Path dataFolder;
    private final Path backupFolder;
    private final Path keyFile;
    private final Logger logger;
    private final SecureRandom random = new SecureRandom();
    private final AtomicBoolean backupRunning = new AtomicBoolean(false);
    private byte[] key;

    public LocalBackupManager(Path dataFolder, Logger logger) {
        this.dataFolder = dataFolder.toAbsolutePath().normalize();
        this.backupFolder = this.dataFolder.resolve("backups");
        this.keyFile = this.dataFolder.resolve("backup.key");
        this.logger = logger;
    }

    public void prepare(Path liveDatabase) throws IOException {
        Files.createDirectories(dataFolder);
        Files.createDirectories(backupFolder);
        restrictPermissions(dataFolder);
        restrictPermissions(backupFolder);
        cleanupCrashArtifacts();

        if (Files.exists(keyFile)) {
            key = Files.readAllBytes(keyFile);
            if (key.length != KEY_BYTES) {
                throw new IOException("VMPAuth backup key has an invalid length. Refusing to overwrite it.");
            }
            restrictPermissions(keyFile);
            return;
        }

        if (hasBackupFiles()) {
            if (Files.isRegularFile(liveDatabase) && AuthDatabase.integrityCheck(liveDatabase)) {
                logger.warning("VMPAuth backup.key is missing, but the live database is healthy. "
                        + "Old encrypted backups cannot be opened; keeping them untouched and generating a new key.");
            } else {
                throw new IOException("Encrypted backups exist, backup.key is missing, and no healthy live database "
                        + "is available. Refusing to create a new key or start with empty accounts.");
            }
        }

        key = new byte[KEY_BYTES];
        random.nextBytes(key);
        Files.write(keyFile, key);
        restrictPermissions(keyFile);
        logger.info("Generated a local VMPAuth backup key. Keep this file safe with the local backups.");
    }

    /**
     * If the live database is damaged, restore the newest encrypted backup that
     * authenticates and passes SQLite integrity_check. Never replaces a healthy DB.
     */
    public void recoverIfCorrupt(Path databaseFile) throws IOException {
        boolean databaseExists = Files.exists(databaseFile);
        if (databaseExists && AuthDatabase.integrityCheck(databaseFile)) {
            return;
        }
        if (!databaseExists && !hasBackupFiles()) {
            return; // First startup: there is no database or backup yet.
        }

        logger.severe("VMPAuth database is missing or failed integrity_check. Searching local encrypted backups.");
        for (Path backup : listBackupsNewestFirst()) {
            Path candidate = Files.createTempFile(dataFolder, "vmpauth-restore-", ".sqlite");
            byte[] plain = null;
            try {
                restrictPermissions(candidate);
                plain = decrypt(Files.readAllBytes(backup));
                Files.write(candidate, plain);
                if (!AuthDatabase.integrityCheck(candidate)) {
                    continue;
                }

                if (Files.exists(databaseFile)) {
                    Path damaged = dataFolder.resolve("accounts.corrupt-" + System.currentTimeMillis() + ".sqlite");
                    Files.move(databaseFile, damaged, StandardCopyOption.REPLACE_EXISTING);
                    logger.warning("The damaged database was retained as " + damaged.getFileName());
                }
                Files.move(candidate, databaseFile, StandardCopyOption.REPLACE_EXISTING);
                deleteIfExists(Path.of(databaseFile + "-wal"));
                deleteIfExists(Path.of(databaseFile + "-shm"));
                logger.warning("Restored VMPAuth from local backup " + backup.getFileName());
                return;
            } catch (GeneralSecurityException | RuntimeException | IOException exception) {
                logger.warning("Skipping unreadable VMPAuth backup " + backup.getFileName());
            } finally {
                if (plain != null) {
                    java.util.Arrays.fill(plain, (byte) 0);
                }
                deleteIfExists(candidate);
            }
        }

        throw new IOException("VMPAuth database is damaged and no valid local backup could be restored. "
                + "The plugin will not start with an empty account database.");
    }

    public boolean createBackup(AuthDatabase database, int keepCount) throws Exception {
        if (!backupRunning.compareAndSet(false, true)) {
            return false;
        }

        Path snapshot = null;
        Path encryptedTemp = null;
        Path verification = null;
        byte[] plain = null;
        byte[] encrypted = null;
        byte[] verifiedPlain = null;
        try {
            snapshot = Files.createTempFile(backupFolder, "snapshot-", ".sqlite");
            encryptedTemp = Files.createTempFile(backupFolder, "backup-", ".tmp");
            verification = Files.createTempFile(backupFolder, "verify-", ".sqlite");
            restrictPermissions(snapshot);
            restrictPermissions(encryptedTemp);
            restrictPermissions(verification);

            database.snapshotTo(snapshot);
            plain = Files.readAllBytes(snapshot);

            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(MAGIC);
            encrypted = cipher.doFinal(plain);

            ByteBuffer output = ByteBuffer.allocate(MAGIC.length + IV_BYTES + encrypted.length);
            output.put(MAGIC).put(iv).put(encrypted);
            Files.write(encryptedTemp, output.array());

            // Authenticate and validate the encrypted file before publishing it.
            byte[] writtenBackup = Files.readAllBytes(encryptedTemp);
            try {
                verifiedPlain = decrypt(writtenBackup);
            } finally {
                java.util.Arrays.fill(writtenBackup, (byte) 0);
            }
            Files.write(verification, verifiedPlain);
            if (!AuthDatabase.integrityCheck(verification)) {
                throw new IOException("New VMPAuth backup failed SQLite integrity_check.");
            }

            Path destination = backupFolder.resolve(
                    "vmpauth-" + FILE_TIME.format(Instant.now()) + "-" + java.util.UUID.randomUUID() + ".vmpabk");
            try {
                Files.move(encryptedTemp, destination, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(encryptedTemp, destination, StandardCopyOption.REPLACE_EXISTING);
            }

            rotateBackups(Math.max(1, keepCount));
            logger.info("Created and verified local encrypted VMPAuth backup: " + destination.getFileName());
            return true;
        } finally {
            if (plain != null) {
                java.util.Arrays.fill(plain, (byte) 0);
            }
            if (encrypted != null) {
                java.util.Arrays.fill(encrypted, (byte) 0);
            }
            if (verifiedPlain != null) {
                java.util.Arrays.fill(verifiedPlain, (byte) 0);
            }
            if (snapshot != null) {
                deleteIfExists(snapshot);
            }
            if (encryptedTemp != null) {
                deleteIfExists(encryptedTemp);
            }
            if (verification != null) {
                deleteIfExists(verification);
            }
            backupRunning.set(false);
        }
    }

    public boolean awaitIdle(long timeoutMillis) throws InterruptedException {
        long deadline = System.currentTimeMillis() + Math.max(0L, timeoutMillis);
        while (backupRunning.get() && System.currentTimeMillis() < deadline) {
            Thread.sleep(25L);
        }
        return !backupRunning.get();
    }

    public void close() {
        if (backupRunning.get()) {
            logger.severe("VMPAuth backup is still running; keeping the in-memory backup key intact.");
            return;
        }
        if (key != null) {
            java.util.Arrays.fill(key, (byte) 0);
            key = null;
        }
    }

    public int getBackupCount() throws IOException {
        try (Stream<Path> stream = Files.list(backupFolder)) {
            return (int) stream.filter(LocalBackupManager::isBackupFile).count();
        }
    }

    private byte[] decrypt(byte[] fileBytes) throws GeneralSecurityException, IOException {
        if (fileBytes.length < MAGIC.length + IV_BYTES + 16) {
            throw new IOException("Backup file is too short.");
        }
        ByteBuffer input = ByteBuffer.wrap(fileBytes);
        byte[] magic = new byte[MAGIC.length];
        input.get(magic);
        if (!java.util.Arrays.equals(MAGIC, magic)) {
            throw new IOException("Unknown VMPAuth backup format.");
        }
        byte[] iv = new byte[IV_BYTES];
        input.get(iv);
        byte[] ciphertext = new byte[input.remaining()];
        input.get(ciphertext);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(MAGIC);
        return cipher.doFinal(ciphertext);
    }

    private void rotateBackups(int keepCount) throws IOException {
        List<Path> backups = listBackupsNewestFirst();
        for (int index = keepCount; index < backups.size(); index++) {
            Files.deleteIfExists(backups.get(index));
        }
    }

    private List<Path> listBackupsNewestFirst() throws IOException {
        try (Stream<Path> stream = Files.list(backupFolder)) {
            return stream.filter(LocalBackupManager::isBackupFile)
                    .sorted(Comparator.comparingLong(LocalBackupManager::lastModified).reversed())
                    .toList();
        }
    }

    private void cleanupCrashArtifacts() throws IOException {
        try (Stream<Path> stream = Files.list(backupFolder)) {
            for (Path path : stream.filter(file -> {
                String name = file.getFileName().toString();
                return name.startsWith("snapshot-")
                        || name.startsWith("backup-") && name.endsWith(".tmp")
                        || name.startsWith("verify-");
            }).toList()) {
                Files.deleteIfExists(path);
            }
        }
        try (Stream<Path> stream = Files.list(dataFolder)) {
            for (Path path : stream.filter(file ->
                    file.getFileName().toString().startsWith("vmpauth-restore-")
                            && file.getFileName().toString().endsWith(".sqlite")).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private boolean hasBackupFiles() throws IOException {
        return getBackupCount() > 0;
    }

    private static boolean isBackupFile(Path path) {
        return path.getFileName().toString().endsWith(".vmpabk");
    }

    private static long lastModified(Path path) {
        try {
            return Files.getLastModifiedTime(path).toMillis();
        } catch (IOException exception) {
            return 0L;
        }
    }

    private void restrictPermissions(Path path) throws IOException {
        try {
            EnumSet<PosixFilePermission> permissions = Files.isDirectory(path)
                    ? EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.OWNER_EXECUTE)
                    : EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(path, permissions);
        } catch (UnsupportedOperationException exception) {
            logger.warning("This filesystem does not support POSIX permissions; verify the hosting file ACLs.");
        }
    }

    private static void deleteIfExists(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }
}
