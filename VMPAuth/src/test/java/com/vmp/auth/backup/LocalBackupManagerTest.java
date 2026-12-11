package com.vmp.auth.backup;

import com.vmp.auth.storage.AuthDatabase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class LocalBackupManagerTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    void encryptedBackupRestoresADeletedDatabase() throws Exception {
        Path dataFolder = temporaryDirectory.resolve("VMPAuth");
        Path databaseFile = dataFolder.resolve("accounts.sqlite");
        LocalBackupManager backups = new LocalBackupManager(dataFolder, Logger.getLogger("VMPAuthTest"));
        backups.prepare(databaseFile);

        AuthDatabase database = new AuthDatabase(databaseFile);
        database.open();
        UUID playerId = UUID.randomUUID();
        String inviteHash = AuthDatabase.hashInviteCode("test-backup-invite-123456789");
        assertTrue(database.createInvite("BackupPlayer", inviteHash, System.currentTimeMillis() + 60_000));
        assertTrue(database.createAccountWithInvite(
                playerId, "BackupPlayer", "argon2id-placeholder", inviteHash));
        assertTrue(backups.createBackup(database, 5));
        database.close();

        Path backupFile;
        try (var files = Files.list(dataFolder.resolve("backups"))) {
            backupFile = files.filter(path -> path.getFileName().toString().endsWith(".vmpabk"))
                    .findFirst().orElseThrow();
        }
        byte[] encrypted = Files.readAllBytes(backupFile);
        assertFalse(new String(encrypted, StandardCharsets.ISO_8859_1).contains("BackupPlayer"));

        Files.delete(databaseFile);
        LocalBackupManager recovery = new LocalBackupManager(dataFolder, Logger.getLogger("VMPAuthTest"));
        recovery.prepare(databaseFile);
        recovery.recoverIfCorrupt(databaseFile);

        AuthDatabase restored = new AuthDatabase(databaseFile);
        restored.open();
        try {
            assertNotNull(restored.find(playerId));
            assertTrue(restored.hasUsername("BackupPlayer"));
        } finally {
            restored.close();
        }
    }
}
