package com.vmp.auth.storage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuthDatabaseTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    void invitationIsUsernameBoundAndCanOnlyBeUsedOnce() throws Exception {
        AuthDatabase database = new AuthDatabase(temporaryDirectory.resolve("accounts.sqlite"));
        database.open();
        try {
            String inviteHash = AuthDatabase.hashInviteCode("test-invite-code-123456789");
            UUID playerId = UUID.randomUUID();
            assertTrue(database.createInvite("TestPlayer", inviteHash, System.currentTimeMillis() + 60_000));

            assertFalse(database.createAccountWithInvite(
                    playerId, "AnotherPlayer", "argon2id-placeholder", inviteHash));
            assertTrue(database.createAccountWithInvite(
                    playerId, "TestPlayer", "argon2id-placeholder", inviteHash));
            assertFalse(database.createAccountWithInvite(
                    playerId, "TestPlayer", "argon2id-placeholder", inviteHash));

            assertNotNull(database.find(playerId));
            assertTrue(database.hasUsername("TESTPLAYER"));
        } finally {
            database.close();
        }
    }

    @Test
    void expiredInvitationCannotCreateAnAccount() throws Exception {
        AuthDatabase database = new AuthDatabase(temporaryDirectory.resolve("expired.sqlite"));
        database.open();
        try {
            String inviteHash = AuthDatabase.hashInviteCode("expired-invite-code-123456");
            assertTrue(database.createInvite("TestPlayer", inviteHash, System.currentTimeMillis() - 1));

            assertFalse(database.createAccountWithInvite(
                    UUID.randomUUID(), "TestPlayer", "argon2id-placeholder", inviteHash));
        } finally {
            database.close();
        }
    }

    @Test
    void resetCodeUpdatesOnlyTheBoundAccountAndCanOnlyBeUsedOnce() throws Exception {
        AuthDatabase database = new AuthDatabase(temporaryDirectory.resolve("reset.sqlite"));
        database.open();
        try {
            UUID playerId = UUID.randomUUID();
            String inviteHash = AuthDatabase.hashInviteCode("register-first-account-12345");
            assertTrue(database.createInvite("ResetPlayer", inviteHash, System.currentTimeMillis() + 60_000));
            assertTrue(database.createAccountWithInvite(
                    playerId, "ResetPlayer", "old-hash", inviteHash));
            database.recordFailedLogin(playerId, 4, System.currentTimeMillis() + 300_000L);

            String resetHash = AuthDatabase.hashInviteCode("one-time-reset-code-12345");
            assertTrue(database.createPasswordResetToken(
                    "ResetPlayer", resetHash, System.currentTimeMillis() + 60_000));

            assertFalse(database.updatePasswordWithResetToken(
                    UUID.randomUUID(), "ResetPlayer", "new-hash", resetHash));
            assertFalse(database.updatePasswordWithResetToken(
                    playerId, "ResetPlayer", "new-hash", AuthDatabase.hashInviteCode("wrong-code")));
            assertTrue(database.updatePasswordWithResetToken(
                    playerId, "ResetPlayer", "new-hash", resetHash));
            assertFalse(database.updatePasswordWithResetToken(
                    playerId, "ResetPlayer", "third-hash", resetHash));

            AuthDatabase.Account account = database.find(playerId);
            assertEquals("new-hash", account.passwordHash());
            assertEquals(0, account.failedAttempts());
            assertEquals(0L, account.lockedUntil());
        } finally {
            database.close();
        }
    }

    @Test
    void expiredResetCodeCannotChangePassword() throws Exception {
        AuthDatabase database = new AuthDatabase(temporaryDirectory.resolve("expired-reset.sqlite"));
        database.open();
        try {
            UUID playerId = UUID.randomUUID();
            String inviteHash = AuthDatabase.hashInviteCode("register-expired-account-123");
            assertTrue(database.createInvite("ExpiredPlayer", inviteHash, System.currentTimeMillis() + 60_000));
            assertTrue(database.createAccountWithInvite(
                    playerId, "ExpiredPlayer", "old-hash", inviteHash));

            String resetHash = AuthDatabase.hashInviteCode("expired-reset-code-123456");
            assertTrue(database.createPasswordResetToken(
                    "ExpiredPlayer", resetHash, System.currentTimeMillis() - 1));
            assertFalse(database.updatePasswordWithResetToken(
                    playerId, "ExpiredPlayer", "new-hash", resetHash));
            assertEquals("old-hash", database.find(playerId).passwordHash());
        } finally {
            database.close();
        }
    }

    @Test
    void importsOnlySupportedAuthMeSha256AccountsAndIsIdempotent() throws Exception {
        Path sourceFile = temporaryDirectory.resolve("authme.db");
        try (var source = java.sql.DriverManager.getConnection("jdbc:sqlite:" + sourceFile);
             var statement = source.createStatement()) {
            statement.execute("CREATE TABLE authme (username TEXT, realname TEXT, password TEXT, " +
                    "regdate INTEGER, lastlogin INTEGER)");
            statement.execute("INSERT INTO authme(username, realname, password, regdate, lastlogin) VALUES (" +
                    "'legacyplayer', 'LegacyPlayer', " +
                    "'$SHA$11aa0706173d7272$dbba96681c2ae4e0bfdf226d70fbbc5e4ee3d8071faa613bc533fe8a64817d10', " +
                    "1000, 2000)");
            statement.execute("INSERT INTO authme(username, realname, password, regdate, lastlogin) VALUES (" +
                    "'unsupported', 'Unsupported', 'not-an-authme-sha256-hash', 1000, 2000)");
        }

        AuthDatabase database = new AuthDatabase(temporaryDirectory.resolve("vmpauth.sqlite"));
        database.open();
        try {
            AuthDatabase.AuthMeImportResult first = database.importAuthMeSqlite(sourceFile);
            assertEquals(1, first.imported());
            assertEquals(0, first.skipped());
            assertEquals(1, first.unsupported());

            UUID expectedUuid = UUID.nameUUIDFromBytes(
                    "OfflinePlayer:LegacyPlayer".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            AuthDatabase.Account imported = database.find(expectedUuid);
            assertNotNull(imported);
            assertEquals("LegacyPlayer", imported.username());
            assertTrue(imported.passwordHash().startsWith("authme-sha256$"));
            assertEquals(1000L, imported.registeredAt());
            assertEquals(2000L, imported.lastLoginAt());

            AuthDatabase.AuthMeImportResult second = database.importAuthMeSqlite(sourceFile);
            assertEquals(0, second.imported());
            assertEquals(1, second.skipped());
            assertEquals(1, second.unsupported());
        } finally {
            database.close();
        }
    }

    @Test
    void duplicateUsernameCannotBeRegisteredUnderAnotherUuid() throws Exception {
        AuthDatabase database = new AuthDatabase(temporaryDirectory.resolve("duplicate.sqlite"));
        database.open();
        try {
            String firstInvite = AuthDatabase.hashInviteCode("first-invite-code-123456789");
            String secondInvite = AuthDatabase.hashInviteCode("second-invite-code-123456789");
            assertTrue(database.createInvite("TestPlayer", firstInvite, System.currentTimeMillis() + 60_000));
            assertTrue(database.createAccountWithInvite(
                    UUID.randomUUID(), "TestPlayer", "argon2id-placeholder", firstInvite));

            assertTrue(database.createInvite("TESTPLAYER", secondInvite, System.currentTimeMillis() + 60_000));
            assertThrows(Exception.class, () -> database.createAccountWithInvite(
                    UUID.randomUUID(), "TESTPLAYER", "argon2id-placeholder", secondInvite));
        } finally {
            database.close();
        }
    }
}
