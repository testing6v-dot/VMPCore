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
