package com.vmp.auth.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

/**
 * All database access is synchronized so a backup snapshot cannot race a write.
 * This connection is used only by VMPAuth; no other plugin receives it.
 */
public final class AuthDatabase implements AutoCloseable {
    public record Account(
            String uuid,
            String username,
            String passwordHash,
            long registeredAt,
            long lastLoginAt,
            int failedAttempts,
            long lockedUntil,
            int acceptedLawsVersion,
            long acceptedLawsAt
    ) {
    }

    private final Path file;
    private Connection connection;

    public AuthDatabase(Path file) {
        this.file = file.toAbsolutePath().normalize();
    }

    public synchronized void open() throws SQLException, IOException {
        Files.createDirectories(file.getParent());
        restrictPermissions(file.getParent(), true);
        connection = DriverManager.getConnection("jdbc:sqlite:" + file);
        try (Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA busy_timeout=5000");
            statement.execute("PRAGMA journal_mode=WAL");
            statement.execute("PRAGMA synchronous=FULL");
            statement.execute("PRAGMA foreign_keys=ON");
            statement.execute("PRAGMA secure_delete=ON");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS accounts (
                      player_uuid TEXT PRIMARY KEY NOT NULL,
                      username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                      password_hash TEXT NOT NULL,
                      registered_at INTEGER NOT NULL,
                      last_login_at INTEGER NOT NULL DEFAULT 0,
                      failed_attempts INTEGER NOT NULL DEFAULT 0,
                      locked_until INTEGER NOT NULL DEFAULT 0,
                      accepted_laws_version INTEGER NOT NULL DEFAULT 0,
                      accepted_laws_at INTEGER NOT NULL DEFAULT 0
                    )
                    """);
            statement.execute("CREATE INDEX IF NOT EXISTS idx_accounts_username ON accounts(username)");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS registration_invites (
                      username TEXT PRIMARY KEY NOT NULL COLLATE NOCASE,
                      code_hash TEXT NOT NULL UNIQUE,
                      expires_at INTEGER NOT NULL
                    )
                    """);
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS password_reset_tokens (
                      username TEXT PRIMARY KEY NOT NULL COLLATE NOCASE,
                      code_hash TEXT NOT NULL UNIQUE,
                      expires_at INTEGER NOT NULL
                    )
                    """);
        }
        restrictPermissions(file, false);
        restrictSidecarPermissions();
    }

    public synchronized Account find(UUID uuid) throws SQLException {
        requireOpen();
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT player_uuid, username, password_hash, registered_at, last_login_at, " +
                        "failed_attempts, locked_until, accepted_laws_version, accepted_laws_at " +
                        "FROM accounts WHERE player_uuid = ?")) {
            statement.setString(1, uuid.toString());
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? readAccount(result) : null;
            }
        }
    }

    public static String hashInviteCode(String code) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(code.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    public synchronized boolean createInvite(String username, String codeHash, long expiresAt)
            throws SQLException {
        requireOpen();
        try (PreparedStatement cleanup = connection.prepareStatement(
                "DELETE FROM registration_invites WHERE expires_at <= ?")) {
            cleanup.setLong(1, System.currentTimeMillis());
            cleanup.executeUpdate();
        }
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT OR REPLACE INTO registration_invites(username, code_hash, expires_at) VALUES(?,?,?)")) {
            statement.setString(1, username);
            statement.setString(2, codeHash);
            statement.setLong(3, expiresAt);
            return statement.executeUpdate() == 1;
        }
    }

    public synchronized boolean createPasswordResetToken(String username, String codeHash, long expiresAt)
            throws SQLException {
        requireOpen();
        if (!hasUsername(username)) {
            return false;
        }
        try (PreparedStatement cleanup = connection.prepareStatement(
                "DELETE FROM password_reset_tokens WHERE expires_at <= ?")) {
            cleanup.setLong(1, System.currentTimeMillis());
            cleanup.executeUpdate();
        }
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT OR REPLACE INTO password_reset_tokens(username, code_hash, expires_at) VALUES(?,?,?)")) {
            statement.setString(1, username);
            statement.setString(2, codeHash);
            statement.setLong(3, expiresAt);
            return statement.executeUpdate() == 1;
        }
    }

    /**
     * The reset token, account identity, password update and token consumption
     * are verified in one transaction so a reset code cannot be reused.
     */
    public synchronized boolean updatePasswordWithResetToken(
            UUID uuid, String username, String passwordHash, String resetCodeHash) throws SQLException {
        requireOpen();
        boolean previousAutoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            try (PreparedStatement token = connection.prepareStatement(
                    "SELECT 1 FROM password_reset_tokens WHERE username = ? COLLATE NOCASE " +
                            "AND code_hash = ? AND expires_at > ?")) {
                token.setString(1, username);
                token.setString(2, resetCodeHash);
                token.setLong(3, System.currentTimeMillis());
                try (ResultSet result = token.executeQuery()) {
                    if (!result.next()) {
                        connection.rollback();
                        return false;
                    }
                }
            }

            try (PreparedStatement account = connection.prepareStatement(
                    "UPDATE accounts SET password_hash = ?, failed_attempts = 0, locked_until = 0 " +
                            "WHERE player_uuid = ? AND username = ? COLLATE NOCASE")) {
                account.setString(1, passwordHash);
                account.setString(2, uuid.toString());
                account.setString(3, username);
                if (account.executeUpdate() != 1) {
                    connection.rollback();
                    return false;
                }
            }

            try (PreparedStatement consume = connection.prepareStatement(
                    "DELETE FROM password_reset_tokens WHERE username = ? COLLATE NOCASE AND code_hash = ?")) {
                consume.setString(1, username);
                consume.setString(2, resetCodeHash);
                if (consume.executeUpdate() != 1) {
                    connection.rollback();
                    return false;
                }
            }

            connection.commit();
            return true;
        } catch (SQLException exception) {
            connection.rollback();
            throw exception;
        } finally {
            connection.setAutoCommit(previousAutoCommit);
        }
    }

    public synchronized boolean hasUsername(String username) throws SQLException {
        requireOpen();
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT 1 FROM accounts WHERE username = ? COLLATE NOCASE LIMIT 1")) {
            statement.setString(1, username);
            try (ResultSet result = statement.executeQuery()) {
                return result.next();
            }
        }
    }

    /**
     * The invite is checked, the account is inserted and the invite is consumed
     * in one SQLite transaction. A code cannot be reused by concurrent attempts.
     */
    public synchronized boolean createAccountWithInvite(
            UUID uuid, String username, String passwordHash, String inviteCodeHash) throws SQLException {
        requireOpen();
        boolean previousAutoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            try (PreparedStatement invite = connection.prepareStatement(
                    "SELECT 1 FROM registration_invites WHERE username = ? COLLATE NOCASE " +
                            "AND code_hash = ? AND expires_at > ?")) {
                invite.setString(1, username);
                invite.setString(2, inviteCodeHash);
                invite.setLong(3, System.currentTimeMillis());
                try (ResultSet result = invite.executeQuery()) {
                    if (!result.next()) {
                        connection.rollback();
                        return false;
                    }
                }
            }

            long now = System.currentTimeMillis();
            try (PreparedStatement account = connection.prepareStatement(
                    "INSERT INTO accounts(player_uuid, username, password_hash, registered_at) VALUES(?,?,?,?)")) {
                account.setString(1, uuid.toString());
                account.setString(2, username);
                account.setString(3, passwordHash);
                account.setLong(4, now);
                if (account.executeUpdate() != 1) {
                    connection.rollback();
                    return false;
                }
            }

            try (PreparedStatement consume = connection.prepareStatement(
                    "DELETE FROM registration_invites WHERE username = ? COLLATE NOCASE AND code_hash = ?")) {
                consume.setString(1, username);
                consume.setString(2, inviteCodeHash);
                if (consume.executeUpdate() != 1) {
                    connection.rollback();
                    return false;
                }
            }
            connection.commit();
            return true;
        } catch (SQLException exception) {
            connection.rollback();
            throw exception;
        } finally {
            connection.setAutoCommit(previousAutoCommit);
        }
    }

    public synchronized void recordFailedLogin(UUID uuid, int attempts, long lockedUntil) throws SQLException {
        requireOpen();
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE accounts SET failed_attempts = ?, locked_until = ? WHERE player_uuid = ?")) {
            statement.setInt(1, attempts);
            statement.setLong(2, lockedUntil);
            statement.setString(3, uuid.toString());
            statement.executeUpdate();
        }
    }

    public synchronized boolean updatePassword(UUID uuid, String passwordHash) throws SQLException {
        requireOpen();
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE accounts SET password_hash = ?, failed_attempts = 0, locked_until = 0 " +
                        "WHERE player_uuid = ?")) {
            statement.setString(1, passwordHash);
            statement.setString(2, uuid.toString());
            return statement.executeUpdate() == 1;
        }
    }

    public synchronized void recordSuccessfulLogin(UUID uuid, String username) throws SQLException {
        requireOpen();
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE accounts SET username = ?, last_login_at = ?, failed_attempts = 0, locked_until = 0 " +
                        "WHERE player_uuid = ?")) {
            statement.setString(1, username);
            statement.setLong(2, System.currentTimeMillis());
            statement.setString(3, uuid.toString());
            statement.executeUpdate();
        }
    }

    public synchronized void acceptLaws(UUID uuid, int lawsVersion) throws SQLException {
        requireOpen();
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE accounts SET accepted_laws_version = ?, accepted_laws_at = ? WHERE player_uuid = ?")) {
            statement.setInt(1, lawsVersion);
            statement.setLong(2, System.currentTimeMillis());
            statement.setString(3, uuid.toString());
            statement.executeUpdate();
        }
    }

    /**
     * Produces a consistent file snapshot. All VMPAuth queries and writes use this
     * same synchronized object, so no VMPAuth write can occur during checkpoint/copy.
     */
    public synchronized void snapshotTo(Path destination) throws SQLException, IOException {
        requireOpen();
        Files.createDirectories(destination.toAbsolutePath().getParent());
        checkpointAndTruncate();
        restrictSidecarPermissions();
        Files.copy(file, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        restrictPermissions(destination, false);
    }

    public static boolean integrityCheck(Path databaseFile) {
        if (!Files.isRegularFile(databaseFile)) {
            return false;
        }
        try (Connection test = DriverManager.getConnection("jdbc:sqlite:" + databaseFile.toAbsolutePath());
             Statement statement = test.createStatement();
             ResultSet result = statement.executeQuery("PRAGMA integrity_check")) {
            return result.next() && "ok".equalsIgnoreCase(result.getString(1));
        } catch (Exception exception) {
            return false;
        }
    }

    private Account readAccount(ResultSet result) throws SQLException {
        return new Account(
                result.getString("player_uuid"),
                result.getString("username"),
                result.getString("password_hash"),
                result.getLong("registered_at"),
                result.getLong("last_login_at"),
                result.getInt("failed_attempts"),
                result.getLong("locked_until"),
                result.getInt("accepted_laws_version"),
                result.getLong("accepted_laws_at")
        );
    }

    private void checkpointAndTruncate() throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("PRAGMA wal_checkpoint(TRUNCATE)")) {
            if (!result.next()) {
                throw new SQLException("SQLite WAL checkpoint did not return a status row.");
            }
            int busy = result.getInt(1);
            int logFrames = result.getInt(2);
            int checkpointedFrames = result.getInt(3);
            if (busy != 0 || (logFrames >= 0 && checkpointedFrames < logFrames)) {
                throw new SQLException("SQLite WAL checkpoint was incomplete; backup snapshot was refused.");
            }
        }
    }

    private void restrictSidecarPermissions() throws IOException {
        Path wal = Path.of(file.toString() + "-wal");
        Path sharedMemory = Path.of(file.toString() + "-shm");
        if (Files.exists(wal)) {
            restrictPermissions(wal, false);
        }
        if (Files.exists(sharedMemory)) {
            restrictPermissions(sharedMemory, false);
        }
    }

    private static void restrictPermissions(Path path, boolean directory) throws IOException {
        try {
            EnumSet<PosixFilePermission> permissions = directory
                    ? EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.OWNER_EXECUTE)
                    : EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(path, permissions);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystems use their host ACL and account permissions.
        }
    }

    private void requireOpen() throws SQLException {
        if (connection == null || connection.isClosed()) {
            throw new SQLException("VMPAuth database is not open");
        }
    }

    @Override
    public synchronized void close() throws SQLException {
        if (connection != null && !connection.isClosed()) {
            SQLException checkpointFailure = null;
            try {
                checkpointAndTruncate();
            } catch (SQLException exception) {
                checkpointFailure = exception;
            }
            try {
                connection.close();
            } finally {
                connection = null;
            }
            if (checkpointFailure != null) {
                throw checkpointFailure;
            }
        }
    }
}
