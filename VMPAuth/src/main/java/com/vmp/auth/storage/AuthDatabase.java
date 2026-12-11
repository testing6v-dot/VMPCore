package com.vmp.auth.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
        connection = DriverManager.getConnection("jdbc:sqlite:" + file);
        try (Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA busy_timeout=5000");
            statement.execute("PRAGMA journal_mode=WAL");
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
        }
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

    public synchronized boolean createAccount(UUID uuid, String username, String passwordHash) throws SQLException {
        requireOpen();
        long now = System.currentTimeMillis();
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO accounts(player_uuid, username, password_hash, registered_at) VALUES(?,?,?,?)")) {
            statement.setString(1, uuid.toString());
            statement.setString(2, username);
            statement.setString(3, passwordHash);
            statement.setLong(4, now);
            return statement.executeUpdate() == 1;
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
        try (Statement statement = connection.createStatement();
             ResultSet ignored = statement.executeQuery("PRAGMA wal_checkpoint(TRUNCATE)")) {
            while (ignored.next()) {
                // Drain the pragma result before copying the main database file.
            }
        }
        Files.copy(file, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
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

    private void requireOpen() throws SQLException {
        if (connection == null || connection.isClosed()) {
            throw new SQLException("VMPAuth database is not open");
        }
    }

    @Override
    public synchronized void close() throws SQLException {
        if (connection != null && !connection.isClosed()) {
            try (Statement statement = connection.createStatement()) {
                statement.execute("PRAGMA wal_checkpoint(TRUNCATE)");
            }
            connection.close();
        }
    }
}
