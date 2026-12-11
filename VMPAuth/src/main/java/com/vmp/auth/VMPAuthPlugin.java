package com.vmp.auth;

import com.vmp.auth.auth.AuthManager;
import com.vmp.auth.backup.LocalBackupManager;
import com.vmp.auth.listener.AuthListener;
import com.vmp.auth.storage.AuthDatabase;
import com.vmp.auth.ui.AuthUi;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import java.nio.file.Path;
import java.sql.SQLException;

public final class VMPAuthPlugin extends JavaPlugin implements CommandExecutor {
    private AuthDatabase database;
    private LocalBackupManager backups;
    private AuthUi authUi;
    private AuthManager authManager;

    @Override
    public void onEnable() {
        saveDefaultConfig();

        try {
            Path dataFolder = getDataFolder().toPath();
            Path databaseFile = dataFolder.resolve("accounts.sqlite");

            backups = new LocalBackupManager(dataFolder, getLogger());
            backups.prepare(databaseFile);
            backups.recoverIfCorrupt(databaseFile);

            database = new AuthDatabase(databaseFile);
            database.open();

            authUi = new AuthUi(this);
            authManager = new AuthManager(this, database, backups, authUi);
            authUi.setAuthManager(authManager);

            getServer().getPluginManager().registerEvents(
                    new AuthListener(this, authManager, authUi), this);

            if (getCommand("vmpauth") == null) {
                throw new IllegalStateException("vmpauth command is missing from plugin.yml");
            }
            getCommand("vmpauth").setExecutor(this);

            long intervalMinutes = Math.max(1L, getConfig().getLong("backup.interval-minutes", 10L));
            long intervalTicks = intervalMinutes * 60L * 20L;
            getServer().getScheduler().runTaskTimerAsynchronously(this, this::createScheduledBackup,
                    intervalTicks, intervalTicks);
            getServer().getScheduler().runTaskLaterAsynchronously(this, this::createScheduledBackup, 100L);

            getLogger().info("VMPAuth enabled. Local SQLite, Argon2id and encrypted local backups are active.");
            getLogger().info("No remote telemetry or automatic data uploads are configured.");
        } catch (Exception exception) {
            getLogger().severe("VMPAuth could not initialize safely. The plugin will be disabled.");
            getLogger().severe(exception.getMessage());
            getServer().getPluginManager().disablePlugin(this);
        }
    }

    @Override
    public void onDisable() {
        if (authManager != null) {
            authManager.shutdown();
        }
        if (database != null) {
            try {
                database.close();
            } catch (SQLException exception) {
                getLogger().severe("Could not close the VMPAuth database cleanly: " + exception.getMessage());
            }
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length >= 2 && args[0].equalsIgnoreCase("backup")
                && args[1].equalsIgnoreCase("now")) {
            if (sender instanceof Player player && !player.hasPermission("vmpauth.admin")) {
                player.sendMessage("§cليس لديك صلاحية لهذا الأمر.");
                return true;
            }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                try {
                    boolean created = backups.createBackup(database,
                            getConfig().getInt("backup.keep-count", 144));
                    Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(created
                            ? "§aتم إنشاء نسخة احتياطية محلية مشفّرة."
                            : "§eالنسخ الاحتياطي يعمل بالفعل."));
                } catch (Exception exception) {
                    getLogger().severe("Manual VMPAuth backup failed: " + exception.getMessage());
                    Bukkit.getScheduler().runTask(this,
                            () -> sender.sendMessage("§cفشل إنشاء النسخة الاحتياطية. راجع سجل السيرفر."));
                }
            });
            return true;
        }

        if (!(sender instanceof Player player)) {
            sender.sendMessage("Usage: /vmpauth backup now");
            return true;
        }

        if (authManager.canPlay(player.getUniqueId())) {
            player.sendMessage("§aأنت مسجل الدخول بالفعل.");
            return true;
        }

        try {
            boolean registered = database.find(player.getUniqueId()) != null;
            authUi.openMain(player, registered);
        } catch (SQLException exception) {
            player.kickPlayer("تعذر الوصول لبيانات حسابك. حاول لاحقًا.");
            getLogger().severe("Could not open the VMPAuth menu: " + exception.getMessage());
        }
        return true;
    }

    public AuthDatabase getDatabase() {
        return database;
    }

    private void createScheduledBackup() {
        try {
            backups.createBackup(database, getConfig().getInt("backup.keep-count", 144));
        } catch (Exception exception) {
            getLogger().severe("Scheduled VMPAuth backup failed: " + exception.getMessage());
        }
    }
}
