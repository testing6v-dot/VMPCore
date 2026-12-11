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
import java.security.SecureRandom;
import java.util.Base64;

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

            long intervalMinutes = Math.max(1L,
                    Math.min(10080L, getConfig().getLong("backup.interval-minutes", 10L)));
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
        getServer().getScheduler().cancelTasks(this);

        boolean workersStopped = authManager == null || authManager.shutdown();
        boolean backupIdle = true;
        if (backups != null) {
            try {
                backupIdle = backups.awaitIdle(15000L);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                backupIdle = false;
            }
        }

        if (database != null) {
            if (workersStopped && backupIdle) {
                try {
                    database.close();
                } catch (SQLException exception) {
                    getLogger().severe("Could not close the VMPAuth database cleanly: " + exception.getMessage());
                }
            } else {
                getLogger().severe("VMPAuth could not confirm that all workers/backups stopped. "
                        + "SQLite was left open rather than risking a concurrent close.");
            }
        }

        if (backups != null && backupIdle) {
            backups.close();
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length == 1 && args[0].equalsIgnoreCase("logout")) {
            if (!(sender instanceof Player player)) {
                sender.sendMessage("This command can only be used by a player.");
                return true;
            }
            authManager.logout(player);
            return true;
        }

        if (args.length == 1 && args[0].equalsIgnoreCase("password")) {
            if (!(sender instanceof Player player)) {
                sender.sendMessage("This command can only be used by a player.");
                return true;
            }
            authManager.beginChangePassword(player);
            return true;
        }

        if (args.length == 1 && args[0].equalsIgnoreCase("recover")) {
            if (!(sender instanceof Player player)) {
                sender.sendMessage("This command can only be used by a player.");
                return true;
            }
            authManager.beginPasswordRecovery(player);
            return true;
        }

        if (args.length >= 1 && args[0].equalsIgnoreCase("reset")) {
            if (!(sender instanceof Player player)) {
                sender.sendMessage("§cلأمان كود الاستعادة، استخدم الأمر من داخل اللعبة بعد تسجيل الدخول.");
                return true;
            }
            if (!authManager.canPlay(player.getUniqueId())) {
                sender.sendMessage("§cسجّل الدخول أولًا قبل استخدام أوامر الإدارة.");
                return true;
            }
            if (!player.hasPermission("vmpauth.admin")) {
                sender.sendMessage("§cليس لديك صلاحية لهذا الأمر.");
                return true;
            }
            if (args.length < 2 || args.length > 3) {
                sender.sendMessage("§eالاستخدام: /vmpauth reset <اسم_اللاعب> [مدة_بالساعات]");
                return true;
            }
            String targetName = args[1];
            if (targetName.length() < 1 || targetName.length() > 32
                    || !targetName.matches("[\\p{L}\\p{N}_.-]+")) {
                sender.sendMessage("§cاسم اللاعب غير صالح.");
                return true;
            }
            long hours = 4L;
            if (args.length == 3) {
                try {
                    hours = Long.parseLong(args[2]);
                } catch (NumberFormatException exception) {
                    sender.sendMessage("§cالمدة لازم تكون رقمًا من 1 إلى 72 ساعة.");
                    return true;
                }
            }
            if (hours < 1L || hours > 72L) {
                sender.sendMessage("§cالمدة المسموحة من ساعة واحدة إلى 72 ساعة.");
                return true;
            }
            byte[] random = new byte[24];
            new SecureRandom().nextBytes(random);
            String code = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
            java.util.Arrays.fill(random, (byte) 0);
            String codeHash = AuthDatabase.hashInviteCode(code);
            long expiresAt = System.currentTimeMillis() + hours * 60L * 60L * 1000L;
            long resetHours = hours;
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                try {
                    boolean created = database.createPasswordResetToken(targetName, codeHash, expiresAt);
                    Bukkit.getScheduler().runTask(this, () -> {
                        if (!created) {
                            sender.sendMessage("§cلم يتم العثور على حساب مسجل بهذا الاسم.");
                            return;
                        }
                        sender.sendMessage("§aتم إنشاء كود استعادة للاعب §f" + targetName + "§a.");
                        sender.sendMessage("§eالكود (أرسله للاعب على الخاص فقط): §f" + code);
                        sender.sendMessage("§7صالح لمدة " + resetHours + " ساعة ويُستخدم مرة واحدة.");
                    });
                } catch (SQLException exception) {
                    getLogger().severe("Could not create a password reset token: " + exception.getMessage());
                    Bukkit.getScheduler().runTask(this,
                            () -> sender.sendMessage("§cتعذر إنشاء كود الاستعادة بسبب مشكلة في قاعدة البيانات."));
                }
            });
            return true;
        }

        if (args.length >= 1 && args[0].equalsIgnoreCase("import-authme")) {
            if (sender instanceof Player player) {
                if (!authManager.canPlay(player.getUniqueId())) {
                    sender.sendMessage("§cسجّل الدخول أولًا قبل الاستيراد.");
                    return true;
                }
                if (!player.hasPermission("vmpauth.admin")) {
                    sender.sendMessage("§cليس لديك صلاحية لهذا الأمر.");
                    return true;
                }
            }
            if (args.length > 2) {
                sender.sendMessage("§eالاستخدام: /vmpauth import-authme [اسم_ملف_قاعدة_البيانات]");
                return true;
            }
            if (Bukkit.getPluginManager().isPluginEnabled("AuthMe")
                    || Bukkit.getPluginManager().isPluginEnabled("AuthMeReloaded")) {
                sender.sendMessage("§cأوقف AuthMe وأعد تشغيل السيرفر قبل الاستيراد. لا تشغّل نظامي مصادقة معًا.");
                return true;
            }

            String sourceName = args.length == 2 ? args[1] : "authme.db";
            if (!sourceName.matches("[A-Za-z0-9_.-]{1,64}\\.db")) {
                sender.sendMessage("§cاسم الملف غير صالح. استخدم ملف .db داخل plugins/AuthMe فقط.");
                return true;
            }
            Path authMeFolder = getDataFolder().toPath().toAbsolutePath().normalize()
                    .getParent().resolve("AuthMe").normalize();
            Path authMeDatabase = authMeFolder.resolve(sourceName).normalize();
            if (!authMeDatabase.startsWith(authMeFolder)) {
                sender.sendMessage("§cمسار قاعدة البيانات غير مسموح.");
                return true;
            }

            sender.sendMessage("§eبدأ استيراد حسابات AuthMe. لم يتم تعديل ملف AuthMe الأصلي.");
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                try {
                    AuthDatabase.AuthMeImportResult result = database.importAuthMeSqlite(authMeDatabase);
                    if (result.imported() > 0) {
                        try {
                            backups.createBackup(database, getConfig().getInt("backup.keep-count", 144));
                        } catch (Exception backupException) {
                            getLogger().severe("Post-migration VMPAuth backup failed: "
                                    + backupException.getMessage());
                        }
                    }
                    Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                            "§aانتهى الاستيراد. تم نقل: " + result.imported()
                                    + " | تم تخطي: " + result.skipped()
                                    + " | خوارزميات غير مدعومة: " + result.unsupported()
                                    + ". الحسابات المستوردة ستتحول إلى Argon2id عند أول دخول ناجح."));
                } catch (Exception exception) {
                    getLogger().severe("AuthMe account import failed: " + exception.getMessage());
                    Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                            "§cفشل استيراد AuthMe. لم يتم حذف أو تعديل قاعدة البيانات الأصلية."));
                }
            });
            return true;
        }

        if (args.length >= 1 && args[0].equalsIgnoreCase("invite")) {
            if (!(sender instanceof Player player)) {
                sender.sendMessage("§cلأمان كود الدعوة، استخدم الأمر من داخل اللعبة بعد تسجيل الدخول.");
                return true;
            }
            if (!authManager.canPlay(player.getUniqueId())) {
                sender.sendMessage("§cسجّل الدخول أولًا قبل استخدام أوامر الإدارة.");
                return true;
            }
            if (!player.hasPermission("vmpauth.admin")) {
                sender.sendMessage("§cليس لديك صلاحية لهذا الأمر.");
                return true;
            }
            if (args.length < 2 || args.length > 3) {
                sender.sendMessage("§eالاستخدام: /vmpauth invite <اسم_اللاعب> [مدة_بالساعات]");
                return true;
            }
            String targetName = args[1];
            if (targetName.length() < 1 || targetName.length() > 32
                    || !targetName.matches("[\\p{L}\\p{N}_.-]+")) {
                sender.sendMessage("§cاسم اللاعب غير صالح.");
                return true;
            }
            long hours = 24L;
            if (args.length == 3) {
                try {
                    hours = Long.parseLong(args[2]);
                } catch (NumberFormatException exception) {
                    sender.sendMessage("§cالمدة لازم تكون رقمًا من 1 إلى 168 ساعة.");
                    return true;
                }
            }
            if (hours < 1L || hours > 168L) {
                sender.sendMessage("§cالمدة المسموحة من ساعة واحدة إلى 168 ساعة.");
                return true;
            }
            byte[] random = new byte[24];
            new SecureRandom().nextBytes(random);
            String code = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
            java.util.Arrays.fill(random, (byte) 0);
            String codeHash = AuthDatabase.hashInviteCode(code);
            long expiresAt = System.currentTimeMillis() + hours * 60L * 60L * 1000L;
            long inviteHours = hours;
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                try {
                    if (database.hasUsername(targetName)) {
                        Bukkit.getScheduler().runTask(this,
                                () -> sender.sendMessage("§cاللاعب ده عنده حساب مسجل بالفعل."));
                        return;
                    }
                    database.createInvite(targetName, codeHash, expiresAt);
                    Bukkit.getScheduler().runTask(this, () -> {
                        sender.sendMessage("§aتم إنشاء دعوة تسجيل للاعب §f" + targetName + "§a.");
                        sender.sendMessage("§eالكود (ابعته للاعب على الخاص فقط): §f" + code);
                        sender.sendMessage("§7صالح لمدة " + inviteHours + " ساعة، ويُستخدم مرة واحدة.");
                    });
                } catch (SQLException exception) {
                    getLogger().severe("Could not create a registration invitation: " + exception.getMessage());
                    Bukkit.getScheduler().runTask(this,
                            () -> sender.sendMessage("§cتعذر إنشاء الدعوة بسبب مشكلة في قاعدة البيانات."));
                }
            });
            return true;
        }

        if (args.length >= 2 && args[0].equalsIgnoreCase("backup")
                && args[1].equalsIgnoreCase("now")) {
            if (sender instanceof Player player) {
                if (!authManager.canPlay(player.getUniqueId())) {
                    player.sendMessage("§cسجّل الدخول أولًا قبل استخدام أوامر الإدارة.");
                    return true;
                }
                if (!player.hasPermission("vmpauth.admin")) {
                    player.sendMessage("§cليس لديك صلاحية لهذا الأمر.");
                    return true;
                }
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
            sender.sendMessage("Usage: /vmpauth | /vmpauth password | /vmpauth logout | /vmpauth recover | /vmpauth import-authme [file.db] | /vmpauth invite <player> [hours] | /vmpauth reset <player> [hours] | /vmpauth backup now");
            return true;
        }

        if (authManager.canPlay(player.getUniqueId())) {
            player.sendMessage("§aأنت مسجل الدخول بالفعل.");
            return true;
        }

        authManager.openMainMenu(player);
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
