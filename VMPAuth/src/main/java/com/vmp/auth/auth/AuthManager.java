package com.vmp.auth.auth;

import com.vmp.auth.VMPAuthPlugin;
import com.vmp.auth.backup.LocalBackupManager;
import com.vmp.auth.security.PasswordHasher;
import com.vmp.auth.storage.AuthDatabase;
import com.vmp.auth.ui.AuthUi;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Authentication state is in memory only. Every new connection must authenticate again.
 */
public final class AuthManager {
    private enum InputStep {
        REGISTER_PASSWORD,
        REGISTER_CONFIRM,
        LOGIN_PASSWORD
    }

    private static final class PendingInput {
        private final InputStep step;
        private final char[] firstPassword;
        private final String username;

        private PendingInput(InputStep step, char[] firstPassword, String username) {
            this.step = step;
            this.firstPassword = firstPassword;
            this.username = username;
        }

        private void clear() {
            if (firstPassword != null) {
                Arrays.fill(firstPassword, '\0');
            }
        }
    }

    private final VMPAuthPlugin plugin;
    private final AuthDatabase database;
    private final LocalBackupManager backups;
    private final AuthUi ui;
    private final ThreadPoolExecutor workers;
    private final ConcurrentHashMap<UUID, PendingInput> pending = new ConcurrentHashMap<>();
    private final java.util.Set<UUID> authenticated = ConcurrentHashMap.newKeySet();
    private final Object[] accountLocks = new Object[64];

    public AuthManager(VMPAuthPlugin plugin, AuthDatabase database, LocalBackupManager backups, AuthUi ui) {
        this.plugin = plugin;
        this.database = database;
        Arrays.setAll(accountLocks, ignored -> new Object());
        this.backups = backups;
        this.ui = ui;
        this.workers = new ThreadPoolExecutor(
                2, 2, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(32),
                runnable -> {
                    Thread thread = new Thread(runnable, "VMPAuth-Worker");
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.AbortPolicy()
        );
    }

    public void onJoin(Player player) {
        UUID uuid = player.getUniqueId();
        authenticated.remove(uuid);
        clearPending(uuid);
        if (!submitWork(uuid, () -> {
            boolean registered;
            try {
                registered = database.find(uuid) != null;
            } catch (SQLException exception) {
                plugin.getLogger().severe("Could not read local account data. Login is blocked for safety.");
                plugin.getLogger().severe(exception.getMessage());
                kickForStorageFailure(uuid);
                return;
            }
            Bukkit.getScheduler().runTask(plugin, () -> {
                Player current = Bukkit.getPlayer(uuid);
                if (current != null && current.isOnline()) {
                    ui.openMain(current, registered);
                }
            });
        })) {
            kickForStorageFailure(uuid);
        }
    }

    public boolean canPlay(UUID uuid) {
        return authenticated.contains(uuid);
    }

    public boolean hasPendingInput(UUID uuid) {
        return pending.containsKey(uuid);
    }

    public void beginRegister(Player player) {
        setPending(player.getUniqueId(), new PendingInput(InputStep.REGISTER_PASSWORD, null, player.getName()));
        ui.promptChat(player, "اكتب كلمة مرور جديدة في الشات. رسالتك هتتمنع من الظهور للآخرين.");
    }

    public void beginLogin(Player player) {
        setPending(player.getUniqueId(), new PendingInput(InputStep.LOGIN_PASSWORD, null, player.getName()));
        ui.promptChat(player, "اكتب كلمة مرور حسابك في الشات. رسالتك هتتمنع من الظهور للآخرين.");
    }

    /**
     * Called from Paper's asynchronous chat event after the listener cancels the message.
     */
    public boolean consumeChatInput(UUID uuid, String input) {
        PendingInput current = pending.remove(uuid);
        if (current == null) {
            return false;
        }
        if (input.length() > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
            current.clear();
            tell(uuid, "الحد الأقصى لطول كلمة المرور 64 حرفًا.");
            reopen(uuid);
            return true;
        }

        switch (current.step) {
            case REGISTER_PASSWORD -> {
                char[] first = input.toCharArray();
                if (!validPassword(first)) {
                    Arrays.fill(first, '\0');
                    promptAgain(uuid, false, "كلمة المرور لازم تكون من 12 إلى 64 حرف.");
                    return true;
                }
                setPending(uuid, new PendingInput(InputStep.REGISTER_CONFIRM, first, current.username));
                tell(uuid, "أكد كلمة المرور الجديدة بكتابتها مرة تانية في الشات.");
            }
            case REGISTER_CONFIRM -> {
                char[] confirm = input.toCharArray();
                boolean matches = MessageDigest.isEqual(
                        new String(current.firstPassword).getBytes(StandardCharsets.UTF_8),
                        new String(confirm).getBytes(StandardCharsets.UTF_8));
                if (!matches) {
                    current.clear();
                    Arrays.fill(confirm, '\0');
                    promptAgain(uuid, false, "كلمتا المرور مش متطابقتين. ابدأ التسجيل من جديد.");
                    return true;
                }
                current.clear();
                Arrays.fill(confirm, '\0');
                completeRegistration(uuid, input, current.username);
            }
            case LOGIN_PASSWORD -> completeLogin(uuid, input, current.username);
        }
        current.clear();
        return true;
    }

    public void submitBedrockRegistration(UUID uuid, String username, String password, String confirmation) {
        int maximum = plugin.getConfig().getInt("passwords.maximum-length", 64);
        if (password.length() > maximum || confirmation.length() > maximum) {
            tell(uuid, "الحد الأقصى لطول كلمة المرور 64 حرفًا.");
            reopen(uuid);
            return;
        }
        char[] first = password.toCharArray();
        char[] second = confirmation.toCharArray();
        boolean matches = MessageDigest.isEqual(
                new String(first).getBytes(StandardCharsets.UTF_8),
                new String(second).getBytes(StandardCharsets.UTF_8));
        Arrays.fill(second, '\0');
        if (!validPassword(first) || !matches) {
            Arrays.fill(first, '\0');
            tell(uuid, "تعذر التسجيل. راجع طول كلمة المرور والتأكيد وحاول مرة أخرى.");
            reopen(uuid);
            return;
        }
        completeRegistration(uuid, first, username);
    }

    public void submitBedrockLogin(UUID uuid, String username, String password) {
        completeLogin(uuid, password, username);
    }

    private boolean validPassword(char[] password) {
        int minimum = plugin.getConfig().getInt("passwords.minimum-length", 10);
        int maximum = plugin.getConfig().getInt("passwords.maximum-length", 64);
        return password.length >= minimum && password.length <= maximum;
    }

    private void completeRegistration(UUID uuid, String rawPassword, String username) {
        completeRegistration(uuid, rawPassword.toCharArray(), username);
    }

    private void completeRegistration(UUID uuid, char[] password, String username) {
        if (!submitWork(uuid, () -> {
            boolean created = false;
            try {
                if (database.find(uuid) == null) {
                    int memory = plugin.getConfig().getInt("passwords.argon2id.memory-kib", 19456);
                    int iterations = plugin.getConfig().getInt("passwords.argon2id.iterations", 2);
                    int parallelism = plugin.getConfig().getInt("passwords.argon2id.parallelism", 1);
                    String hash = PasswordHasher.hash(password, memory, iterations, parallelism);
                    created = database.createAccount(uuid, username, hash);
                }
            } catch (Exception exception) {
                plugin.getLogger().severe("Account registration failed because local storage is unavailable.");
                plugin.getLogger().severe(exception.getMessage());
            } finally {
                Arrays.fill(password, '\0');
            }

            if (created) {
                requestBackup();
                tell(uuid, "تم إنشاء حسابك. سجّل الدخول بكلمة المرور لتكمل.");
                reopen(uuid);
            } else {
                tell(uuid, "الحساب موجود بالفعل أو تعذر إنشاءه. جرّب تسجيل الدخول أو تواصل مع الإدارة.");
                reopen(uuid);
            }
        })) {
            Arrays.fill(password, '\0');
        }
    }

    private void completeLogin(UUID uuid, String rawPassword, String username) {
        if (rawPassword.length() > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
            tell(uuid, "كلمة المرور غير صحيحة.");
            reopen(uuid);
            return;
        }
        completeLogin(uuid, rawPassword.toCharArray(), username);
    }

    private void completeLogin(UUID uuid, char[] password, String username) {
        if (!submitWork(uuid, () -> {
            boolean success = false;
            boolean registered = false;
            String resultMessage = null;
            boolean requireLaws = false;
            try {
                AuthDatabase.Account account = database.find(uuid);
                registered = account != null;
                if (account == null) {
                    resultMessage = "الحساب غير مسجل. افتح القائمة واختار إنشاء حساب.";
                } else if (password.length > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
                    resultMessage = "كلمة المرور غير صحيحة.";
                } else {
                    long now = System.currentTimeMillis();
                    if (account.lockedUntil() > now) {
                        long seconds = Math.max(1, (account.lockedUntil() - now + 999) / 1000);
                        resultMessage = "محاولات كثيرة. جرّب بعد " + seconds + " ثانية.";
                    } else if (!PasswordHasher.verify(password, account.passwordHash())) {
                        int attempts = account.failedAttempts() + 1;
                        int maximum = plugin.getConfig().getInt("login.max-failed-attempts", 5);
                        long lockUntil = attempts >= maximum
                                ? now + plugin.getConfig().getLong("login.lockout-seconds", 300) * 1000L
                                : 0L;
                        database.recordFailedLogin(uuid, attempts, lockUntil);
                        resultMessage = "كلمة المرور غير صحيحة.";
                    } else {
                        database.recordSuccessfulLogin(uuid, username);
                        requireLaws = account.acceptedLawsVersion()
                                < plugin.getConfig().getInt("laws.version", 1);
                        success = true;
                    }
                }
            } catch (Exception exception) {
                plugin.getLogger().severe("Login failed because local account storage could not be used.");
                plugin.getLogger().severe(exception.getMessage());
                resultMessage = "حصل خطأ في قاعدة بيانات الدخول. تم منع الدخول لحماية حسابك.";
            } finally {
                Arrays.fill(password, '\0');
            }

            if (!success) {
                String message = resultMessage;
                tell(uuid, message == null ? "تعذر تسجيل الدخول." : message);
                reopen(uuid);
                return;
            }

            if (requireLaws) {
                openLaws(uuid);
            } else {
                markAuthenticated(uuid);
            }
        })) {
            Arrays.fill(password, '\0');
        }
    }

    public void acceptLaws(UUID uuid) {
        if (!submitWork(uuid, () -> {
            try {
                database.acceptLaws(uuid, plugin.getConfig().getInt("laws.version", 1));
                requestBackup();
                markAuthenticated(uuid);
            } catch (SQLException exception) {
                plugin.getLogger().severe("Could not save laws acceptance. Player remains locked.");
                tell(uuid, "تعذر حفظ موافقتك. لم يتم فتح اللعب.");
            }
        })) {
            tell(uuid, "نظام الدخول مشغول. حاول مرة أخرى بعد لحظات.");
        }
    }

    public void rejectLaws(UUID uuid) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null) {
                player.kickPlayer("لم توافق على قوانين VMP.");
            }
        });
    }

    public void openLaws(UUID uuid) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline()) {
                ui.openLaws(player);
            }
        });
    }

    private void markAuthenticated(UUID uuid) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline()) {
                authenticated.add(uuid);
                pending.remove(uuid);
                player.sendMessage("§aتم تسجيل الدخول والموافقة على القوانين. أهلاً بك في VMP!");
            }
        });
    }

    private void tell(UUID uuid, String message) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline()) {
                player.sendMessage("§c" + message);
            }
        });
    }

    private void promptAgain(UUID uuid, boolean registered, String message) {
        tell(uuid, message);
        reopen(uuid);
    }

    private void reopen(UUID uuid) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player == null || !player.isOnline() || canPlay(uuid)) {
                return;
            }
            try {
                boolean registered = database.find(uuid) != null;
                ui.openMain(player, registered);
            } catch (SQLException exception) {
                player.kickPlayer("تعذر الوصول لبيانات حسابك. حاول لاحقًا.");
            }
        });
    }

    private void kickForStorageFailure(UUID uuid) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null) {
                player.kickPlayer("تعذر التحقق من حسابك بسبب مشكلة تخزين. حاول لاحقًا.");
            }
        });
    }

    private void requestBackup() {
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                backups.createBackup(database, plugin.getConfig().getInt("backup.keep-count", 144));
            } catch (Exception exception) {
                plugin.getLogger().severe("VMPAuth local backup failed: " + exception.getMessage());
            }
        });
    }


    private boolean submitWork(UUID uuid, Runnable task) {
        try {
            workers.execute(() -> {
                Object accountLock = accountLocks[Math.floorMod(uuid.hashCode(), accountLocks.length)];
                synchronized (accountLock) {
                    task.run();
                }
            });
            return true;
        } catch (RejectedExecutionException exception) {
            plugin.getLogger().warning("VMPAuth worker queue is full; request safely rejected.");
            tell(uuid, "نظام الدخول مشغول حاليًا. حاول مرة أخرى بعد لحظات.");
            return false;
        }
    }

    private void setPending(UUID uuid, PendingInput next) {
        PendingInput previous = pending.put(uuid, next);
        if (previous != null) {
            previous.clear();
        }
    }

    private void clearPending(UUID uuid) {
        PendingInput old = pending.remove(uuid);
        if (old != null) {
            old.clear();
        }
    }

    public void onQuit(UUID uuid) {
        authenticated.remove(uuid);
        clearPending(uuid);
    }

    public void shutdown() {
        pending.values().forEach(PendingInput::clear);
        pending.clear();
        authenticated.clear();
        workers.shutdown();
        try {
            if (!workers.awaitTermination(3, TimeUnit.SECONDS)) {
                workers.shutdownNow();
            }
        } catch (InterruptedException exception) {
            workers.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
