package com.vmp.auth.auth;

import com.vmp.auth.VMPAuthPlugin;
import com.vmp.auth.backup.LocalBackupManager;
import com.vmp.auth.security.PasswordHasher;
import com.vmp.auth.storage.AuthDatabase;
import com.vmp.auth.ui.AuthUi;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.sql.SQLException;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Authentication state is in memory only. Every new connection gets a unique
 * session token and must authenticate again; callbacks from old connections
 * cannot authenticate a later reconnect.
 */
public final class AuthManager {
    private enum InputStep {
        REGISTER_INVITE,
        REGISTER_PASSWORD,
        REGISTER_CONFIRM,
        LOGIN_PASSWORD,
        CHANGE_OLD_PASSWORD,
        CHANGE_NEW_PASSWORD,
        CHANGE_CONFIRM,
        RESET_CODE,
        RESET_NEW_PASSWORD,
        RESET_CONFIRM
    }

    private static final class PendingInput {
        private final InputStep step;
        private final char[] firstPassword;
        private final String username;
        private final String oneTimeCodeHash;
        private final UUID sessionToken;

        private PendingInput(InputStep step, char[] firstPassword, String username, String oneTimeCodeHash, UUID sessionToken) {
            this.step = step;
            this.firstPassword = firstPassword;
            this.username = username;
            this.oneTimeCodeHash = oneTimeCodeHash;
            this.sessionToken = sessionToken;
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
    private final ConcurrentHashMap<UUID, UUID> sessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, UUID> authGuardTokens = new ConcurrentHashMap<>();
    private final java.util.Set<UUID> authenticated = ConcurrentHashMap.newKeySet();
    private final Object[] accountLocks = new Object[64];

    public AuthManager(VMPAuthPlugin plugin, AuthDatabase database, LocalBackupManager backups, AuthUi ui) {
        this.plugin = plugin;
        this.database = database;
        this.backups = backups;
        this.ui = ui;
        Arrays.setAll(accountLocks, ignored -> new Object());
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
        UUID sessionToken = UUID.randomUUID();
        sessions.put(uuid, sessionToken);
        ui.clearLawsSession(uuid);
        authenticated.remove(uuid);
        clearPending(uuid);

        scheduleAuthenticationGuards(uuid, sessionToken);
        openMainMenu(player);
    }

    private void scheduleAuthenticationGuards(UUID uuid, UUID sessionToken) {
        UUID guardToken = UUID.randomUUID();
        authGuardTokens.put(uuid, guardToken);

        long timeoutSeconds = Math.max(15L,
                Math.min(600L, plugin.getConfig().getLong("login.timeout-seconds", 120L)));
        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            Player current = Bukkit.getPlayer(uuid);
            if (current != null && current.isOnline()
                    && isCurrentSession(uuid, sessionToken)
                    && guardToken.equals(authGuardTokens.get(uuid)) && !canPlay(uuid)) {
                current.kickPlayer("انتهت مهلة تسجيل الدخول. ادخل مرة أخرى وحاول تسجيل الدخول.");
            }
        }, timeoutSeconds * 20L);

        long reminderSeconds = Math.max(5L,
                Math.min(60L, plugin.getConfig().getLong("login.reminder-interval-seconds", 20L)));
        final org.bukkit.scheduler.BukkitTask[] reminderTask = new org.bukkit.scheduler.BukkitTask[1];
        reminderTask[0] = Bukkit.getScheduler().runTaskTimer(plugin, () -> {
            Player current = Bukkit.getPlayer(uuid);
            if (current == null || !current.isOnline()
                    || !isCurrentSession(uuid, sessionToken)
                    || !guardToken.equals(authGuardTokens.get(uuid)) || canPlay(uuid)) {
                reminderTask[0].cancel();
                return;
            }
            current.sendMessage("§eVMPAuth §8» §fسجّل الدخول من القائمة باستخدام §b/vmpauth§f.");
        }, reminderSeconds * 20L, reminderSeconds * 20L);
    }

    public void openMainMenu(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null || canPlay(uuid)) {
            return;
        }
        clearPending(uuid);
        ui.clearLawsSession(uuid);
        submitWork(uuid, sessionToken, () -> {
            final boolean registered;
            try {
                registered = database.find(uuid) != null;
            } catch (SQLException exception) {
                plugin.getLogger().severe("Could not read local account data. Login is blocked for safety.");
                plugin.getLogger().severe(exception.getMessage());
                kickForStorageFailure(uuid, sessionToken);
                return;
            }
            Bukkit.getScheduler().runTask(plugin, () -> {
                Player current = Bukkit.getPlayer(uuid);
                if (current != null && current.isOnline()
                        && isCurrentSession(uuid, sessionToken) && !canPlay(uuid)) {
                    ui.openMain(current, registered);
                }
            });
        });
    }

    public void selectMainAction(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null || canPlay(uuid)) {
            return;
        }
        submitWork(uuid, sessionToken, () -> {
            final boolean registered;
            try {
                registered = database.find(uuid) != null;
            } catch (SQLException exception) {
                plugin.getLogger().severe("Could not read account state from the authentication menu.");
                kickForStorageFailure(uuid, sessionToken);
                return;
            }
            Bukkit.getScheduler().runTask(plugin, () -> {
                Player current = Bukkit.getPlayer(uuid);
                if (current == null || !current.isOnline()
                        || !isCurrentSession(uuid, sessionToken) || canPlay(uuid)) {
                    return;
                }
                if (registered) {
                    beginLogin(current);
                } else {
                    beginRegister(current);
                }
            });
        });
    }

    public UUID sessionToken(UUID uuid) {
        return sessions.get(uuid);
    }

    public boolean isCurrentSession(UUID uuid, UUID sessionToken) {
        return sessionToken != null && sessionToken.equals(sessions.get(uuid));
    }

    public boolean canPlay(UUID uuid) {
        return authenticated.contains(uuid);
    }

    public boolean hasPendingInput(UUID uuid) {
        return pending.containsKey(uuid);
    }

    public void beginRegister(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null) {
            return;
        }
        setPending(uuid, new PendingInput(InputStep.REGISTER_INVITE, null, player.getName(), null, sessionToken));
        ui.promptChat(player, "اكتب كود دعوة التسجيل المخصص لاسمك. الكود يُستخدم مرة واحدة.");
    }

    public void beginLogin(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null) {
            return;
        }
        setPending(uuid, new PendingInput(InputStep.LOGIN_PASSWORD, null, player.getName(), null, sessionToken));
        ui.promptChat(player, "اكتب كلمة مرور حسابك في الشات. رسالتك هتتمنع من الظهور للآخرين.");
    }

    public void beginChangePassword(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null || !canPlay(uuid)) {
            player.sendMessage("§cلازم تكون مسجل الدخول لتغيير كلمة المرور.");
            return;
        }
        clearPending(uuid);
        setPending(uuid, new PendingInput(InputStep.CHANGE_OLD_PASSWORD, null,
                player.getName(), null, sessionToken));
        ui.promptChat(player, "اكتب كلمة المرور الحالية لتأكيد هويتك.");
    }

    public void beginPasswordRecovery(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null) {
            return;
        }
        if (canPlay(uuid)) {
            player.sendMessage("§eأنت مسجل الدخول بالفعل. استخدم §b/vmpauth password §eلتغيير كلمة المرور.");
            return;
        }
        clearPending(uuid);
        setPending(uuid, new PendingInput(InputStep.RESET_CODE, null,
                player.getName(), null, sessionToken));
        ui.promptChat(player, "اكتب كود استعادة الحساب الذي أرسلته لك الإدارة.");
    }

    public void logout(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = sessions.get(uuid);
        if (sessionToken == null || !authenticated.remove(uuid)) {
            player.sendMessage("§cأنت مش مسجل الدخول حاليًا.");
            return;
        }
        clearPending(uuid);
        ui.clearLawsSession(uuid);
        scheduleAuthenticationGuards(uuid, sessionToken);
        player.sendMessage("§eتم تسجيل خروجك. لازم تسجل الدخول تاني قبل اللعب.");
        openMainMenu(player);
    }

    /**
     * Called after the Paper chat event is cancelled. VMPAuth never broadcasts or logs this input.
     */
    public void consumeDialogInput(UUID uuid, UUID sessionToken, String input) {
        if (!isCurrentSession(uuid, sessionToken) || !pending.containsKey(uuid)) {
            return;
        }
        consumeChatInput(uuid, input);
    }

    public boolean consumeChatInput(UUID uuid, String input) {
        PendingInput current = pending.remove(uuid);
        if (current == null) {
            return false;
        }
        if (!isCurrentSession(uuid, current.sessionToken)) {
            current.clear();
            return true;
        }
        if (input.length() > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
            current.clear();
            tell(uuid, current.sessionToken, "الحد الأقصى لطول كلمة المرور 64 حرفًا.");
            reopen(uuid, current.sessionToken);
            return true;
        }

        switch (current.step) {
            case REGISTER_INVITE -> {
                if (input.length() < 20 || input.length() > 64 || !input.matches("[A-Za-z0-9_-]+")) {
                    tell(uuid, current.sessionToken, "كود الدعوة غير صالح.");
                    reopen(uuid, current.sessionToken);
                    return true;
                }
                String oneTimeCodeHash = AuthDatabase.hashInviteCode(input);
                setPending(uuid, new PendingInput(InputStep.REGISTER_PASSWORD, null,
                        current.username, oneTimeCodeHash, current.sessionToken));
                tell(uuid, current.sessionToken, "اكتب كلمة مرور جديدة من 12 إلى 64 حرفًا.");
            }
            case REGISTER_PASSWORD -> {
                char[] first = input.toCharArray();
                if (!validPassword(first)) {
                    Arrays.fill(first, '\0');
                    tell(uuid, current.sessionToken, "كلمة المرور لازم تكون من 12 إلى 64 حرف.");
                    reopen(uuid, current.sessionToken);
                    return true;
                }
                setPending(uuid, new PendingInput(InputStep.REGISTER_CONFIRM, first,
                        current.username, current.oneTimeCodeHash, current.sessionToken));
                tell(uuid, current.sessionToken, "أكد كلمة المرور الجديدة بكتابتها مرة تانية في الشات.");
            }
            case REGISTER_CONFIRM -> {
                char[] confirm = input.toCharArray();
                boolean matches = constantTimeEquals(current.firstPassword, confirm);
                Arrays.fill(confirm, '\0');
                if (!matches) {
                    current.clear();
                    tell(uuid, current.sessionToken, "كلمتا المرور مش متطابقتين. ابدأ التسجيل من جديد.");
                    reopen(uuid, current.sessionToken);
                    return true;
                }
                current.clear();
                completeRegistration(uuid, input, current.username, current.oneTimeCodeHash, current.sessionToken);
            }
            case LOGIN_PASSWORD -> completeLogin(uuid, input, current.username, current.sessionToken);
            case CHANGE_OLD_PASSWORD -> verifyCurrentPasswordForChange(
                    uuid, input.toCharArray(), current.username, current.sessionToken);
            case CHANGE_NEW_PASSWORD -> {
                char[] newPassword = input.toCharArray();
                if (!validPassword(newPassword)) {
                    Arrays.fill(newPassword, '\0');
                    tell(uuid, current.sessionToken, "كلمة المرور الجديدة ضعيفة أو لا تطابق شروط VMP.");
                    beginChangePasswordForSession(uuid, current.username, current.sessionToken);
                    return true;
                }
                setPending(uuid, new PendingInput(InputStep.CHANGE_CONFIRM, newPassword,
                        current.username, null, current.sessionToken));
                tell(uuid, current.sessionToken, "أكد كلمة المرور الجديدة بكتابتها مرة ثانية.");
            }
            case CHANGE_CONFIRM -> {
                char[] confirmation = input.toCharArray();
                boolean matches = constantTimeEquals(current.firstPassword, confirmation);
                Arrays.fill(confirmation, '\0');
                current.clear();
                if (!matches) {
                    tell(uuid, current.sessionToken, "كلمتا المرور غير متطابقتين. ابدأ تغيير كلمة المرور من جديد.");
                    beginChangePasswordForSession(uuid, current.username, current.sessionToken);
                    return true;
                }
                completePasswordChange(uuid, input.toCharArray(), current.username, current.sessionToken);
            }
            case RESET_CODE -> {
                if (input.length() < 20 || input.length() > 64 || !input.matches("[A-Za-z0-9_-]+")) {
                    tell(uuid, current.sessionToken, "كود الاستعادة غير صالح.");
                    reopen(uuid, current.sessionToken);
                    return true;
                }
                String resetCodeHash = AuthDatabase.hashInviteCode(input);
                setPending(uuid, new PendingInput(InputStep.RESET_NEW_PASSWORD,
                        null, current.username, resetCodeHash, current.sessionToken));
                tell(uuid, current.sessionToken, "اكتب كلمة مرور جديدة من 12 إلى 64 حرفًا.");
            }
            case RESET_NEW_PASSWORD -> {
                char[] newPassword = input.toCharArray();
                if (!validPassword(newPassword)) {
                    Arrays.fill(newPassword, '\0');
                    tell(uuid, current.sessionToken, "كلمة المرور الجديدة ضعيفة أو لا تطابق شروط VMP.");
                    setPending(uuid, new PendingInput(InputStep.RESET_NEW_PASSWORD,
                            null, current.username, current.oneTimeCodeHash, current.sessionToken));
                    return true;
                }
                setPending(uuid, new PendingInput(InputStep.RESET_CONFIRM,
                        newPassword, current.username, current.oneTimeCodeHash, current.sessionToken));
                tell(uuid, current.sessionToken, "أكد كلمة المرور الجديدة بكتابتها مرة ثانية.");
            }
            case RESET_CONFIRM -> {
                char[] confirmation = input.toCharArray();
                boolean matches = constantTimeEquals(current.firstPassword, confirmation);
                Arrays.fill(confirmation, '\0');
                current.clear();
                if (!matches) {
                    tell(uuid, current.sessionToken, "كلمتا المرور غير متطابقتين. اكتب كلمة المرور الجديدة مرة أخرى.");
                    setPending(uuid, new PendingInput(InputStep.RESET_NEW_PASSWORD,
                            null, current.username, current.oneTimeCodeHash, current.sessionToken));
                    return true;
                }
                completePasswordReset(uuid, input.toCharArray(), current.username,
                        current.oneTimeCodeHash, current.sessionToken);
            }
        }
        current.clear();
        return true;
    }

    public void submitBedrockRegistration(UUID uuid, UUID sessionToken, String username,
                                          String inviteCode, String password, String confirmation) {
        if (!isCurrentSession(uuid, sessionToken)) {
            return;
        }
        int maximum = plugin.getConfig().getInt("passwords.maximum-length", 64);
        if (password.length() > maximum || confirmation.length() > maximum) {
            tell(uuid, sessionToken, "الحد الأقصى لطول كلمة المرور 64 حرفًا.");
            reopen(uuid, sessionToken);
            return;
        }

        if (inviteCode == null || inviteCode.length() < 20 || inviteCode.length() > 64
                || !inviteCode.matches("[A-Za-z0-9_-]+")) {
            tell(uuid, sessionToken, "كود الدعوة غير صالح.");
            reopen(uuid, sessionToken);
            return;
        }
        char[] first = password.toCharArray();
        char[] second = confirmation.toCharArray();
        boolean matches = constantTimeEquals(first, second);
        Arrays.fill(second, '\0');
        if (!validPassword(first) || !matches) {
            Arrays.fill(first, '\0');
            tell(uuid, sessionToken, "تعذر التسجيل. راجع طول كلمة المرور والتأكيد وحاول مرة أخرى.");
            reopen(uuid, sessionToken);
            return;
        }
        completeRegistration(uuid, first, username, AuthDatabase.hashInviteCode(inviteCode), sessionToken);
    }

    public void submitBedrockLogin(UUID uuid, UUID sessionToken, String username, String password) {
        if (!isCurrentSession(uuid, sessionToken)) {
            return;
        }
        completeLogin(uuid, password, username, sessionToken);
    }

    private void beginChangePasswordForSession(UUID uuid, String username, UUID sessionToken) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline() && canPlay(uuid)
                    && isCurrentSession(uuid, sessionToken)) {
                setPending(uuid, new PendingInput(InputStep.CHANGE_OLD_PASSWORD,
                        null, username, null, sessionToken));
                ui.promptChat(player, "اكتب كلمة المرور الحالية لتأكيد هويتك.");
            }
        });
    }

    private void verifyCurrentPasswordForChange(
            UUID uuid, char[] currentPassword, String username, UUID sessionToken) {
        if (!canPlay(uuid) || !submitWork(uuid, sessionToken, () -> {
            String failure = null;
            boolean valid = false;
            try {
                AuthDatabase.Account account = database.find(uuid);
                if (account == null) {
                    failure = "تعذر العثور على حسابك.";
                } else {
                    long now = System.currentTimeMillis();
                    if (account.lockedUntil() > now) {
                        long seconds = Math.max(1, (account.lockedUntil() - now + 999) / 1000);
                        failure = "محاولات كثيرة. جرّب بعد " + seconds + " ثانية.";
                    } else if (PasswordHasher.verify(currentPassword, account.passwordHash())) {
                        valid = true;
                    } else {
                        int attempts = account.lockedUntil() > 0
                                ? 1 : Math.min(Integer.MAX_VALUE, account.failedAttempts() + 1);
                        int maximum = Math.max(1,
                                Math.min(20, plugin.getConfig().getInt("login.max-failed-attempts", 5)));
                        long lockoutSeconds = Math.max(30L,
                                Math.min(3600L, plugin.getConfig().getLong("login.lockout-seconds", 300L)));
                        long lockUntil = attempts >= maximum ? now + lockoutSeconds * 1000L : 0L;
                        database.recordFailedLogin(uuid, attempts, lockUntil);
                        failure = lockUntil > 0
                                ? "محاولات التحقق انتهت. انتظر مدة الحظر قبل المحاولة."
                                : "كلمة المرور الحالية غير صحيحة.";
                    }
                }
            } catch (Exception exception) {
                plugin.getLogger().severe("Password-change verification failed due to a storage error.");
                plugin.getLogger().severe(exception.getMessage());
                failure = "تعذر التحقق من كلمة المرور بسبب مشكلة في قاعدة البيانات.";
            } finally {
                Arrays.fill(currentPassword, '\0');
            }

            if (!isCurrentSession(uuid, sessionToken)) {
                return;
            }
            final boolean verified = valid;
            final String message = failure;
            Bukkit.getScheduler().runTask(plugin, () -> {
                Player player = Bukkit.getPlayer(uuid);
                if (player == null || !player.isOnline() || !canPlay(uuid)
                        || !isCurrentSession(uuid, sessionToken)) {
                    return;
                }
                if (verified) {
                    setPending(uuid, new PendingInput(InputStep.CHANGE_NEW_PASSWORD,
                            null, username, null, sessionToken));
                    ui.promptChat(player, "اكتب كلمة مرور جديدة من 12 إلى 64 حرفًا.");
                } else {
                    player.sendMessage("§c" + (message == null ? "تعذر التحقق من كلمة المرور." : message));
                }
            });
        })) {
            Arrays.fill(currentPassword, '\0');
        }
    }

    private void completePasswordChange(UUID uuid, char[] newPassword,
                                        String username, UUID sessionToken) {
        if (!canPlay(uuid) || !submitWork(uuid, sessionToken, () -> {
            boolean updated = false;
            try {
                int memory = plugin.getConfig().getInt("passwords.argon2id.memory-kib", 19456);
                int iterations = plugin.getConfig().getInt("passwords.argon2id.iterations", 2);
                int parallelism = plugin.getConfig().getInt("passwords.argon2id.parallelism", 1);
                String hash = PasswordHasher.hash(newPassword, memory, iterations, parallelism);
                updated = database.updatePassword(uuid, hash);
            } catch (Exception exception) {
                plugin.getLogger().severe("Could not update account password.");
                plugin.getLogger().severe(exception.getMessage());
            } finally {
                Arrays.fill(newPassword, '\0');
            }

            if (!isCurrentSession(uuid, sessionToken)) {
                return;
            }
            if (updated) {
                requestBackup();
                tell(uuid, sessionToken, "§aتم تغيير كلمة المرور بنجاح.");
            } else {
                tell(uuid, sessionToken, "تعذر تغيير كلمة المرور. حسابك لم يتغير.");
            }
        })) {
            Arrays.fill(newPassword, '\0');
        }
    }

    private void completePasswordReset(UUID uuid, char[] newPassword, String username,
                                       String resetCodeHash, UUID sessionToken) {
        if (!isCurrentSession(uuid, sessionToken)) {
            Arrays.fill(newPassword, '\0');
            return;
        }
        if (!submitWork(uuid, sessionToken, () -> {
            boolean updated = false;
            try {
                int memory = plugin.getConfig().getInt("passwords.argon2id.memory-kib", 19456);
                int iterations = plugin.getConfig().getInt("passwords.argon2id.iterations", 2);
                int parallelism = plugin.getConfig().getInt("passwords.argon2id.parallelism", 1);
                String hash = PasswordHasher.hash(newPassword, memory, iterations, parallelism);
                updated = database.updatePasswordWithResetToken(
                        uuid, username, hash, resetCodeHash);
            } catch (Exception exception) {
                plugin.getLogger().severe("Account password recovery failed because of a storage error.");
                plugin.getLogger().severe(exception.getMessage());
            } finally {
                Arrays.fill(newPassword, '\0');
            }

            if (!isCurrentSession(uuid, sessionToken)) {
                return;
            }
            final boolean success = updated;
            Bukkit.getScheduler().runTask(plugin, () -> {
                Player player = Bukkit.getPlayer(uuid);
                if (player == null || !player.isOnline()
                        || !isCurrentSession(uuid, sessionToken)) {
                    return;
                }
                if (success) {
                    requestBackup();
                    authenticated.remove(uuid);
                    clearPending(uuid);
                    ui.clearLawsSession(uuid);
                    scheduleAuthenticationGuards(uuid, sessionToken);
                    player.sendMessage("§aتم تغيير كلمة المرور بكود الاستعادة. سجّل الدخول بكلمة المرور الجديدة.");
                    openMainMenu(player);
                } else {
                    player.sendMessage("§cكود الاستعادة غير صحيح أو منتهي أو مستخدم، أو الحساب لا يطابقه.");
                    openMainMenu(player);
                }
            });
        })) {
            Arrays.fill(newPassword, '\0');
        }
    }

    private static boolean constantTimeEquals(char[] left, char[] right) {
        int difference = left.length ^ right.length;
        int length = Math.max(left.length, right.length);
        for (int index = 0; index < length; index++) {
            char a = index < left.length ? left[index] : 0;
            char b = index < right.length ? right[index] : 0;
            difference |= a ^ b;
        }
        return difference == 0;
    }

    private boolean validPassword(char[] password) {
        int minimum = plugin.getConfig().getInt("passwords.minimum-length", 12);
        int maximum = plugin.getConfig().getInt("passwords.maximum-length", 64);
        if (password.length < minimum || password.length > maximum || password.length == 0) {
            return false;
        }

        for (String blocked : plugin.getConfig().getStringList("passwords.blocked")) {
            if (blocked != null && equalsIgnoreCase(password, blocked)) {
                return false;
            }
        }

        boolean allSame = true;
        boolean ascending = true;
        boolean descending = true;
        for (int index = 1; index < password.length; index++) {
            char previous = password[index - 1];
            char current = password[index];
            allSame &= current == previous;
            ascending &= current == previous + 1;
            descending &= current == previous - 1;
        }
        return !allSame && !ascending && !descending;
    }

    private static boolean equalsIgnoreCase(char[] password, String candidate) {
        if (candidate.length() != password.length) {
            return false;
        }
        for (int index = 0; index < password.length; index++) {
            if (Character.toLowerCase(password[index])
                    != Character.toLowerCase(candidate.charAt(index))) {
                return false;
            }
        }
        return true;
    }

    private void completeRegistration(UUID uuid, String rawPassword, String username, String oneTimeCodeHash, UUID sessionToken) {
        if (rawPassword.length() > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
            tell(uuid, sessionToken, "الحد الأقصى لطول كلمة المرور 64 حرفًا.");
            reopen(uuid, sessionToken);
            return;
        }
        completeRegistration(uuid, rawPassword.toCharArray(), username, oneTimeCodeHash, sessionToken);
    }

    private void completeRegistration(UUID uuid, char[] password, String username, String oneTimeCodeHash, UUID sessionToken) {
        if (!isCurrentSession(uuid, sessionToken)) {
            Arrays.fill(password, '\0');
            return;
        }
        if (!submitWork(uuid, sessionToken, () -> {
            boolean created = false;
            try {
                if (database.find(uuid) == null) {
                    int memory = plugin.getConfig().getInt("passwords.argon2id.memory-kib", 19456);
                    int iterations = plugin.getConfig().getInt("passwords.argon2id.iterations", 2);
                    int parallelism = plugin.getConfig().getInt("passwords.argon2id.parallelism", 1);
                    String hash = PasswordHasher.hash(password, memory, iterations, parallelism);
                    created = database.createAccountWithInvite(uuid, username, hash, oneTimeCodeHash);
                }
            } catch (Exception exception) {
                plugin.getLogger().severe("Account registration failed because local storage is unavailable.");
                plugin.getLogger().severe(exception.getMessage());
            } finally {
                Arrays.fill(password, '\0');
            }

            if (!isCurrentSession(uuid, sessionToken)) {
                return;
            }
            if (created) {
                requestBackup();
                tell(uuid, sessionToken, "تم إنشاء حسابك. سجّل الدخول بكلمة المرور لتكمل.");
            } else {
                tell(uuid, sessionToken, "كود الدعوة غير صحيح أو منتهي أو مستخدم، أو الحساب موجود بالفعل.");
            }
            reopen(uuid, sessionToken);
        })) {
            Arrays.fill(password, '\0');
        }
    }

    private void completeLogin(UUID uuid, String rawPassword, String username, UUID sessionToken) {
        if (rawPassword.length() > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
            tell(uuid, sessionToken, "كلمة المرور غير صحيحة.");
            reopen(uuid, sessionToken);
            return;
        }
        completeLogin(uuid, rawPassword.toCharArray(), username, sessionToken);
    }

    private void completeLogin(UUID uuid, char[] password, String username, UUID sessionToken) {
        if (!submitWork(uuid, sessionToken, () -> {
            boolean success = false;
            boolean requireLaws = false;
            String resultMessage = null;
            try {
                AuthDatabase.Account account = database.find(uuid);
                if (account == null) {
                    resultMessage = "الحساب غير مسجل أو كلمة المرور غير صحيحة.";
                } else if (password.length > plugin.getConfig().getInt("passwords.maximum-length", 64)) {
                    resultMessage = "كلمة المرور غير صحيحة.";
                } else {
                    long now = System.currentTimeMillis();
                    if (account.lockedUntil() > now) {
                        long seconds = Math.max(1, (account.lockedUntil() - now + 999) / 1000);
                        resultMessage = "محاولات كثيرة. جرّب بعد " + seconds + " ثانية.";
                    } else {
                        boolean authMeLegacy = account.passwordHash().startsWith("authme-sha256$");
                        boolean passwordMatches = authMeLegacy
                                ? PasswordHasher.verifyAuthMeSha256(password,
                                        account.passwordHash().substring("authme-sha256$".length()))
                                : PasswordHasher.verify(password, account.passwordHash());

                        if (!passwordMatches) {
                            int attempts = account.lockedUntil() > 0
                                    ? 1 : Math.min(Integer.MAX_VALUE, account.failedAttempts() + 1);
                            int maximum = Math.max(1,
                                    Math.min(20, plugin.getConfig().getInt("login.max-failed-attempts", 5)));
                            long lockoutSeconds = Math.max(30L,
                                    Math.min(3600L, plugin.getConfig().getLong("login.lockout-seconds", 300L)));
                            long lockUntil = attempts >= maximum
                                    ? now + lockoutSeconds * 1000L
                                    : 0L;
                            database.recordFailedLogin(uuid, attempts, lockUntil);
                            resultMessage = "كلمة المرور غير صحيحة.";
                        } else {
                            if (authMeLegacy) {
                                int memory = plugin.getConfig().getInt("passwords.argon2id.memory-kib", 19456);
                                int iterations = plugin.getConfig().getInt("passwords.argon2id.iterations", 2);
                                int parallelism = plugin.getConfig().getInt("passwords.argon2id.parallelism", 1);
                                String upgradedHash = PasswordHasher.hash(password, memory, iterations, parallelism);
                                if (!database.updatePassword(uuid, upgradedHash)) {
                                    throw new SQLException("Legacy account password hash could not be upgraded.");
                                }
                                requestBackup();
                            }
                            database.recordSuccessfulLogin(uuid, username);
                            requireLaws = account.acceptedLawsVersion()
                                    < plugin.getConfig().getInt("laws.version", 1);
                            success = true;
                        }
                    }
                }
            } catch (Exception exception) {
                plugin.getLogger().severe("Login failed because local account storage could not be used.");
                plugin.getLogger().severe(exception.getMessage());
                resultMessage = "حصل خطأ في قاعدة بيانات الدخول. تم منع الدخول لحماية حسابك.";
            } finally {
                Arrays.fill(password, '\0');
            }

            if (!isCurrentSession(uuid, sessionToken)) {
                return;
            }
            if (!success) {
                tell(uuid, sessionToken,
                        resultMessage == null ? "تعذر تسجيل الدخول." : resultMessage);
                reopen(uuid, sessionToken);
                return;
            }

            if (requireLaws) {
                openLaws(uuid, sessionToken);
            } else {
                markAuthenticated(uuid, sessionToken);
            }
        })) {
            Arrays.fill(password, '\0');
        }
    }

    public void acceptLaws(UUID uuid, UUID sessionToken) {
        if (!isCurrentSession(uuid, sessionToken)) {
            return;
        }
        if (!submitWork(uuid, sessionToken, () -> {
            if (!isCurrentSession(uuid, sessionToken)) {
                return;
            }
            try {
                database.acceptLaws(uuid, plugin.getConfig().getInt("laws.version", 1));
                requestBackup();
                markAuthenticated(uuid, sessionToken);
            } catch (SQLException exception) {
                plugin.getLogger().severe("Could not save laws acceptance. Player remains locked.");
                tell(uuid, sessionToken, "تعذر حفظ موافقتك. لم يتم فتح اللعب.");
            }
        })) {
            tell(uuid, sessionToken, "نظام الدخول مشغول. حاول مرة أخرى بعد لحظات.");
        }
    }

    public void rejectLaws(UUID uuid, UUID sessionToken) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && isCurrentSession(uuid, sessionToken)) {
                player.kickPlayer("لم توافق على قوانين VMP.");
            }
        });
    }

    public void openLaws(UUID uuid, UUID sessionToken) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline() && isCurrentSession(uuid, sessionToken)) {
                ui.openLaws(player);
            }
        });
    }

    private void markAuthenticated(UUID uuid, UUID sessionToken) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline() && isCurrentSession(uuid, sessionToken)) {
                authenticated.add(uuid);
                authGuardTokens.remove(uuid);
                clearPending(uuid);
                ui.clearLawsSession(uuid);
                player.sendMessage("§aتم تسجيل الدخول والموافقة على القوانين. أهلاً بك في VMP!");
            }
        });
    }

    private void tell(UUID uuid, UUID sessionToken, String message) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && player.isOnline() && isCurrentSession(uuid, sessionToken)) {
                player.sendMessage("§c" + message);
            }
        });
    }

    private void reopen(UUID uuid, UUID sessionToken) {
        if (!submitWork(uuid, sessionToken, () -> {
            final boolean registered;
            try {
                registered = database.find(uuid) != null;
            } catch (SQLException exception) {
                kickForStorageFailure(uuid, sessionToken);
                return;
            }
            Bukkit.getScheduler().runTask(plugin, () -> {
                Player player = Bukkit.getPlayer(uuid);
                if (player != null && player.isOnline() && isCurrentSession(uuid, sessionToken)
                        && !canPlay(uuid)) {
                    ui.openMain(player, registered);
                }
            });
        })) {
            tell(uuid, sessionToken, "نظام الدخول مشغول حاليًا. حاول مرة أخرى بعد لحظات.");
        }
    }

    private void kickForStorageFailure(UUID uuid, UUID sessionToken) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            Player player = Bukkit.getPlayer(uuid);
            if (player != null && isCurrentSession(uuid, sessionToken)) {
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

    private boolean submitWork(UUID uuid, UUID sessionToken, Runnable task) {
        if (!isCurrentSession(uuid, sessionToken)) {
            return false;
        }
        try {
            workers.execute(() -> {
                Object accountLock = accountLocks[Math.floorMod(uuid.hashCode(), accountLocks.length)];
                synchronized (accountLock) {
                    if (isCurrentSession(uuid, sessionToken)) {
                        task.run();
                    }
                }
            });
            return true;
        } catch (RejectedExecutionException exception) {
            plugin.getLogger().warning("VMPAuth worker queue is full; request safely rejected.");
            tell(uuid, sessionToken, "نظام الدخول مشغول حاليًا. حاول مرة أخرى بعد لحظات.");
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
        ui.clearLawsSession(uuid);
        sessions.remove(uuid);
        authenticated.remove(uuid);
        authGuardTokens.remove(uuid);
        clearPending(uuid);
    }

    public boolean shutdown() {
        pending.values().forEach(PendingInput::clear);
        pending.clear();
        sessions.clear();
        authGuardTokens.clear();
        authenticated.clear();
        workers.shutdown();
        try {
            if (workers.awaitTermination(20, TimeUnit.SECONDS)) {
                return true;
            }
            plugin.getLogger().severe("VMPAuth workers did not stop within 20 seconds; requesting interruption.");
            workers.shutdownNow();
            return workers.awaitTermination(10, TimeUnit.SECONDS);
        } catch (InterruptedException exception) {
            workers.shutdownNow();
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
