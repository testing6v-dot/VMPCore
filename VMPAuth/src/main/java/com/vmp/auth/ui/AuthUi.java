package com.vmp.auth.ui;

import com.vmp.auth.VMPAuthPlugin;
import com.vmp.auth.auth.AuthManager;
import com.viaversion.viaversion.api.Via;
import com.viaversion.viaversion.api.protocol.version.ProtocolVersion;
import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import net.kyori.adventure.text.event.ClickCallback;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.entity.Player;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;
import org.geysermc.cumulus.form.CustomForm;
import org.geysermc.cumulus.form.ModalForm;
import org.geysermc.floodgate.api.FloodgateApi;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Java players receive an inventory GUI. Bedrock players receive native Floodgate forms.
 */
public final class AuthUi {
    private static final String MAIN_TITLE = "VMP | Secure Access";
    private static final String LAWS_TITLE = "VMP | Laws";

    private final VMPAuthPlugin plugin;
    private final ConcurrentHashMap<UUID, UUID> lawsSessions = new ConcurrentHashMap<>();
    private AuthManager authManager;

    public AuthUi(VMPAuthPlugin plugin) {
        this.plugin = plugin;
    }

    public void setAuthManager(AuthManager authManager) {
        this.authManager = authManager;
    }

    public void clearLawsSession(UUID uuid) {
        lawsSessions.remove(uuid);
    }

    public void openMain(Player player, boolean registered) {
        lawsSessions.remove(player.getUniqueId());
        if (isBedrock(player)) {
            openBedrockMain(player, registered);
            return;
        }

        Inventory inventory = Bukkit.createInventory(null, 45, Component.text(MAIN_TITLE));
        fillFrame(inventory);
        inventory.setItem(13, item(Material.SHIELD, "§bVMP SECURITY",
                "§7نظام حماية حسابات VMP",
                "§8────────────────",
                "§7تسجيل إجباري في كل دخول",
                "§7حماية كلمات المرور بـ Argon2id",
                "§7نسخ احتياطي محلي مشفّر"));
        if (registered) {
            inventory.setItem(22, item(Material.ENDER_EYE, "§aتسجيل الدخول",
                    "§7اضغط لكتابة كلمة مرور حسابك",
                    "§8حسابك مسجّل بالفعل"));
            inventory.setItem(30, item(Material.RECOVERY_COMPASS, "§eاستعادة الحساب",
                    "§7استخدم كود استعادة من الإدارة",
                    "§8الأكواد مؤقتة وتُستخدم مرة واحدة"));
        } else {
            inventory.setItem(22, item(Material.WRITABLE_BOOK, "§bإنشاء حساب جديد",
                    "§7اضغط لتسجيل حساب VMP",
                    "§8كلمة مرور من 12 إلى 64 حرفًا"));
        }
        inventory.setItem(31, item(Material.BOOK, "§eالخصوصية",
                "§7بيانات المصادقة محفوظة محليًا",
                "§7لا يوجد رفع تلقائي لخدمات خارجية"));
        inventory.setItem(40, item(Material.LIGHT_BLUE_DYE, "§bVMP AUTH",
                "§7Secure Account System",
                "§8Version 0.1.0"));
        player.openInventory(inventory);
    }

    private void openBedrockMain(Player player, boolean registered) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = authManager.sessionToken(uuid);
        CustomForm.Builder builder = CustomForm.builder()
                .title("VMP • Secure Access")
                .label("مرحبًا بك في VMP. بيانات الحساب محفوظة محليًا.");
        String username = player.getName();
        if (registered) {
            builder.input("كلمة المرور", "اكتب كلمة مرور حسابك", "");
            builder.validResultHandler(response -> {
                String password = response.next();
                authManager.submitBedrockLogin(uuid, sessionToken, username, password);
            });
        } else {
            builder.input("كود دعوة التسجيل", "الكود المخصص لاسمك", "")
                    .input("كلمة المرور الجديدة", "من 12 إلى 64 حرفًا", "")
                    .input("تأكيد كلمة المرور", "اكتبها مرة أخرى", "");
            builder.validResultHandler(response -> {
                String inviteCode = response.next();
                String password = response.next();
                String confirmation = response.next();
                authManager.submitBedrockRegistration(
                        uuid, sessionToken, username, inviteCode, password, confirmation);
            });
        }
        builder.closedOrInvalidResultHandler(() -> {
            // The player remains locked. They can reopen the form with /vmpauth.
        });
        FloodgateApi.getInstance().sendForm(uuid, builder);
    }

    public void promptChat(Player player, String message) {
        player.closeInventory();

        if (authManager != null && supportsDialogInput(player)) {
            UUID uuid = player.getUniqueId();
            UUID sessionToken = authManager.sessionToken(uuid);
            if (sessionToken != null) {
                try {
                    Dialog dialog = Dialog.create(builder -> builder.empty()
                            .base(DialogBase.builder(Component.text("VMPAuth | Secure Input"))
                                    .canCloseWithEscape(false)
                                    .body(List.of(DialogBody.plainMessage(Component.text(message))))
                                    .inputs(List.of(DialogInput.text("vmpauth_entry", Component.text("الإدخال"))
                                            .initial("")
                                            .maxLength(64)
                                            .width(300)
                                            .build()))
                                    .build())
                            .type(DialogType.confirmation(
                                    ActionButton.create(
                                            Component.text("إرسال"),
                                            Component.text("إرسال الإدخال"),
                                            120,
                                            DialogAction.customClick((view, audience) -> {
                                                String submitted = view.getText("vmpauth_entry");
                                                if (submitted == null) {
                                                    return;
                                                }
                                                Bukkit.getScheduler().runTask(plugin, () ->
                                                        authManager.consumeDialogInput(uuid, sessionToken, submitted));
                                            }, ClickCallback.Options.builder().uses(1).lifetime(java.time.Duration.ofMinutes(2)).build())
                                    ),
                                    ActionButton.create(
                                            Component.text("إلغاء"),
                                            Component.text("إلغاء إدخال البيانات"),
                                            120,
                                            null
                                    )
                            )));
                    player.showDialog(dialog);
                    return;
                } catch (LinkageError | RuntimeException exception) {
                    plugin.getLogger().warning("Secure dialog input is unavailable for "
                            + player.getName() + "; falling back to the cancelled chat input.");
                }
            }
        }

        player.sendMessage("§eVMPAuth §8» §f" + message);
    }

    private boolean supportsDialogInput(Player player) {
        if (isBedrock(player)) {
            return false;
        }
        if (!Bukkit.getPluginManager().isPluginEnabled("ViaVersion")) {
            // This plugin targets Paper 26.2, whose direct Java clients support dialogs.
            return true;
        }
        try {
            ProtocolVersion clientVersion = Via.getAPI().getPlayerProtocolVersion(player);
            return clientVersion != null && clientVersion.isKnown()
                    && clientVersion.newerThanOrEqualTo(ProtocolVersion.v1_21_6);
        } catch (LinkageError | RuntimeException exception) {
            return false;
        }
    }

    public void openLaws(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = authManager.sessionToken(uuid);
        if (sessionToken == null) {
            return;
        }
        lawsSessions.put(uuid, sessionToken);
        if (isBedrock(player)) {
            openBedrockLaws(player);
            return;
        }

        Inventory inventory = Bukkit.createInventory(null, 45, Component.text(LAWS_TITLE));
        fillFrame(inventory);
        List<String> lines = plugin.getConfig().getStringList("laws.lines");
        List<Component> lore = new ArrayList<>();
        for (String line : lines) {
            lore.add(LegacyComponentSerializer.legacySection().deserialize("§7" + line));
        }
        inventory.setItem(13, item(Material.BOOK, "§eقوانين VMP", lore));
        inventory.setItem(29, item(Material.LIME_WOOL, "§aأوافق على القوانين",
                "§7اضغط لتأكيد الموافقة"));
        inventory.setItem(33, item(Material.RED_WOOL, "§cلا أوافق",
                "§7سيتم إخراجك من السيرفر"));
        player.openInventory(inventory);
    }

    private void openBedrockLaws(Player player) {
        UUID uuid = player.getUniqueId();
        UUID sessionToken = authManager.sessionToken(uuid);
        String title = plugin.getConfig().getString("laws.title", "قوانين VMP");
        String content = String.join("\n", plugin.getConfig().getStringList("laws.lines"));
        ModalForm.Builder builder = ModalForm.builder()
                .title(title)
                .content(content)
                .button1("أوافق")
                .button2("لا أوافق")
                .validResultHandler(response -> {
                    boolean accepted = response.clickedFirst();
                    if (accepted) {
                        authManager.acceptLaws(uuid, sessionToken);
                    } else {
                        authManager.rejectLaws(uuid, sessionToken);
                    }
                })
                .closedOrInvalidResultHandler(() -> Bukkit.getScheduler().runTaskLater(plugin, () -> {
                    Player current = Bukkit.getPlayer(uuid);
                    if (current != null && authManager.isCurrentSession(uuid, sessionToken)
                            && !authManager.canPlay(uuid)) {
                        openBedrockLaws(current);
                    }
                }, 20L));
        FloodgateApi.getInstance().sendForm(uuid, builder);
    }

    public boolean handleInventoryClick(InventoryClickEvent event) {
        String title = PlainTextComponentSerializer.plainText().serialize(event.getView().title());
        if (!MAIN_TITLE.equals(title) && !LAWS_TITLE.equals(title)) {
            return false;
        }
        event.setCancelled(true);
        if (!(event.getWhoClicked() instanceof Player player)) {
            return true;
        }

        int slot = event.getRawSlot();
        if (MAIN_TITLE.equals(title)) {
            if (slot == 22) {
                if (authManager == null) {
                    return true;
                }
                authManager.selectMainAction(player);
            } else if (slot == 30) {
                if (authManager != null) {
                    authManager.beginPasswordRecovery(player);
                }
            }
        } else if (LAWS_TITLE.equals(title)) {
            if (slot == 29) {
                player.closeInventory();
                authManager.acceptLaws(player.getUniqueId(), lawsSessions.get(player.getUniqueId()));
            } else if (slot == 33) {
                player.closeInventory();
                authManager.rejectLaws(player.getUniqueId(), lawsSessions.get(player.getUniqueId()));
            }
        }
        return true;
    }


    private void fillFrame(Inventory inventory) {
        ItemStack pane = item(Material.BLACK_STAINED_GLASS_PANE, " ");
        for (int slot = 0; slot < inventory.getSize(); slot++) {
            int row = slot / 9;
            int column = slot % 9;
            if (row == 0 || row == 4 || column == 0 || column == 8) {
                inventory.setItem(slot, pane.clone());
            }
        }
    }

    private boolean isBedrock(Player player) {
        try {
            return Bukkit.getPluginManager().isPluginEnabled("floodgate")
                    && FloodgateApi.getInstance().isFloodgatePlayer(player.getUniqueId());
        } catch (LinkageError | RuntimeException exception) {
            return false;
        }
    }

    private ItemStack item(Material material, String name, String... loreLines) {
        List<Component> lore = new ArrayList<>();
        for (String line : loreLines) {
            lore.add(LegacyComponentSerializer.legacySection().deserialize(line));
        }
        return item(material, name, lore);
    }

    private ItemStack item(Material material, String name, List<Component> lore) {
        ItemStack stack = new ItemStack(material);
        ItemMeta meta = stack.getItemMeta();
        meta.displayName(LegacyComponentSerializer.legacySection().deserialize(name));
        meta.lore(lore);
        stack.setItemMeta(meta);
        return stack;
    }
}
