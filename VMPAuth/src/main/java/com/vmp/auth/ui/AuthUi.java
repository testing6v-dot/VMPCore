package com.vmp.auth.ui;

import com.vmp.auth.VMPAuthPlugin;
import com.vmp.auth.auth.AuthManager;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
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

/**
 * Java players receive an inventory GUI. Bedrock players receive native Floodgate forms.
 */
public final class AuthUi {
    private static final String MAIN_TITLE = "VMP | Secure Access";
    private static final String LAWS_TITLE = "VMP | Laws";

    private final VMPAuthPlugin plugin;
    private AuthManager authManager;

    public AuthUi(VMPAuthPlugin plugin) {
        this.plugin = plugin;
    }

    public void setAuthManager(AuthManager authManager) {
        this.authManager = authManager;
    }

    public void openMain(Player player, boolean registered) {
        if (isBedrock(player)) {
            openBedrockMain(player, registered);
            return;
        }

        Inventory inventory = Bukkit.createInventory(null, 27, Component.text(MAIN_TITLE));
        if (registered) {
            inventory.setItem(13, item(Material.ENDER_EYE, "§aتسجيل الدخول",
                    "§7اضغط لكتابة كلمة مرور حسابك"));
        } else {
            inventory.setItem(13, item(Material.WRITABLE_BOOK, "§bإنشاء حساب جديد",
                    "§7اضغط لتسجيل حساب VMP"));
        }
        inventory.setItem(22, item(Material.BOOK, "§eنظام حماية VMP",
                "§7كلمات المرور محمية بـ Argon2id",
                "§7بيانات الحساب محفوظة محليًا"));
        player.openInventory(inventory);
    }

    private void openBedrockMain(Player player, boolean registered) {
        UUID uuid = player.getUniqueId();
        CustomForm.Builder builder = CustomForm.builder()
                .title("VMP • Secure Access")
                .label("مرحبًا بك في VMP. بيانات الحساب محفوظة محليًا.");
        if (registered) {
            builder.input("كلمة المرور", "اكتب كلمة مرور حسابك", "");
            builder.validResultHandler(response -> {
                String password = response.next();
                authManager.submitBedrockLogin(uuid, password);
            });
        } else {
            builder.input("كلمة المرور الجديدة", "من 10 إلى 64 حرفًا", "")
                    .input("تأكيد كلمة المرور", "اكتبها مرة أخرى", "");
            builder.validResultHandler(response -> {
                String password = response.next();
                String confirmation = response.next();
                authManager.submitBedrockRegistration(uuid, password, confirmation);
            });
        }
        builder.closedOrInvalidResultHandler(() -> {
            // The player remains locked. They can reopen the form with /vmpauth.
        });
        FloodgateApi.getInstance().sendForm(uuid, builder);
    }

    public void promptChat(Player player, String message) {
        player.closeInventory();
        player.sendMessage("§eVMPAuth §8» §f" + message);
    }

    public void openLaws(Player player) {
        if (isBedrock(player)) {
            openBedrockLaws(player);
            return;
        }

        Inventory inventory = Bukkit.createInventory(null, 27, Component.text(LAWS_TITLE));
        List<String> lines = plugin.getConfig().getStringList("laws.lines");
        List<Component> lore = new ArrayList<>();
        for (String line : lines) {
            lore.add(Component.text("§7" + line));
        }
        inventory.setItem(13, item(Material.BOOK, "§eقوانين VMP", lore));
        inventory.setItem(11, item(Material.LIME_WOOL, "§aأوافق على القوانين",
                "§7اضغط لتأكيد الموافقة"));
        inventory.setItem(15, item(Material.RED_WOOL, "§cلا أوافق",
                "§7سيتم إخراجك من السيرفر"));
        player.openInventory(inventory);
    }

    private void openBedrockLaws(Player player) {
        UUID uuid = player.getUniqueId();
        String title = plugin.getConfig().getString("laws.title", "قوانين VMP");
        String content = String.join("\n", plugin.getConfig().getStringList("laws.lines"));
        ModalForm.Builder builder = ModalForm.builder()
                .title(title)
                .content(content)
                .button1("أوافق")
                .button2("لا أوافق")
                .validResultHandler(response -> {
                    boolean accepted = response.next();
                    if (accepted) {
                        authManager.acceptLaws(uuid);
                    } else {
                        authManager.rejectLaws(uuid);
                    }
                })
                .closedOrInvalidResultHandler(() -> Bukkit.getScheduler().runTaskLater(plugin, () -> {
                    Player current = Bukkit.getPlayer(uuid);
                    if (current != null && !authManager.canPlay(uuid)) {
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
            if (slot == 13) {
                if (authManager == null) {
                    return true;
                }
                boolean registered = false;
                try {
                    registered = plugin.getDatabase().find(player.getUniqueId()) != null;
                } catch (Exception ignored) {
                }
                if (registered) {
                    authManager.beginLogin(player);
                } else {
                    authManager.beginRegister(player);
                }
            }
        } else if (LAWS_TITLE.equals(title)) {
            if (slot == 11) {
                player.closeInventory();
                authManager.acceptLaws(player.getUniqueId());
            } else if (slot == 15) {
                player.closeInventory();
                authManager.rejectLaws(player.getUniqueId());
            }
        }
        return true;
    }

    public boolean isOwnMenu(Inventory inventory) {
        String title = PlainTextComponentSerializer.plainText().serialize(inventory.getViewers().isEmpty()
                ? Component.empty()
                : inventory.getViewers().get(0).getOpenInventory().title());
        return MAIN_TITLE.equals(title) || LAWS_TITLE.equals(title);
    }

    private boolean isBedrock(Player player) {
        try {
            return Bukkit.getPluginManager().isPluginEnabled("floodgate")
                    && FloodgateApi.getInstance().isFloodgatePlayer(player.getUniqueId());
        } catch (LinkageError | IllegalStateException exception) {
            return false;
        }
    }

    private ItemStack item(Material material, String name, String... loreLines) {
        List<Component> lore = new ArrayList<>();
        for (String line : loreLines) {
            lore.add(Component.text(line));
        }
        return item(material, name, lore);
    }

    private ItemStack item(Material material, String name, List<Component> lore) {
        ItemStack stack = new ItemStack(material);
        ItemMeta meta = stack.getItemMeta();
        meta.displayName(Component.text(name));
        meta.lore(lore);
        stack.setItemMeta(meta);
        return stack;
    }
}
