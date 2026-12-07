package com.vmp.core;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import net.luckperms.api.LuckPerms;
import net.luckperms.api.LuckPermsProvider;
import net.luckperms.api.model.user.User;
import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scoreboard.DisplaySlot;
import org.bukkit.scoreboard.Objective;
import org.bukkit.scoreboard.Scoreboard;
import org.bukkit.scoreboard.Team;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

public final class VMPCore extends JavaPlugin implements Listener {
    private static final LegacyComponentSerializer LEGACY = LegacyComponentSerializer.legacyAmpersand();
    private final Map<String, Rank> ranks = new LinkedHashMap<>();
    private LuckPerms luckPerms;
    private int taskId = -1;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        loadRanks();
        if (Bukkit.getPluginManager().isPluginEnabled("LuckPerms")) {
            try {
                luckPerms = LuckPermsProvider.get();
                getLogger().info("LuckPerms connected.");
            } catch (IllegalStateException exception) {
                getLogger().warning("LuckPerms was found but its API is not ready. Using default rank.");
            }
        } else {
            getLogger().warning("LuckPerms not found. Install LuckPerms to display player ranks.");
        }
        Bukkit.getPluginManager().registerEvents(this, this);
        long interval = Math.max(20L, getConfig().getLong("update-interval-ticks", 40L));
        taskId = Bukkit.getScheduler().scheduleSyncRepeatingTask(this, this::updateAll, 20L, interval);
        for (Player player : Bukkit.getOnlinePlayers()) updatePlayer(player);
        getLogger().info("VMPCore enabled.");
    }

    @Override
    public void onDisable() {
        if (taskId != -1) Bukkit.getScheduler().cancelTask(taskId);
    }

    private void loadRanks() {
        ranks.clear();
        var section = getConfig().getConfigurationSection("ranks");
        if (section == null) return;
        for (String key : section.getKeys(false)) {
            String path = "ranks." + key + ".";
            String group = getConfig().getString(path + "group", key);
            String display = getConfig().getString(path + "display", "&7" + key.toUpperCase(Locale.ROOT));
            int weight = getConfig().getInt(path + "weight", 0);
            ranks.put(group.toLowerCase(Locale.ROOT), new Rank(group, color(display), weight));
        }
    }

    private Rank getRank(Player player) {
        String group = "default";
        if (luckPerms != null) {
            User user = luckPerms.getUserManager().getUser(player.getUniqueId());
            if (user != null && user.getPrimaryGroup() != null) group = user.getPrimaryGroup();
        }
        Rank rank = ranks.get(group.toLowerCase(Locale.ROOT));
        return rank != null ? rank : new Rank(group, ChatColor.GRAY + group.toUpperCase(Locale.ROOT), -1);
    }

    private void updateAll() {
        for (Player player : Bukkit.getOnlinePlayers()) updatePlayer(player);
    }

    private void updatePlayer(Player player) {
        Rank rank = getRank(player);
        String prefix = rank.display() + ChatColor.RESET + " ";
        player.setPlayerListName(prefix + ChatColor.WHITE + player.getName());
        player.sendPlayerListHeaderAndFooter(
                lines(getConfig().getStringList("tab.header"), player, rank),
                lines(getConfig().getStringList("tab.footer"), player, rank)
        );
        updateNametag(player, rank);
        updateScoreboard(player, rank);
    }

    private void updateNametag(Player player, Rank rank) {
        Scoreboard board = player.getScoreboard();
        String teamName = String.format(Locale.ROOT, "v%02d_%s", Math.max(0, 100 - rank.weight()), safeTeamPart(rank.group()));
        if (teamName.length() > 16) teamName = teamName.substring(0, 16);
        Team team = board.getTeam(teamName);
        if (team == null) team = board.registerNewTeam(teamName);
        for (Team other : board.getTeams()) {
            if (!other.getName().equals(teamName)) other.removeEntry(player.getName());
        }
        if (!team.hasEntry(player.getName())) team.addEntry(player.getName());
        team.setPrefix(trimLegacy(rank.display() + " ", 64));
        team.setColor(ChatColor.WHITE);
    }

    private void updateScoreboard(Player player, Rank rank) {
        Scoreboard board = player.getScoreboard();
        Objective old = board.getObjective("vmpcore");
        if (old != null) old.unregister();
        Objective objective = board.registerNewObjective("vmpcore", "dummy", component(getConfig().getString("scoreboard.title", "&6&lVMP")));
        objective.setDisplaySlot(DisplaySlot.SIDEBAR);
        List<String> configured = getConfig().getStringList("scoreboard.lines");
        int score = configured.size();
        for (String raw : configured) {
            String line = replace(raw, player, rank);
            String unique = ChatColor.values()[score % ChatColor.values().length].toString() + ChatColor.RESET + ChatColor.getLastColors(line) + line;
            if (unique.length() > Entry.MAX_LENGTH) unique = unique.substring(0, Entry.MAX_LENGTH);
            objective.getScore(unique).setScore(score--);
        }
    }

    private Component lines(List<String> source, Player player, Rank rank) {
        String joined = String.join("\n", source.stream().map(s -> replace(s, player, rank)).toList());
        return component(joined);
    }

    private String replace(String input, Player player, Rank rank) {
        return color(input)
                .replace("%player%", player.getName())
                .replace("%rank%", ChatColor.stripColor(rank.display()))
                .replace("%online%", String.valueOf(Bukkit.getOnlinePlayers().size()))
                .replace("%max%", String.valueOf(Bukkit.getMaxPlayers()))
                .replace("%ping%", String.valueOf(player.getPing()));
    }

    private Component component(String legacy) {
        return LEGACY.deserialize(legacy == null ? "" : legacy);
    }

    private String color(String text) {
        return ChatColor.translateAlternateColorCodes('&', text == null ? "" : text);
    }

    private String trimLegacy(String text, int max) {
        return text.length() <= max ? text : text.substring(0, max);
    }

    private String safeTeamPart(String value) {
        return value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_]", "");
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent event) {
        Bukkit.getScheduler().runTaskLater(this, () -> updatePlayer(event.getPlayer()), 2L);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        Bukkit.getScheduler().runTaskLater(this, this::updateAll, 1L);
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!command.getName().equalsIgnoreCase("vmpcore")) return false;
        if (args.length == 1 && args[0].equalsIgnoreCase("reload")) {
            reloadConfig();
            loadRanks();
            updateAll();
            sender.sendMessage(ChatColor.GREEN + "VMPCore configuration reloaded.");
            return true;
        }
        sender.sendMessage(ChatColor.GOLD + "VMPCore " + getDescription().getVersion() + ChatColor.GRAY + " | /vmpcore reload");
        return true;
    }

    private record Rank(String group, String display, int weight) {}
    private static final class Entry { private static final int MAX_LENGTH = 40; }
}
