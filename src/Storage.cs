namespace IrcClient.Bouncer;

/// <summary>
/// Wo Archiv und Dateien eines Netzes liegen: data/users/nutzer/netz/. Nutzer und Netz sind getrennte Ordner,
/// so landen keine zwei Paare an derselben Stelle.
/// </summary>
public static class Storage
{
    public static string Folder(string dataFolder, string user, string network) =>
        Path.Combine(dataFolder, "users", user.ToLowerInvariant(), network.ToLowerInvariant());

    /// <summary>
    /// Holt einmalig die Daten aus den früheren Orten (archive/nutzer_netz.db, files/nutzer_netz). Passt ein alter Name
    /// auf mehrere eingetragene Netze, bleibt er liegen, denn er könnte Nachrichten beider enthalten.
    /// </summary>
    public static void Migrate(BouncerConfig config, string dataFolder)
    {
        var done = Path.Combine(dataFolder, "users", ".umgezogen");
        if (File.Exists(done)) return;
        Directory.CreateDirectory(Path.GetDirectoryName(done)!);
        static string Old(UserConfig user, NetworkConfig network) => $"{user.Name}_{network.Name}".ToLowerInvariant();
        var shared = config.Users.SelectMany(u => u.Networks.Select(n => Old(u, n))).GroupBy(n => n).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
        foreach (var user in config.Users)
            foreach (var network in user.Networks)
            {
                var old = Old(user, network);
                var archive = Path.Combine(dataFolder, "archive", old + ".db");
                var files = Path.Combine(dataFolder, "files", old);
                if (!File.Exists(archive) && !Directory.Exists(files)) continue;
                if (shared.Contains(old))
                {
                    Log.Write(T("{0}/{1}: Die alten Daten \"{2}\" passen zu mehreren Nutzern und bleiben liegen. Bitte von Hand zuordnen.", user.Name, network.Name, old));
                    continue;
                }
                var target = Folder(dataFolder, user.Name, network.Name);
                Directory.CreateDirectory(target);
                // Zuerst die Begleitdateien, damit das Archiv nie ohne sie am neuen Ort liegt.
                foreach (var suffix in (string[])["-wal", "-shm", ""])
                    if (File.Exists(archive + suffix) && !File.Exists(Path.Combine(target, "archive.db" + suffix)))
                        File.Move(archive + suffix, Path.Combine(target, "archive.db" + suffix));
                if (Directory.Exists(files) && !Directory.Exists(Path.Combine(target, "files"))) Directory.Move(files, Path.Combine(target, "files"));
            }
        File.WriteAllText(done, "");
    }
}
