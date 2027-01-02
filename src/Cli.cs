using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace IrcClient.Bouncer;

/// <summary>Die Kommandozeile. Sie arbeitet auf der Konfigurationsdatei und fragt den laufenden Bouncer über <see cref="Control"/>.</summary>
public sealed class Cli(TextWriter output, TextWriter errors, Func<string, string> readPassword, Func<string, bool> confirm)
{
    /// <summary>Befehle, die eine Konfiguration brauchen.</summary>
    private static readonly string[] Commands =
    [
        "status", "users", "adduser", "deluser", "passwd", "pair", "devices", "revoke", "cert", "trust", "admin", "networks", "addnetwork",
        "delnetwork", "connect", "disconnect", "reconnect", "scripts", "check", "backup", "restore",
    ];

    private bool _json;
    private string _config = "";
    private string Data => Path.GetDirectoryName(_config)!;

    public static string DefaultConfig => Environment.GetEnvironmentVariable("MODERNIRC_CONFIG") is { Length: > 0 } set ? set : "bouncer.json";

    /// <returns>Der Rückgabewert, oder null, wenn der Bouncer selbst starten soll.</returns>
    public int? Run(string[] args)
    {
        if (args.Length == 0 || args is [var only] && !only.StartsWith('-') && !Commands.Contains(only) && only is not ("help" or "hash" or "fingerprint" or "version")) return null;

        var words = args.ToList();
        _json = words.Remove("--json");
        var yes = words.Remove("--yes");
        if (words.Count == 0) return Usage(errors, 1);
        var command = words[0];
        var rest = words.Skip(1).ToList();
        var shown = "";
        try
        {
            switch (command)
            {
                case "help" or "--help" or "-h": return Usage(output, 0);
                case "version" or "--version":
                    output.WriteLine(typeof(Cli).Assembly.GetName().Version?.ToString(3));
                    return 0;
                case "hash" when rest.Count == 0:
                    output.WriteLine(Passwords.Hash(NewPassword(mayBeEmpty: false)));
                    return 0;
                case "fingerprint" when rest.Count == 1:
                    shown = rest[0];
                    using (var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(rest[0])))
                        output.WriteLine(certificate.GetCertHashString(HashAlgorithmName.SHA256));
                    return 0;
            }
            if (!Commands.Contains(command)) return Usage(errors, 1);

            // Die Konfiguration darf wie bisher vorne stehen, sonst gilt MODERNIRC_CONFIG.
            var given = rest.Count > 0 && rest[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase);
            shown = given ? rest[0] : DefaultConfig;
            if (given) rest.RemoveAt(0);
            _config = Path.GetFullPath(shown);
            return Dispatch(command, rest, yes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or InvalidOperationException
            or CryptographicException or Microsoft.Data.Sqlite.SqliteException)
        {
            var message = shown.Length > 0 ? $"{shown}: {ex.Message}" : ex.Message;
            if (_json) Print(new JsonObject { ["ok"] = false, ["error"] = message });
            else errors.WriteLine(message);
            return 1;
        }
    }

    private int Dispatch(string command, List<string> a, bool yes)
    {
        switch (command, a.Count)
        {
            case ("status", 0): return Status();
            case ("users", 0): return Users();
            case ("adduser", 1 or 4): return AddUser(a[0], a.Count == 4 ? a.Skip(1).ToList() : null);
            case ("addnetwork", 4):
                var user = Find(a[0]);
                if (user.Networks.Any(n => Same(n.Name, a[1]))) throw new InvalidDataException(T("Ein Netz mit diesem Namen gibt es schon."));
                return AddUser(user.Name, a.Skip(1).ToList());
            case ("deluser", 1): return DeleteUser(a[0], yes);
            case ("passwd", 1):
                Admin.SetPassword(_config, a[0], Passwords.Hash(NewPassword(mayBeEmpty: false)));
                return Done(T("Neues Passwort für {0} gespeichert.", a[0]));
            case ("passwd", 2) when a[1] == "--remove":
                Admin.SetPassword(_config, a[0], "");
                return Done(T("{0} meldet sich nur noch mit Zertifikat an.", a[0]));
            case ("pair", 1):
                var config = Load();
                if (!config.UsesTls) throw new InvalidDataException(T("Den Nutzer gibt es nicht, oder TLS fehlt."));
                var code = new DeviceStore(Data).CreateCode(Find(a[0]).Name);
                if (_json) Print(new JsonObject { ["ok"] = true, ["code"] = code });
                else output.WriteLine(code);
                return 0;
            case ("devices", 1): return Devices(a[0]);
            case ("revoke", 2):
                var revoked = new DeviceStore(Data).Revoke(Find(a[0]).Name, a[1]) ?? throw new InvalidDataException(T("Ein Gerät mit diesem Namen gibt es nicht."));
                // Läuft der Bouncer, trennt er das Gerät auch gleich.
                Control.Ask(Data, new() { ["op"] = "disconnect", ["fingerprint"] = revoked.Fingerprint });
                return Done(T("Gerät {0} gesperrt.", revoked.Name));
            case ("cert", 1 or 2):
                var (device, pem, fingerprint) = Admin.CreateCertificate(_config, a[0], a.ElementAtOrDefault(1));
                output.WriteLine(T("Zertifikat für {0}: {1}", a[0], pem));
                output.WriteLine(T("Gerät {0}, Fingerabdruck {1}. Es gilt sofort.", device, fingerprint));
                output.WriteLine(T("Die Datei enthält den geheimen Schlüssel: im Client importieren, dann hier löschen."));
                return 0;
            case ("trust", 2 or 3):
                var trusted = Admin.Trust(_config, a[0], a[1], a.ElementAtOrDefault(2));
                return Done(T("Gerät {0}, Fingerabdruck {1}. Es gilt sofort.", trusted.Device, trusted.Fingerprint));
            case ("networks", 0 or 1): return Networks(a.ElementAtOrDefault(0));
            case ("delnetwork", 1 or 2):
                var (owner, network) = Target(a);
                Admin.RemoveNetwork(_config, owner, network);
                return Done(T("Netz {0} bei {1} entfernt. Archiv und Skripte bleiben im Datenordner.", network, owner));
            case ("connect" or "disconnect", 1 or 2):
                var (of, which) = Target(a);
                Admin.EnableNetwork(_config, of, which, command == "connect");
                return Done(command == "connect" ? T("{0}/{1} wird verbunden.", of, which) : T("{0}/{1} wird getrennt und bleibt es bis \"connect\".", of, which));
            case ("reconnect", 1 or 2):
                var (from, net) = Target(a);
                Ask(new() { ["op"] = "reconnect", ["user"] = from, ["network"] = net });
                return Done(T("{0}/{1} verbindet neu.", from, net));
            // "scripts nutzer on|off" hieß das früher.
            case ("admin" or "scripts", 2) when a[1] is "on" or "off" && !a[0].Contains('/'):
                Admin.SetAdmin(_config, a[0], a[1] == "on");
                return Done(a[1] == "on"
                    ? T("{0} ist jetzt Admin: Netze anlegen und Skripte verwalten. Skripte laufen mit den Rechten des Bouncers und können alle seine Daten lesen.", a[0])
                    : T("{0} ist kein Admin mehr. Vorhandene Netze und Skripte laufen weiter.", a[0]));
            case ("scripts", >= 1 and <= 3) when a[0].Contains('/'): return Scripts(a);
            case ("check", 0): return Check();
            case ("backup", 0 or 1):
                var made = Backup.Create(_config, a.ElementAtOrDefault(0));
                return Done(T("Gesichert nach {0}. Darin stehen Passwörter und Schlüssel.", made), ("file", made));
            case ("restore", 1):
                var previous = Backup.Restore(_config, Path.GetFullPath(a[0]));
                return Done(T("Zurückgespielt. Der bisherige Stand liegt in {0}.", previous), ("previous", previous));
            default:
                return Usage(errors, 1);
        }
    }

    // ---- Überblick ----

    private int Status()
    {
        Load();
        var status = Ask(new() { ["op"] = "status" });
        if (_json)
        {
            Print(status);
            return 0;
        }
        var since = DateTimeOffset.Parse(status["since"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
        output.WriteLine(T("Läuft seit {0}, Port {1}.", since.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), status["port"]!.GetValue<int>()));
        if (status["configError"]?.GetValue<string>() is { } broken) output.WriteLine(T("Konfiguration nicht übernommen: {0}", broken));
        var rows = new List<string[]> { new[] { T("NETZ"), T("STAND"), T("NICK"), T("SERVER"), T("CHANNELS"), T("GERÄTE") } };
        var problems = new List<string>();
        foreach (var user in status["users"]!.AsArray())
            foreach (var n in user!["networks"]!.AsArray())
            {
                var name = $"{user["name"]}/{n!["name"]}";
                var state = !n["enabled"]!.GetValue<bool>() ? T("getrennt") : n["online"]!.GetValue<bool>() ? T("verbunden") : T("nicht verbunden");
                rows.Add([name, state, n["nick"]!.ToString(), n["server"]!.ToString(), n["channels"]!.ToString(), n["devices"]!.ToString()]);
                if (n["lastError"]?.GetValue<string>() is { } error)
                    problems.Add($"{name}: {error} ({DateTimeOffset.Parse(n["lastErrorTime"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture).ToLocalTime():yyyy-MM-dd HH:mm})");
            }
        Table(rows);
        if (problems.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(T("Letzte Fehler:"));
            foreach (var problem in problems) output.WriteLine("  " + Plain(problem));
        }
        return 0;
    }

    private int Check()
    {
        var problems = new List<string>();
        var hints = new List<string>();
        var config = Load();
        if (config.UsesTls)
        {
            try
            {
                using var certificate = X509Certificate2.CreateFromPemFile(config.Listen.Certificate, config.Listen.Key);
                var until = certificate.NotAfter;
                if (until < DateTime.Now) problems.Add(T("Das Zertifikat ist am {0} abgelaufen.", until.ToString("yyyy-MM-dd")));
                else if (until < DateTime.Now.AddDays(14)) hints.Add(T("Das Zertifikat läuft am {0} ab.", until.ToString("yyyy-MM-dd")));
                if (!Path.GetFullPath(config.Listen.Key).StartsWith(Data + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                    hints.Add(T("Zertifikat und Schlüssel liegen außerhalb des Datenordners und sind nicht Teil der Sicherung."));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
            {
                problems.Add(T("Zertifikat nicht lesbar: {0}", ex.Message));
            }
        }
        try
        {
            var probe = Path.Combine(Data, ".probe.neu");
            File.WriteAllText(probe, "");
            File.Delete(probe);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { problems.Add(T("Der Datenordner ist nicht beschreibbar: {0}", ex.Message)); }
        var devices = new DeviceStore(Data);
        foreach (var user in config.Users)
        {
            if (user.PasswordHash.Length == 0 && user.Certificates.Count == 0 && devices.List(user.Name).Count == 0)
                hints.Add(T("{0} kann sich noch nicht anmelden: pair, passwd oder cert.", user.Name));
            if (user.Networks.Count == 0) hints.Add(T("{0} hat noch kein Netz.", user.Name));
        }
        var running = Control.Ask(Data, new() { ["op"] = "status" });
        if (running?["configError"]?.GetValue<string>() is { } broken) problems.Add(T("Konfiguration nicht übernommen: {0}", broken));

        if (_json)
            Print(new JsonObject
            {
                ["ok"] = problems.Count == 0, ["running"] = running is not null,
                ["problems"] = new JsonArray([.. problems.Select(p => (JsonNode)JsonValue.Create(p))]),
                ["hints"] = new JsonArray([.. hints.Select(p => (JsonNode)JsonValue.Create(p))]),
            });
        else
        {
            foreach (var problem in problems) output.WriteLine(T("Fehler: {0}", problem));
            foreach (var hint in hints) output.WriteLine(T("Hinweis: {0}", hint));
            output.WriteLine(running is null ? T("Der Bouncer läuft gerade nicht.") : T("Der Bouncer läuft."));
            if (problems.Count == 0) output.WriteLine(T("Die Konfiguration ist in Ordnung."));
        }
        return problems.Count == 0 ? 0 : 1;
    }

    // ---- Nutzer und Netze ----

    private int Users()
    {
        var config = Load();
        var devices = new DeviceStore(Data);
        if (_json)
        {
            Print(new JsonObject
            {
                ["ok"] = true,
                ["users"] = new JsonArray([.. config.Users.Select(u => (JsonNode)new JsonObject
                {
                    ["name"] = u.Name, ["password"] = u.PasswordHash.Length > 0, ["certificates"] = u.Certificates.Count,
                    ["devices"] = devices.List(u.Name).Count, ["networks"] = u.Networks.Count, ["admin"] = u.IsAdmin,
                })]),
            });
            return 0;
        }
        Table([[T("NUTZER"), T("PASSWORT"), T("GERÄTE"), T("NETZE"), "ADMIN"],
            .. config.Users.Select(u => new[] { u.Name, YesNo(u.PasswordHash.Length > 0), (u.Certificates.Count + devices.List(u.Name).Count).ToString(), u.Networks.Count.ToString(), YesNo(u.IsAdmin) })]);
        return 0;
    }

    private int AddUser(string name, List<string>? network)
    {
        var password = Admin.HasUser(_config, name) ? "" : NewPassword(mayBeEmpty: true);
        var isNew = Admin.AddUser(_config, name, network?[0], network?[1] ?? "", network?[2] ?? "", password);
        output.WriteLine(isNew ? T("Nutzer {0} angelegt.", name) : T("Netz {0} bei {1} ergänzt.", network![0], name));
        if (network is null) output.WriteLine(T("Jetzt den Client koppeln (pair) und dort das erste Netz anlegen."));
        output.WriteLine(T("Die alte Datei liegt als {0}.bak. Der laufende Bouncer übernimmt die Änderung nach wenigen Sekunden.", Path.GetFileName(_config)));
        return 0;
    }

    /// <summary>Die Daten werden beiseitegelegt, nicht gelöscht: Ein neuer Nutzer mit gleichem Namen darf sie nicht sehen.</summary>
    private int DeleteUser(string name, bool yes)
    {
        var user = Find(name).Name;
        if (!yes && !confirm(T("Nutzer {0} wirklich entfernen? [j/N] ", user))) return Done(T("Nichts geändert. Ohne Rückfrage: --yes"), ok: false);
        Admin.RemoveUser(_config, user);
        new DeviceStore(Data).Forget(user);

        // Erst wenn der laufende Bouncer die Netze beendet hat, sind die Dateien frei.
        for (var i = 0; i < 40 && Control.Ask(Data, new() { ["op"] = "status" }) is { } status
            && status["users"]!.AsArray().Any(u => Same(u!["name"]!.GetValue<string>(), user)); i++) Thread.Sleep(250);

        // Ein laufender Bouncer vergisst die Channels selbst, sonst geschieht es hier.
        if (Control.Ask(Data, new() { ["op"] = "status" }) is null) new ChannelStore(Path.Combine(Data, "channels.json")).Forget(user);

        var folder = user.ToLowerInvariant();
        var removed = Path.Combine(Data, "removed", $"{folder}-{DateTime.Now:yyyyMMdd-HHmmss}");
        var moved = false;
        foreach (var (from, to) in new[] { (Path.Combine(Data, "users", folder), "archive"), (Path.Combine(Data, "scripts", folder), "scripts"), (Path.Combine(Data, "sync", folder + ".json"), "sync.json") })
        {
            if (!Directory.Exists(from) && !File.Exists(from)) continue;
            Directory.CreateDirectory(removed);
            if (Directory.Exists(from)) Directory.Move(from, Path.Combine(removed, to));
            else File.Move(from, Path.Combine(removed, to));
            moved = true;
        }
        return Done(moved ? T("Nutzer {0} entfernt. Die Daten liegen in {1}.", user, removed) : T("Nutzer {0} entfernt.", user));
    }

    private int Devices(string name)
    {
        var devices = new DeviceStore(Data).List(Find(name).Name);
        if (_json)
            Print(new JsonObject { ["ok"] = true, ["devices"] = new JsonArray([.. devices.Select(d => (JsonNode)new JsonObject { ["name"] = d.Name, ["added"] = d.Added.ToString("O"), ["fingerprint"] = d.Fingerprint })]) });
        else Table([[T("GERÄT"), T("SEIT")], .. devices.Select(d => new[] { d.Name, d.Added.ToLocalTime().ToString("yyyy-MM-dd HH:mm") })]);
        return 0;
    }

    private int Networks(string? only)
    {
        var users = only is null ? Load().Users : [Find(only)];
        var all = users.SelectMany(u => u.Networks.Select(n => (User: u.Name, Network: n))).ToList();
        if (_json)
            Print(new JsonObject
            {
                ["ok"] = true,
                ["networks"] = new JsonArray([.. all.Select(x => (JsonNode)new JsonObject
                {
                    ["user"] = x.User, ["name"] = x.Network.Name, ["enabled"] = x.Network.Enabled, ["host"] = x.Network.Host,
                    ["port"] = x.Network.Port, ["tls"] = x.Network.Tls, ["nick"] = x.Network.Nick,
                })]),
            });
        else
            Table([[T("NETZ"), T("SERVER"), "TLS", T("NICK"), T("AKTIV")],
                .. all.Select(x => new[] { $"{x.User}/{x.Network.Name}", $"{x.Network.Host}:{x.Network.Port}", YesNo(x.Network.Tls), x.Network.Nick, YesNo(x.Network.Enabled) })]);
        return 0;
    }

    private int Scripts(List<string> a)
    {
        var (user, network) = Target([a[0]]);
        var action = a.ElementAtOrDefault(1) ?? "list";
        var file = a.ElementAtOrDefault(2) ?? "";
        if (action is not ("list" or "start" or "stop" or "reload") || (action is "start" or "stop") != (file.Length > 0)) return Usage(errors, 1);
        var answer = Ask(new() { ["op"] = "scripts", ["user"] = user, ["network"] = network, ["action"] = action, ["name"] = file });
        if (action != "list")
            return Done(action == "reload" ? T("Die Skripte werden neu geladen.") : action == "start" ? T("{0} wird gestartet.", file) : T("{0} ist angehalten.", file));
        if (_json) Print(answer);
        else
        {
            output.WriteLine(T("Ordner: {0}", answer["folder"]));
            Table([[T("SKRIPT"), T("LÄUFT"), T("FEHLER")],
                .. answer["scripts"]!.AsArray().Select(s => new[] { s!["name"]!.ToString(), YesNo(s["active"]!.GetValue<bool>()), s["error"]?.ToString() ?? "" })]);
        }
        return 0;
    }

    // ---- Hilfen ----

    private BouncerConfig Load() => BouncerConfig.Parse(File.ReadAllText(_config));

    private UserConfig Find(string name) => Load().Users.FirstOrDefault(u => Same(u.Name, name)) ?? throw new InvalidDataException(T("Den Nutzer {0} gibt es nicht.", name));

    private static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);

    /// <summary>"nutzer/netz" oder "nutzer netz".</summary>
    private (string User, string Network) Target(List<string> a)
    {
        var parts = a.Count == 2 ? a.ToArray() : a[0].Split('/', 2);
        if (parts.Length != 2) throw new InvalidDataException(T("Erwartet wird nutzer/netz."));
        var user = Find(parts[0]);
        var network = user.Networks.FirstOrDefault(n => Same(n.Name, parts[1])) ?? throw new InvalidDataException(T("Dieses Netz gibt es nicht."));
        return (user.Name, network.Name);
    }

    private JsonObject Ask(JsonObject request)
    {
        var answer = Control.Ask(Data, request) ?? throw new InvalidOperationException(T("Der Bouncer läuft nicht, oder er ist nicht erreichbar."));
        return answer["ok"]?.GetValue<bool>() == true ? answer : throw new InvalidOperationException(answer["error"]?.GetValue<string>());
    }

    private string NewPassword(bool mayBeEmpty)
    {
        if (mayBeEmpty && !Console.IsInputRedirected) errors.WriteLine(T("Leer lassen, wenn sich der Nutzer nur mit Zertifikat anmelden soll."));
        var password = readPassword(T("Passwort: "));
        if (password.Length < 8 && !(mayBeEmpty && password.Length == 0)) throw new InvalidDataException(T("Das Passwort braucht mindestens 8 Zeichen."));
        // Vertippt man sich unsichtbar, käme man sonst nicht mehr hinein.
        if (password.Length > 0 && !Console.IsInputRedirected && readPassword(T("Noch einmal: ")) != password) throw new InvalidDataException(T("Die Passwörter sind verschieden."));
        return password;
    }

    private int Done(string message, (string Key, string Value)? extra = null, bool ok = true)
    {
        if (!_json) output.WriteLine(message);
        else
        {
            var answer = new JsonObject { ["ok"] = ok, ["message"] = message };
            if (extra is { } field) answer[field.Key] = field.Value;
            Print(answer);
        }
        return ok ? 0 : 1;
    }

    private static string YesNo(bool value) => value ? T("ja") : T("nein");

    /// <summary>Texte vom IRC-Server dürfen das Terminal nicht steuern.</summary>
    private static string Plain(string text) => string.Concat(text.Select(c => char.IsControl(c) ? ' ' : c));

    private void Table(IReadOnlyList<string[]> rows)
    {
        var cells = rows.Select(r => r.Select(Plain).ToArray()).ToList();
        var widths = Enumerable.Range(0, cells[0].Length).Select(i => cells.Max(r => r[i].Length)).ToArray();
        foreach (var row in cells) output.WriteLine(string.Join("  ", row.Select((c, i) => c.PadRight(widths[i]))).TrimEnd());
    }

    private void Print(JsonObject value) => output.WriteLine(value.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));

    private int Usage(TextWriter to, int result)
    {
        var text = new StringBuilder("modern-irc-bouncer [bouncer.json]\n");
        void Group(string title, params (string Command, string Meaning)[] lines)
        {
            text.Append('\n').Append(title).Append('\n');
            foreach (var (command, meaning) in lines) text.Append("  ").Append(command.PadRight(46)).Append(meaning).Append('\n');
        }
        Group(T("Überblick"), ("status", T("Netze, verbundene Geräte und letzte Fehler")));
        Group(T("Nutzer"),
            ("users", T("Alle Nutzer")),
            ("adduser user [network server[:port] nick]", T("Nutzer anlegen oder ein Netz ergänzen")),
            ("deluser user [--yes]", T("Nutzer entfernen, die Daten bleiben liegen")),
            ("passwd user [--remove]", T("Passwort neu setzen oder entfernen")),
            ("pair user", T("Code zum Koppeln")),
            ("devices user", T("gekoppelte Geräte")),
            ("revoke user device", T("Gerät sperren")),
            ("cert user [file.pem]", T("Client-Zertifikat erzeugen und hinterlegen")),
            ("trust user fingerprint|file.pem [name]", T("Vorhandenes Zertifikat hinterlegen")),
            ("admin user on|off", T("Darf Netze anlegen und Skripte verwalten")));
        Group(T("Netze"),
            ("networks [user]", T("Eingerichtete Netze")),
            ("addnetwork user network server[:port] nick", T("Netz anlegen und verbinden")),
            ("delnetwork user/network", T("Netz entfernen")),
            ("connect|disconnect user/network", T("Verbinden oder dauerhaft trennen")),
            ("reconnect user/network", T("Sofort neu verbinden")));
        Group(T("Skripte"),
            ("scripts user/network [list]", T("Skripte, ihr Stand und Fehler")),
            ("scripts user/network start|stop file", T("Ein Skript starten oder anhalten")),
            ("scripts user/network reload", T("Alle neu laden")));
        Group(T("Wartung"),
            ("check", T("Konfiguration prüfen")),
            ("backup [file.tar.gz]", T("Daten sichern")),
            ("restore file.tar.gz", T("Sicherung zurückspielen (Bouncer vorher anhalten)")),
            ("hash", T("Passwort-Hash")),
            ("fingerprint certificate.pem", T("Fingerabdruck eines Zertifikats")),
            ("version", "Version"));
        text.Append('\n').Append(T("--json gibt die Antwort für eigene Skripte aus. Ohne bouncer.json gilt MODERNIRC_CONFIG, sonst die Datei im aktuellen Ordner."));
        to.WriteLine(text.ToString());
        return result;
    }
}
