using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>Nutzer und Zertifikate von der Kommandozeile auf dem Server aus.</summary>
public static class Admin
{
    /// <summary>Legt den Nutzer an oder gibt einem vorhandenen ein weiteres Netz. Ohne Netz legt er es nach der Anmeldung selbst an. Die Datei wird dabei neu geschrieben, die alte bleibt als .bak.</summary>
    /// <param name="password">Gilt nur für neue Nutzer, leer für die Anmeldung allein mit Zertifikat.</param>
    /// <returns>Ob der Nutzer neu ist.</returns>
    public static bool AddUser(string configPath, string name, string? network, string server, string nick, string password)
    {
        using var locked = ConfigFile.Lock(configPath);
        var (root, users) = Load(configPath);
        var user = Find(users, name);
        var isNew = user is null;
        if (user is null)
        {
            user = new JsonObject { ["name"] = name, ["passwordHash"] = password.Length > 0 ? Passwords.Hash(password) : "", ["networks"] = new JsonArray() };
            // Wer den Bouncer einrichtet, verwaltet ihn auch.
            if (users.Count == 0) user["admin"] = true;
            users.Add((JsonNode)user);
        }
        else if (network is null) throw new InvalidDataException(T("Den Nutzer {0} gibt es schon.", name));

        if (network is not null)
        {
            var colon = server.LastIndexOf(':');
            var (host, port) = colon > 0 && int.TryParse(server.AsSpan(colon + 1), out var number) ? (server[..colon], number) : (server, 6697);
            if (Get(user, "networks") is not JsonArray networks) user["networks"] = networks = [];
            // Die üblichen Ports ohne Verschlüsselung.
            networks.Add((JsonNode)new JsonObject { ["name"] = network, ["host"] = host, ["port"] = port, ["tls"] = port is not (6667 or 6666), ["nick"] = nick });
        }

        Save(configPath, root);
        return isNew;
    }

    /// <summary>Macht einen Nutzer zum Admin oder nimmt ihm das wieder.</summary>
    public static void SetAdmin(string configPath, string name, bool allow)
    {
        using var locked = ConfigFile.Lock(configPath);
        var (root, users) = Load(configPath);
        var user = Find(users, name) ?? throw new InvalidDataException(T("Den Nutzer {0} gibt es nicht.", name));
        Set(user, "admin", allow ? true : null);
        Set(user, "manageScripts", null);
        Save(configPath, root);
    }

    private static void Save(string configPath, JsonObject root)
    {
        var text = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        BouncerConfig.Parse(text); // Lieber gar nicht schreiben als eine Datei, mit der der Bouncer nicht startet.
        ConfigFile.Write(configPath, text + "\n");
    }

    /// <returns>Der Name in der Schreibweise der Konfiguration.</returns>
    public static string RemoveUser(string configPath, string name)
    {
        using var locked = ConfigFile.Lock(configPath);
        var (root, users) = Load(configPath);
        var user = Find(users, name) ?? throw new InvalidDataException(T("Den Nutzer {0} gibt es nicht.", name));
        var known = Get(user, "name")!.GetValue<string>();
        users.Remove(user);
        Save(configPath, root);
        return known;
    }

    /// <param name="hash">Leer für die Anmeldung allein mit Zertifikat.</param>
    public static void SetPassword(string configPath, string name, string hash)
    {
        using var locked = ConfigFile.Lock(configPath);
        var (root, users) = Load(configPath);
        var user = Find(users, name) ?? throw new InvalidDataException(T("Den Nutzer {0} gibt es nicht.", name));
        Set(user, "passwordHash", hash);
        Save(configPath, root);
    }

    public static void RemoveNetwork(string configPath, string name, string network)
    {
        using var locked = ConfigFile.Lock(configPath);
        var (root, networks, node) = FindNetwork(configPath, name, network);
        networks.Remove(node);
        Save(configPath, root);
    }

    /// <summary>Trennt ein Netz dauerhaft oder verbindet es wieder. Der laufende Bouncer übernimmt das nach wenigen Sekunden.</summary>
    public static void EnableNetwork(string configPath, string name, string network, bool enabled)
    {
        using var locked = ConfigFile.Lock(configPath);
        var (root, _, node) = FindNetwork(configPath, name, network);
        Set(node, "enabled", enabled ? null : false);
        Save(configPath, root);
    }

    private static (JsonObject Root, JsonArray Networks, JsonObject Network) FindNetwork(string configPath, string name, string network)
    {
        var (root, users) = Load(configPath);
        var user = Find(users, name) ?? throw new InvalidDataException(T("Den Nutzer {0} gibt es nicht.", name));
        if (Get(user, "networks") is not JsonArray networks || Find(networks, network) is not { } node)
            throw new InvalidDataException(T("Dieses Netz gibt es nicht."));
        return (root, networks, node);
    }

    private static void Set(JsonObject node, string key, JsonNode? value)
    {
        foreach (var old in node.Select(p => p.Key).Where(k => k.Equals(key, StringComparison.OrdinalIgnoreCase)).ToList()) node.Remove(old);
        if (value is not null) node[key] = value;
    }

    public static bool HasUser(string configPath, string name) => Find(Load(configPath).Users, name) is not null;

    /// <summary>Erzeugt ein Client-Zertifikat samt Schlüssel und hinterlegt es wie ein gekoppeltes Gerät, der Bouncer muss dafür nicht neu starten.</summary>
    /// <returns>Name des Geräts, Datei und Fingerabdruck.</returns>
    public static (string Device, string File, string Fingerprint) CreateCertificate(string configPath, string user, string? file)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(configPath))!;
        var name = Require(configPath, user);
        if (file is null)
        {
            file = Path.Combine(folder, "client-certs", $"{name}.pem".ToLowerInvariant());
            for (var i = 2; File.Exists(file); i++) file = Path.Combine(folder, "client-certs", $"{name}-{i}.pem".ToLowerInvariant());
        }
        ClientCertificate.Create(file);
        var fingerprint = ClientCertificate.Fingerprint(file);
        var device = new DeviceStore(folder).Add(name, fingerprint, Path.GetFileNameWithoutExtension(file)) ?? throw new InvalidDataException(T("Zu viele Geräte, erst eines sperren."));
        return (device, Path.GetFullPath(file), fingerprint);
    }

    /// <summary>Hinterlegt ein vorhandenes Zertifikat, als Fingerabdruck oder PEM-Datei.</summary>
    public static (string Device, string Fingerprint) Trust(string configPath, string user, string certificate, string? device)
    {
        var name = Require(configPath, user);
        var fingerprint = BouncerConfig.Fingerprint(certificate);
        if (File.Exists(certificate))
        {
            using var loaded = X509Certificate2.CreateFromPem(File.ReadAllText(certificate));
            fingerprint = loaded.GetCertHashString(HashAlgorithmName.SHA256);
        }
        if (fingerprint.Length != 64 || !fingerprint.All(char.IsAsciiHexDigit)) throw new InvalidDataException(T("Erwartet wird ein SHA-256-Fingerabdruck oder eine PEM-Datei."));
        var folder = Path.GetDirectoryName(Path.GetFullPath(configPath))!;
        var added = new DeviceStore(folder).Add(name, fingerprint, device ?? "device") ?? throw new InvalidDataException(T("Zu viele Geräte, erst eines sperren."));
        return (added, fingerprint);
    }

    /// <returns>Der Nutzername in der Schreibweise der Konfiguration.</returns>
    private static string Require(string configPath, string user)
    {
        var config = BouncerConfig.Parse(File.ReadAllText(configPath));
        if (!config.UsesTls) throw new InvalidDataException(T("Zertifikate gehen nur mit TLS."));
        return config.Users.FirstOrDefault(u => u.Name.Equals(user, StringComparison.OrdinalIgnoreCase))?.Name
            ?? throw new InvalidDataException(T("Den Nutzer {0} gibt es nicht.", user));
    }

    private static (JsonObject Root, JsonArray Users) Load(string configPath)
    {
        var root = JsonNode.Parse(File.ReadAllText(configPath), documentOptions: new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }) as JsonObject
            ?? throw new InvalidDataException(T("Die Konfiguration ist leer."));
        if (Get(root, "users") is not JsonArray users) root["users"] = users = [];
        return (root, users);
    }

    private static JsonObject? Find(JsonArray users, string name) =>
        users.OfType<JsonObject>().FirstOrDefault(u => string.Equals(Get(u, "name")?.GetValue<string>(), name, StringComparison.OrdinalIgnoreCase));

    private static JsonNode? Get(JsonObject node, string key) => node.FirstOrDefault(p => p.Key.Equals(key, StringComparison.OrdinalIgnoreCase)).Value;
}
