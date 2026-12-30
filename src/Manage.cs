using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace IrcClient.Bouncer;

/// <summary>
/// Verwaltung aus dem Client: "ADMIN nummer weitere JSON-Stück" an *modernirc, die Antwort kommt in derselben Form.
/// Jeder Nutzer sieht und ändert nur seine eigenen Netze. Passwörter werden angenommen, aber nie herausgegeben.
/// </summary>
public sealed partial class BouncerServer
{
    private const int ChunkLength = 350;
    private const int MaxRequest = 16 * 1024;
    /// <summary>So viele Netze kann ein eingeschränkter Nutzer vom Gerät aus höchstens haben.</summary>
    internal const int MaxDeviceNetworks = 20;
    /// <summary>Wer Skripte hochladen darf, braucht mehr: ein ganzes Skript, im schlimmsten Fall jedes Zeichen als \u….</summary>
    private const int MaxScriptRequest = 6 * ScriptRunner.MaxScriptLength + MaxRequest;

    internal sealed class AdminBuffer
    {
        public string Id = "";
        public readonly StringBuilder Text = new();
    }

    public void Admin(ClientConnection client, Network? current, string nick, string text)
    {
        var parts = text.Split(' ', 4);
        if (parts.Length != 4 || parts[1].Length is 0 or > 20 || parts[2] is not ("0" or "1")) return;
        var (id, more, chunk) = (parts[1], parts[2] == "1", parts[3]);
        var request = client.AdminRequest;
        if (request.Id != id)
        {
            request.Id = id;
            request.Text.Clear();
        }
        if (request.Text.Length + chunk.Length > (MayManageScripts(client.Account) ? MaxScriptRequest : MaxRequest))
        {
            request.Id = "";
            Answer(client, nick, id, Failure(T("Die Anfrage ist zu groß.")));
            return;
        }
        request.Text.Append(chunk);
        if (more) return;
        var json = request.Text.ToString();
        request.Id = "";

        JsonObject answer;
        try
        {
            var asked = JsonNode.Parse(json) as JsonObject ?? throw new InvalidDataException(T("Ungültige Anfrage"));
            lock (_change) answer = Handle(client, asked);
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or InvalidOperationException or FormatException)
        {
            answer = Failure(ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Write(ex.Message);
            answer = Failure(T("Der Bouncer konnte nicht speichern: {0}", ex.Message));
        }
        // Ein Netz kann sich beim Ändern umbenannt haben, sein Nick bleibt.
        Answer(client, current?.Nick ?? nick, id, answer);
    }

    private bool MayManageScripts(string user) => _users.TryGetValue(user, out var u) && u.User.ManageScripts;

    /// <summary>
    /// Teilen sich mehrere den Bouncer, soll keiner damit ins Netz des Servers greifen oder beliebig viele Verbindungen
    /// aufbauen. Wer Skripte verwalten darf, kann das ohnehin, und auf der Kommandozeile gilt keine Grenze.
    /// </summary>
    private bool Restricted(string user) => _users.Count > 1 && !MayManageScripts(user);

    private static JsonObject Failure(string error) => new() { ["ok"] = false, ["error"] = error };

    private static void Answer(ClientConnection client, string nick, string id, JsonObject answer)
    {
        var json = answer.ToJsonString(); // Reines ASCII, so lässt sich überall trennen.
        for (var i = 0; i < json.Length; i += ChunkLength)
        {
            var more = i + ChunkLength < json.Length ? 1 : 0;
            client.Send($":{Network.Module}!modernirc@{Network.ServerName} PRIVMSG {nick} :ADMIN {id} {more} {json.Substring(i, Math.Min(ChunkLength, json.Length - i))}");
        }
    }

    /// <summary>Unter <see cref="_change"/>.</summary>
    private JsonObject Handle(ClientConnection client, JsonObject asked)
    {
        var user = client.Account;
        string Text(string key) => asked[key]?.GetValue<string>() ?? "";
        Network Found() => _users.TryGetValue(user, out var u) && u.Networks.TryGetValue(Text("network"), out var network)
            ? network : throw new InvalidDataException(T("Dieses Netz gibt es nicht."));
        var ok = new JsonObject { ["ok"] = true };
        ScriptRunner Scripts() => Found().Scripts ?? throw new InvalidDataException(T("Ungültige Anfrage"));
        ScriptRunner Writable() => MayManageScripts(user) ? Scripts()
            : throw new InvalidDataException(T("Skripte verwalten ist für dich nicht freigeschaltet. Auf dem Server: modern-irc-bouncer scripts bouncer.json {0} on", user));

        switch (Text("op"))
        {
            case "get":
                ok["networks"] = new JsonArray([.. _users[user].Networks.Values.Select(n => (JsonNode)n.Describe())]);
                ok["devices"] = new JsonArray([.. Devices.List(user).Select(d => (JsonNode)new JsonObject
                    { ["name"] = d.Name, ["added"] = d.Added.ToString("O"), ["current"] = d.Fingerprint == client.Fingerprint })]);
                ok["manageScripts"] = MayManageScripts(user);
                break;
            case "addNetwork":
                var name = Text("network");
                if (_users[user].Networks.ContainsKey(name)) throw new InvalidDataException(T("Ein Netz mit diesem Namen gibt es schon."));
                if (Restricted(user) && _users[user].Networks.Count >= MaxDeviceNetworks)
                    throw new InvalidDataException(T("Mehr als {0} Netze gehen nur über die Kommandozeile auf dem Server.", MaxDeviceNetworks));
                Change(user, networks =>
                {
                    var node = new JsonObject { ["name"] = name };
                    Fill(node, asked);
                    if (Restricted(user)) node["publicOnly"] = true;
                    networks.Add((JsonNode)node);
                });
                break;
            case "setNetwork":
                SetNetwork(user, Found(), asked);
                break;
            case "removeNetwork":
                var doomed = Found();
                // Die Einträge im Client hängen an einem Netz, das letzte bleibt deshalb.
                if (_users[user].Networks.Count == 1) throw new InvalidDataException(T("Das letzte Netz lässt sich nicht entfernen. Lege zuerst ein anderes an."));
                Change(user, networks => networks.Remove(NodeOf(networks, doomed.Name)));
                break;
            case "reconnect":
                Found().Reconnect();
                break;
            case "join":
                Found().Join(Channel(Text("channel")), Key(Text("key")));
                break;
            case "part":
                Found().Part(Channel(Text("channel")));
                break;
            case "pair":
                if (!UsesTls) throw new InvalidDataException(T("Koppeln geht nur mit TLS."));
                ok["code"] = Devices.CreateCode(user);
                break;
            case "revoke":
                var revoked = Devices.Revoke(user, Text("name")) ?? throw new InvalidDataException(T("Ein Gerät mit diesem Namen gibt es nicht."));
                Disconnect(revoked.Fingerprint);
                break;
            case "accept":
                if (!Found().Inbox.Allow(Text("mask"), asked["add"]?.GetValue<bool>() ?? true)) throw new InvalidDataException(T("Die Liste ist voll oder der Eintrag zu lang."));
                break;
            case "reloadScripts":
                Found().Scripts?.Reload();
                break;
            case "listScripts":
                ok["scripts"] = new JsonArray([.. Scripts().List().Select(s => (JsonNode)new JsonObject { ["name"] = s.Name, ["active"] = s.Active, ["error"] = s.Error })]);
                break;
            case "setScript":
                Scripts().SetActive(Text("name"), asked["active"]?.GetValue<bool>() ?? throw new InvalidDataException(T("Ungültige Anfrage")));
                break;
            case "readScript":
                ok["text"] = Writable().Read(Text("name"));
                break;
            case "writeScript":
                var written = asked["text"]?.GetValue<string>() ?? throw new InvalidDataException(T("Ungültige Anfrage"));
                // Ohne "replace" bleibt ein vorhandenes Skript, so überschreibt das Hochladen nichts aus Versehen.
                if (asked["replace"]?.GetValue<bool>() != true && Writable().List().Any(s => s.Name == Text("name")))
                    throw new InvalidDataException(T("Ein Skript mit diesem Namen gibt es schon."));
                ok["created"] = Writable().Write(Text("name"), written);
                Log.Write(T("{0}/{1}: Skript {2} gespeichert.", user, Text("network"), Text("name")));
                break;
            case "deleteScript":
                Writable().Delete(Text("name"));
                Log.Write(T("{0}/{1}: Skript {2} gelöscht.", user, Text("network"), Text("name")));
                break;
            default:
                throw new InvalidDataException(T("Ungültige Anfrage"));
        }
        return ok;

        static string Channel(string channel) => channel.Length is > 0 and <= 200 && channel.AsSpan().IndexOfAny(" ,\r\n\0\a") < 0 && channel[0] != ':'
            ? channel : throw new InvalidDataException(T("Ungültiger Channel."));
        static string Key(string key) => key.Length <= 100 && key.AsSpan().IndexOfAny(" ,\r\n\0") < 0 && !key.StartsWith(':')
            ? key : throw new InvalidDataException(T("Ungültiger Channel."));
    }

    private void SetNetwork(string user, Network network, JsonObject asked)
    {
        var old = network.Name;
        var name = asked["newName"]?.GetValue<string>() is { Length: > 0 } renamed ? renamed : old;
        var renames = name != old;
        if (renames && !name.Equals(old, StringComparison.OrdinalIgnoreCase) && _users[user].Networks.ContainsKey(name))
            throw new InvalidDataException(T("Ein Netz mit diesem Namen gibt es schon."));

        Change(user, networks =>
        {
            var node = NodeOf(networks, old);
            var before = Servers(node);
            Fill(node, asked);
            node["name"] = name;
            // Ein gekapertes Gerät soll gespeicherte Passwörter nicht an einen eigenen Server schicken lassen können.
            if (Servers(node) != before)
            {
                Set(node, "publicOnly", Restricted(user) ? true : null);
                foreach (var secret in (string[])["accountPassword", "serverPassword"])
                    if (!asked.ContainsKey(secret)) Set(node, secret, null);
                Set(node, "perform", null);
                // In Regeln kann ein Passwort fest im Text stehen. Nur die mit dem Platzhalter bleiben.
                if (Get(node, "rules") is JsonArray rules)
                    foreach (var rule in rules.OfType<JsonObject>().Where(r => Get(r, "text")?.GetValue<string>().Contains("$passwort") != true).ToList())
                        rules.Remove(rule);
            }
        }, renames ? () => Move(user, network, name) : null);

        static string Servers(JsonObject node) => string.Join('|', new[] { "host", "port", "tls", "fallbacks" }.Select(k => Get(node, k)?.ToJsonString() ?? ""));
    }

    /// <summary>Beim Umbenennen ziehen Archiv, Dateien, Channels und Skripte mit.</summary>
    private void Move(string user, Network network, string to)
    {
        var from = network.Name;
        var (before, after) = (Storage.Folder(_dataFolder, user, from), Storage.Folder(_dataFolder, user, to));
        // Daten eines früher entfernten Netzes dürfen beim Umbenennen nicht verloren gehen.
        if (before != after && Directory.Exists(after))
            throw new InvalidDataException(T("Unter diesem Namen liegen noch Daten eines früheren Netzes. Nimm einen anderen Namen."));
        Stop(network);
        _users[user].Networks.Remove(from);
        if (before != after)
        {
            if (Directory.Exists(before)) Directory.Move(before, after);
            var scripts = Path.Combine(_dataFolder, "scripts", user.ToLowerInvariant());
            var (source, target) = (Path.Combine(scripts, from.ToLowerInvariant()), Path.Combine(scripts, to.ToLowerInvariant()));
            if (Directory.Exists(source) && !Directory.Exists(target)) Directory.Move(source, target);
            _store.Rename($"{user}/{from}".ToLowerInvariant(), $"{user}/{to}".ToLowerInvariant());
        }
    }

    /// <summary>Übernimmt die genannten Felder, alles andere bleibt, wie es ist.</summary>
    private static void Fill(JsonObject node, JsonObject asked)
    {
        foreach (var key in (string[])["host", "port", "tls", "fallbacks", "nick", "realName", "account", "accountPassword", "serverPassword", "autoOp", "opService", "opText", "away", "keepNick"])
            if (asked.ContainsKey(key)) Set(node, key, asked[key]?.DeepClone());
    }

    private static JsonNode? Get(JsonObject node, string key) => node.FirstOrDefault(p => p.Key.Equals(key, StringComparison.OrdinalIgnoreCase)).Value;

    private static void Set(JsonObject node, string key, JsonNode? value)
    {
        foreach (var old in node.Select(p => p.Key).Where(k => k.Equals(key, StringComparison.OrdinalIgnoreCase)).ToList()) node.Remove(old);
        if (value is not null) node[key] = value;
    }

    private static JsonObject NodeOf(JsonArray networks, string name) =>
        networks.OfType<JsonObject>().First(n => string.Equals(Get(n, "name")?.GetValue<string>(), name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Ändert die Netze eines Nutzers in der Datei und übernimmt sie. Ist das Ergebnis ungültig, bleibt alles, wie es war.</summary>
    /// <param name="before">Läuft, wenn das Ergebnis gültig ist, und vor dem Übernehmen.</param>
    private void Change(string user, Action<JsonArray> change, Action? before = null)
    {
        var path = ConfigPath ?? throw new InvalidDataException(T("Ungültige Anfrage"));
        using var locked = ConfigFile.Lock(path);
        var root = JsonNode.Parse(File.ReadAllText(path), documentOptions: new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })!.AsObject();
        var node = Get(root, "users")!.AsArray().OfType<JsonObject>().First(u => string.Equals(Get(u, "name")?.GetValue<string>(), user, StringComparison.OrdinalIgnoreCase));
        if (Get(node, "networks") is not JsonArray networks) node["networks"] = networks = [];
        change(networks);

        var text = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        var config = BouncerConfig.Parse(text);
        before?.Invoke();
        ConfigFile.Write(path, text + "\n");
        _configTime = File.GetLastWriteTimeUtc(path);
        Apply(config);
    }
}
