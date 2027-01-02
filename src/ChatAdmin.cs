using System.Text.Json;
using System.Text.Json.Nodes;

namespace IrcClient.Bouncer;

/// <summary>
/// Dieselbe Verwaltung als Befehle an *bouncer, wie man sie von ZNC kennt. Sie laufen über <see cref="Handle"/>,
/// es gelten also dieselben Regeln wie für das Fenster im Client. Antworten nennen nie ein Passwort.
/// </summary>
public sealed partial class BouncerServer
{
    /// <returns>Die Antwort, oder null, wenn der Befehl keine Verwaltung ist.</returns>
    internal IReadOnlyList<string>? Manage(ClientConnection client, Network? current, string nick, string text)
    {
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0) return null;
        try
        {
            lock (_change)
            {
                if (current is not null || words[0].ToLowerInvariant() is "addnetwork" or "networks" or "available") return Command(client, current, nick, text, words);
                // Ohne Netz gibt es nichts einzustellen.
                return words[0].ToLowerInvariant() is "status" or "delnetwork" or "rename" or "setserver" or "addserver" or "delserver"
                    or "set" or "unset" or "away" or "autoop" or "join" or "part" or "reconnect" or "jump" ? [T("Noch kein Netz eingerichtet. Lege zuerst eines mit addnetwork an.")] : null;
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or InvalidOperationException or FormatException)
        {
            return [ex.Message];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Write(ex.Message);
            return [T("Der Bouncer konnte nicht speichern: {0}", ex.Message)];
        }
    }

    private IReadOnlyList<string>? Command(ClientConnection client, Network? current, string nick, string text, string[] words)
    {
        var command = words[0].ToLowerInvariant();
        var count = words.Length - 1;
        // Nach dem Umbenennen oder Neuladen zählt, was jetzt gilt.
        JsonObject Now() => current!.Describe();
        void Do(string op, params (string Key, JsonNode? Value)[] fields)
        {
            var asked = new JsonObject { ["op"] = op, ["network"] = current?.Name };
            foreach (var (key, value) in fields) asked[key] = value;
            Handle(client, asked);
        }
        // Ändert sich die Adresse, verwirft SetNetwork gespeicherte Passwörter. Das muss man erfahren.
        List<string> Server(params (string Key, JsonNode? Value)[] fields)
        {
            var before = Now();
            Do("setNetwork", fields);
            var after = Now();
            var lost = new[] { "hasAccountPassword", "hasServerPassword" }.Any(k => (bool)before[k]! && !(bool)after[k]!);
            List<string> answer = [T("Gespeichert, der Bouncer verbindet neu.")];
            if (lost) answer.Add(T("Die Adresse hat sich geändert, deshalb sind die gespeicherten Passwörter gelöscht. Setze sie mit set password neu."));
            if ((int)after["commands"]! < (int)before["commands"]!) answer.Add(T("Eigene Befehle und Regeln ohne $passwort sind ebenfalls entfernt."));
            return answer;
        }
        JsonArray Fallbacks() => (JsonArray)Now()["fallbacks"]!.DeepClone();
        List<string> Saved() => [T("Gespeichert.")];

        switch (command)
        {
            case "available" when count == 0:
                var offered = Offered();
                return offered.Count == 0 ? [T("Es steht noch kein Netz zur Auswahl.")]
                    : [.. offered.Select(n => $"{n.Name}: {n.Host}:{(n.Tls ? "+" : "")}{n.Port}")];
            // Ohne Serveradresse ist es eine Auswahl, mehr geht für andere als den Admin nicht.
            case "addnetwork" when count is 1 or 2 && (count == 1 || !IsAdmin(client.Account)):
                Do("addNetwork", [("network", words[1]), ("nick", words.ElementAtOrDefault(2) ?? current?.Nick ?? nick)]);
                return [T("{0} ist angelegt. Im Client legst du dafür einen Eintrag mit dem Konto {1}/{0} an.", words[1], client.Account)];
            case "networks" when count == 0:
                return _users[client.Account].Networks.Values.Select(n => Summary(n.Describe())).ToList();
            case "status" when count == 0:
                var now = Now();
                return
                [
                    Summary(now),
                    T("Nick {0}, Channels: {1}", (string)now["nick"]!, Names(now["channels"]!, c => (string)c!["name"]!)),
                    T("Ersatzserver: {0}", Names(now["fallbacks"]!, Address)),
                    T("Auto-OP: {0} (fragt {1} mit „{2}“)", Names(now["autoOp"]!, c => (string)c!), (string)now["opService"]!, (string)now["opText"]!),
                    T("Abwesend ohne Gerät: {0}", (string?)now["away"] switch { null => T("Standardtext"), "" => T("aus"), var away => away }),
                ];
            case "addnetwork" when count is >= 2 and <= 4:
                var (port, tls) = PortWord(words.ElementAtOrDefault(3));
                Do("addNetwork", ("network", words[1]), ("host", words[2]), ("port", port), ("tls", tls), ("nick", words.ElementAtOrDefault(4) ?? current?.Nick ?? nick));
                return [tls ? T("{0} ist angelegt, mit TLS. Im Client legst du dafür einen Eintrag mit dem Konto {1}/{0} an.", words[1], client.Account)
                    : T("{0} ist angelegt, ohne TLS. Im Client legst du dafür einen Eintrag mit dem Konto {1}/{0} an.", words[1], client.Account)];
            case "delnetwork" when count == 1:
                Do("removeNetwork", ("network", words[1]));
                return [T("{0} ist entfernt. Archiv und Dateien bleiben auf dem Bouncer liegen.", words[1])];
            case "rename" when count == 1:
                Do("setNetwork", ("newName", words[1]));
                return Saved();
            case "setserver" when count is 1 or 2:
                var (main, secure) = PortWord(words.ElementAtOrDefault(2));
                return Server(("host", words[1]), ("port", main), ("tls", secure));
            case "addserver" when count is 1 or 2:
                var (spare, encrypted) = PortWord(words.ElementAtOrDefault(2));
                var more = Fallbacks();
                more.Add((JsonNode)new JsonObject { ["host"] = words[1], ["port"] = spare, ["tls"] = encrypted });
                return Server(("fallbacks", more));
            case "delserver" when count is 1 or 2:
                var all = Fallbacks();
                var only = count == 2 ? PortWord(words[2]).Port : (int?)null;
                var kept = new JsonArray([.. all.Where(f => !((string)f!["host"]!).Equals(words[1], StringComparison.OrdinalIgnoreCase) || only is { } p && (int)f["port"]! != p).Select(f => f!.DeepClone())]);
                if (kept.Count == all.Count) return [T("Diesen Ersatzserver gibt es nicht.")];
                return Server(("fallbacks", kept));
            case "set" when count >= 1:
                var parts = text.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
                var value = parts.Length == 3 ? parts[2] : "";
                string? field = words[1].ToLowerInvariant() switch
                {
                    "nick" => "nick", "realname" => "realName", "account" => "account", "password" => "accountPassword",
                    "serverpassword" => "serverPassword", "opservice" => "opService", "optext" => "opText", "keepnick" => "keepNick", _ => null,
                };
                if (field is null) goto default;
                if (value.Length == 0 || field == "keepNick" && value is not ("on" or "off")) goto default;
                Do("setNetwork", (field, field == "keepNick" ? JsonValue.Create(value == "on") : JsonValue.Create(value)));
                return Saved();
            case "unset" when count == 1:
                string? removed = words[1].ToLowerInvariant() switch
                {
                    "password" => "accountPassword", "serverpassword" => "serverPassword", "account" => "account", "realname" => "realName", _ => null,
                };
                if (removed is null) goto default;
                Do("setNetwork", (removed, null));
                return [T("Gelöscht.")];
            case "away" when count >= 1:
                var message = text.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries)[1].Trim();
                Do("setNetwork", ("away", message.ToLowerInvariant() switch { "off" => JsonValue.Create(""), "default" => null, _ => JsonValue.Create(message) }));
                return Saved();
            case "autoop" when count == 2 && words[1] is "add" or "remove":
                var channels = ((JsonArray)Now()["autoOp"]!).Select(c => (string)c!).Where(c => !c.Equals(words[2], StringComparison.OrdinalIgnoreCase)).ToList();
                if (words[1] == "add") channels.Add(words[2]);
                Do("setNetwork", ("autoOp", new JsonArray([.. channels.Select(c => (JsonNode)JsonValue.Create(c))])));
                return Saved();
            case "join" when count is 1 or 2:
                Do("join", ("channel", words[1]), ("key", words.ElementAtOrDefault(2) ?? ""));
                return [T("Der Bouncer betritt {0} und merkt ihn sich.", words[1])];
            case "part" when count == 1:
                Do("part", ("channel", words[1]));
                return [T("Der Bouncer verlässt {0}.", words[1])];
            case "reconnect" or "jump" when count == 0:
                Do("reconnect");
                return [T("Der Bouncer verbindet neu.")];
            default:
                // Bekannter Befehl, falsch benutzt: die Hilfe zeigen. Alles andere übernimmt Commands.
                return command is "networks" or "status" or "available" or "addnetwork" or "delnetwork" or "rename" or "setserver" or "addserver" or "delserver"
                    or "set" or "unset" or "away" or "autoop" or "join" or "part" or "reconnect" or "jump" ? ManageHelp : null;
        }
    }

    internal static IReadOnlyList<string> ManageHelp =>
    [
        "networks, status: " + T("Netze und Stand anzeigen"),
        "available, addnetwork <name> [nick]: " + T("Netze zur Auswahl zeigen und eines davon anlegen"),
        "addnetwork <name> <host> [[+]port] [nick], rename <name>: " + T("Neue Netze, nur für den Admin, +port steht für TLS"),
        "delnetwork <name>: " + T("Netz entfernen"),
        "setserver <host> [[+]port], addserver <host> [[+]port], delserver <host> [port]: " + T("Server und Ersatzserver, nur für den Admin"),
        "join <#channel> [key], part <#channel>, reconnect: " + T("Channels und Verbindung"),
        "autoop add|remove <#channel>: " + T("Operator holen lassen"),
        "away <text>|off|default: " + T("Abwesenheit, solange kein Gerät da ist"),
        "set nick|realname|account|password|serverpassword|opservice|optext|keepnick <wert>: " + T("Einstellungen dieses Netzes"),
        "unset password|serverpassword|account|realname: " + T("Gespeichertes löschen"),
    ];

    /// <summary>Wie bei ZNC: "+6697" mit TLS, "6667" ohne. Ohne Angabe 6697 mit TLS.</summary>
    private static (int Port, bool Tls) PortWord(string? word)
    {
        if (word is null) return (6697, true);
        var tls = word.StartsWith('+');
        return int.TryParse(tls ? word[1..] : word, out var port) && port is > 0 and < 65536 ? (port, tls) : throw new InvalidDataException(T("Ungültiger Port."));
    }

    private static string Address(JsonNode? server) => $"{(string)server!["host"]!}:{((bool)server["tls"]! ? "+" : "")}{(int)server["port"]!}";

    private static string Summary(JsonObject network) => (bool)network["online"]!
        ? T("{0}: {1}, verbunden", (string)network["name"]!, Address(network))
        : T("{0}: {1}, nicht verbunden", (string)network["name"]!, Address(network));

    private static string Names(JsonNode list, Func<JsonNode?, string> name) => ((JsonArray)list).Count > 0 ? string.Join(' ', ((JsonArray)list).Select(name)) : "-";
}
