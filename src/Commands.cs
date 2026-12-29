namespace IrcClient.Bouncer;

/// <summary>Befehle an den Bouncer selbst, aus jedem Client: /msg *bouncer help</summary>
public static class Commands
{
    public const string Target = "*bouncer";

    /// <summary>Was schon geht, bevor es ein Netz gibt.</summary>
    public static IEnumerable<string> RunWithoutNetwork(BouncerServer server, string user, string fingerprint, string text) =>
        text.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.ToLowerInvariant() is "pair" or "devices" or "revoke"
            ? Run(server, user, null!, fingerprint, text)
            : [.. BouncerServer.ManageHelp, "pair: " + T("neues Gerät koppeln"), "devices: " + T("gekoppelte Geräte"), "revoke <name>: " + T("Gerät sperren")];

    public static IEnumerable<string> Run(BouncerServer server, string user, Network network, string fingerprint, string text)
    {
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (words.FirstOrDefault()?.ToLowerInvariant())
        {
            case "pair":
                if (!server.UsesTls) return [T("Koppeln geht nur mit TLS.")];
                return [T("Code zum Koppeln eines Geräts: {0} (einmal und 10 Minuten lang gültig)", server.Devices.CreateCode(user))];
            case "devices":
                var devices = server.Devices.List(user);
                if (devices.Count == 0) return [T("Es ist kein Gerät gekoppelt.")];
                return devices.Select(d => T("{0}, gekoppelt am {1}", d.Name, d.Added.ToString("yyyy-MM-dd")) + (d.Fingerprint == fingerprint ? T(" (dieses Gerät)") : ""));
            case "revoke" when words.Length == 2:
                if (server.Devices.Revoke(user, words[1]) is not { } gone) return [T("Ein Gerät mit diesem Namen gibt es nicht.")];
                server.Disconnect(gone.Fingerprint);
                return [T("{0} ist gesperrt und getrennt.", gone.Name)];
            // Von wem der Bouncer Dateien annimmt, während kein Gerät da ist. Gilt je Netz.
            case "accept" when words.Length == 1:
                var allowed = network.Inbox.Allowed();
                return [allowed.Count == 0 ? T("Ohne Gerät wird von niemandem etwas angenommen.") : T("Ohne Gerät angenommen von: {0}", string.Join(' ', allowed))];
            case "accept" when words.Length == 3 && words[1] is "add" or "remove":
                if (!network.Inbox.Allow(words[2], words[1] == "add")) return [T("Die Liste ist voll oder der Eintrag zu lang.")];
                return [words[1] == "add" ? T("{0} darf jetzt Dateien schicken.", words[2]) : T("{0} ist entfernt.", words[2])];
            case "scripts" when words.Length == 2 && words[1] == "reload":
                network.Scripts?.Reload();
                return [T("Die Skripte werden neu geladen.")];
            case "scripts" when words.Length == 3 && words[1] is "start" or "stop":
                if (network.Scripts is not { } runner) goto default;
                try { runner.SetActive(words[2], words[1] == "start"); }
                catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException) { return [ex.Message]; }
                return [words[1] == "start" ? T("{0} wird gestartet.", words[2]) : T("{0} ist angehalten.", words[2])];
            case "run" when words.Length >= 2:
                var channel = words[1].Length > 0 && "#&+!".Contains(words[1][0]) ? words[1] : "";
                var at = channel.Length > 0 ? 2 : 1;
                if (words.Length <= at) goto default;
                return network.Scripts?.Run(channel, words[at].TrimStart('/'), string.Join(' ', words[(at + 1)..])) == true ? [] : [T("Gerade laufen keine Skripte.")];
            case "scripts":
                var scripts = network.Scripts?.Status ?? [];
                return scripts.Count > 0 ? scripts : [T("Keine Skripte geladen. Lege sie auf dem Bouncer in {0} ab.", network.Scripts?.Folder ?? "")];
            case "files":
                var files = network.Inbox.Files();
                if (files.Count == 0) return [T("Der Eingang ist leer.")];
                return files.Select(f => T("{0} von {1}, {2} Bytes, {3}", f.Name, f.Sender.Split('!')[0], f.Size, f.Received.ToLocalTime().ToString("yyyy-MM-dd HH:mm")));
            default:
                return [.. BouncerServer.ManageHelp, "pair: " + T("neues Gerät koppeln"), "devices: " + T("gekoppelte Geräte"), "revoke <name>: " + T("Gerät sperren"),
                    "accept [add|remove <nick|nick!user@host|account:name>]: " + T("Dateien ohne Gerät annehmen"), "files: " + T("angenommene Dateien"), "scripts [reload|start <datei>|stop <datei>]: " + T("Skripte des Bouncers"), "run [#channel] <befehl> [text]: " + T("Befehl eines Skripts aufrufen")];
        }
    }
}
