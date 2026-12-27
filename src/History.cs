using System.Globalization;
using Microsoft.Data.Sqlite;

namespace IrcClient.Bouncer;

/// <summary>
/// Mitschreiben, Nachliefern, Lesestand und Suche. Befehle und Antworten sind dieselben wie beim ZNC-Modul "modernirc",
/// dadurch kann der Client beide Bouncer gleich bedienen.
/// </summary>
public sealed partial class Network
{
    public const string Module = "*modernirc";
    private const int MaxHits = 200;
    private const int MaxWords = 10;
    private const int Around = 20;
    private const int NewDeviceLines = 50;
    private const int KnownDeviceLines = 500;

    private Archive? _archive;
    private bool _archiveFailed;

    /// <summary>Dienste und der Server: Nachrichten an sie und von ihnen enthalten oft Passwörter.</summary>
    private static bool IsSecretPartner(string name)
    {
        name = name.ToLowerInvariant();
        return name.Length == 0 || name[0] == '*' || name.Contains('@') || name.Contains('.') || name.EndsWith("serv") || name is "q" or "x";
    }

    /// <summary>Läuft unter <see cref="_gate"/>.</summary>
    private void Store(string target, string nick, string command, string text, string host = "")
    {
        var kind = command == "NOTICE" ? "notice" : "msg";
        if (text.StartsWith('\u0001'))
        {
            // Von allem CTCP ist nur /me eine Nachricht. Verschlüsseltes und Anfragen wären später wertlos.
            if (!text.StartsWith("\u0001ACTION ", StringComparison.Ordinal)) return;
            (kind, text) = ("action", text["\u0001ACTION ".Length..].TrimEnd('\u0001'));
        }
        if (text.Length == 0 || (!_features.IsChannel(target) && IsSecretPartner(target))) return;
        Try(archive => archive.Add(target, nick, host, kind, text));
    }

    /// <summary>Ein volles oder kaputtes Archiv darf den Chat nicht aufhalten.</summary>
    private void Try(Action<Archive> action)
    {
        if (_archive is null) return;
        try { action(_archive); }
        catch (SqliteException ex)
        {
            if (_archiveFailed) return;
            _archiveFailed = true;
            Log.Write($"{_id}: {T("Das Archiv geht nicht: {0}", ex.Message)}");
            foreach (var client in _clients) client.Notice(Nick, T("Das Archiv geht nicht: {0}", ex.Message));
        }
    }

    /// <summary>Schickt, was das Gerät verpasst hat. Läuft unter <see cref="_gate"/>.</summary>
    private void Replay(ClientConnection client) => Try(archive =>
    {
        var seen = archive.Seen(client.DeviceId);
        foreach (var m in archive.Since(seen ?? 0, seen is null ? NewDeviceLines : KnownDeviceLines))
        {
            var isChannel = _features.IsChannel(m.Target);
            if (isChannel && !_wanted.Keys.Any(c => _features.Same(c, m.Target))) continue;
            var time = DateTimeOffset.FromUnixTimeMilliseconds(m.Time);
            var text = client.HasServerTime ? m.Text : $"[{time.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture)}] {m.Text}";
            if (m.Kind == "action") text = $"\u0001ACTION {text}\u0001";
            // Mit der echten Adresse, an ihr erkennt der Client z. B. die Gegenseite bei DCC.
            var from = IsMe(m.Nick) ? Self : $"{m.Nick}!{(m.Host.Length > 0 ? m.Host : $"{m.Nick}@{ServerName}")}";
            // Private Nachrichten anderer gehen an mich, meine eigenen an das Gegenüber.
            var target = isChannel || IsMe(m.Nick) ? m.Target : Nick;
            client.Send($":{from} {(m.Kind == "notice" ? "NOTICE" : "PRIVMSG")} {target} :{text}", time);
        }
        client.CaughtUp = true;
    });

    private void Reply(ClientConnection client, string text) => client.Send($":{Module}!modernirc@{ServerName} PRIVMSG {Nick} :{text}");

    /// <summary>Befehle an "*modernirc". Läuft unter <see cref="_gate"/>.</summary>
    private void Ask(ClientConnection client, string command)
    {
        var words = command.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var verb = words.FirstOrDefault() ?? "";
        if (verb == "RELAY")
        {
            OnRelayCommand(client, command);
            return;
        }
        if (verb == "HELLO" && words.Length == 2 && words[1] == "2" && _relay.IsEnabled)
        {
            client.UsesRelay = true;
            Reply(client, "RELAY ON");
        }
        if (_archive is null) client.Notice(Nick, T("Es gibt kein Archiv."));

        Try(archive =>
        {
            if (verb == "HELLO")
            {
                Reply(client, "HELLO 3");
                foreach (var (target, time) in archive.Marks()) Reply(client, $"READ {time} {target}");
            }
            else if (verb == "READ" && words.Length == 2)
            {
                // Die Zeit setzt der Bouncer, so spielt die Uhr der Geräte keine Rolle.
                var time = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                archive.Mark(words[1], time);
                foreach (var other in _clients.Where(c => c != client)) Reply(other, $"READ {time} {words[1]}");
            }
            // SEARCH <Anfrage> <Höchstzahl> <Gespräch oder *> <Wörter>
            else if (verb == "SEARCH" && words.Length >= 5 && Number(words[1], out _) && Number(words[2], out var most))
            {
                var limit = (int)Math.Clamp(most, 1, MaxHits);
                // Ein Treffer mehr zeigt, ob es noch ältere gibt.
                SendHits(client, words[1], limit, archive.Search([.. words.Skip(4).Take(MaxWords)], words[3] == "*" ? "" : words[3], limit + 1));
            }
            else if (verb == "AROUND" && words.Length == 3 && Number(words[1], out _) && Number(words[2], out var id))
                SendHits(client, words[1], 2 * Around + 1, archive.Around(id, Around));
            // BEFORE <Anfrage> <Höchstzahl> <Gespräch> <Zeit> <Nummer>, die Antwort beginnt mit der neuesten.
            else if (verb == "BEFORE" && words.Length == 6 && Number(words[1], out _) && Number(words[2], out var page) && Number(words[4], out var before) && Number(words[5], out var last))
            {
                var limit = (int)Math.Clamp(page, 1, MaxHits);
                SendHits(client, words[1], limit, archive.Before(words[3], before, last, limit + 1));
            }
            else Settings(client, archive, verb.ToLowerInvariant(), words.Skip(1).ToArray());
        });

        static bool Number(string text, out long number) => long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number);
    }

    private void SendHits(ClientConnection client, string request, int limit, List<Message> rows)
    {
        foreach (var m in rows.Take(limit)) Reply(client, $"HIT {request} {m.Id} {m.Time} {m.Target} {m.Nick} {m.Kind} {m.Text}");
        Reply(client, $"END {request} {(rows.Count > limit ? 1 : 0)}");
    }

    private void Settings(ClientConnection client, Archive archive, string verb, string[] args)
    {
        void Say(string text) => client.Send($":{Module}!modernirc@{ServerName} NOTICE {Nick} :{text}");
        switch (verb)
        {
            case "status":
                var (count, oldest) = archive.Status();
                var days = archive.Setting("days", "0");
                Say(T("Archiv {0}: {1} Nachrichten seit {2}, Aufbewahrung {3}. Ausgenommen: {4}",
                    archive.Setting("off").Length > 0 ? T("aus") : T("an"), count,
                    oldest is { } time ? DateTimeOffset.FromUnixTimeMilliseconds(time).ToString("yyyy-MM-dd") : "-",
                    days == "0" ? T("unbegrenzt") : T("{0} Tage", days), string.Join(' ', archive.Excluded().Order())));
                break;
            case "on" or "off" when args.Length == 0:
                archive.Set("off", verb == "off" ? "1" : "");
                Say(verb == "off" ? T("Archiv ist aus.") : T("Archiv ist an."));
                break;
            case "keep" when args.Length == 1 && args[0].Length < 6 && args[0].All(char.IsAsciiDigit):
                archive.Set("days", args[0]);
                archive.Prune();
                Say(T("Aufbewahrung: {0}", args[0] == "0" ? T("unbegrenzt") : T("{0} Tage", args[0])));
                break;
            case "exclude" or "include" when args.Length == 1:
                var excluded = archive.Excluded();
                if (verb == "exclude") excluded.Add(args[0].ToLowerInvariant());
                else excluded.Remove(args[0].ToLowerInvariant());
                archive.Set("excluded", string.Join(' ', excluded));
                Say(verb == "exclude" ? T("{0} kommt nicht mehr ins Archiv.", args[0]) : T("{0} kommt wieder ins Archiv.", args[0]));
                break;
            default:
                Say("status, on, off, keep <days> (0 = ∞), exclude <#channel|nick>, include <#channel|nick>");
                break;
        }
    }
}
