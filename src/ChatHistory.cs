using System.Globalization;
using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>IRCv3 "draft/chathistory" und "draft/read-marker" aus dem Archiv.</summary>
public sealed partial class Network
{
    private const int MaxHistory = 200;
    private int _batch;

    private static string Stamp(long time) => DateTimeOffset.FromUnixTimeMilliseconds(time).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    private static bool TryStamp(string text, out long time)
    {
        time = 0;
        if (!text.StartsWith("timestamp=", StringComparison.Ordinal)
            || !DateTimeOffset.TryParse(text["timestamp=".Length..], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed)) return false;
        time = parsed.ToUnixTimeMilliseconds();
        return true;
    }

    /// <summary>"CHATHISTORY …" eines Geräts. Läuft unter <see cref="_gate"/>.</summary>
    private void OnChatHistory(ClientConnection client, IrcMessage m)
    {
        var verb = m[0].ToUpperInvariant();
        void Fail(string code, string text) => client.Send($":{ServerName} FAIL CHATHISTORY {code} {(verb.Length > 0 ? verb : "*")} :{text}");

        var parameters = verb switch { "BETWEEN" => 5, "TARGETS" => 4, "BEFORE" or "AFTER" or "LATEST" or "AROUND" => 4, _ => 0 };
        if (parameters == 0 || m.Parameters.Count != parameters || !int.TryParse(m.Last, NumberStyles.None, CultureInfo.InvariantCulture, out var limit) || limit <= 0)
        {
            Fail("INVALID_PARAMS", T("Ungültige Anfrage"));
            return;
        }
        if (_archive is null)
        {
            Fail("MESSAGE_ERROR", T("Es gibt kein Archiv."));
            return;
        }
        limit = Math.Min(limit, MaxHistory);

        if (verb == "TARGETS")
        {
            if (!TryStamp(m[1], out var one) || !TryStamp(m[2], out var two))
            {
                Fail("INVALID_PARAMS", T("Ungültige Anfrage"));
                return;
            }
            Try(archive => Batch(client, "draft/chathistory-targets", "", end: false, tag =>
            {
                foreach (var (target, time) in archive.Targets(Math.Min(one, two), Math.Max(one, two), limit))
                    client.Send($":{ServerName} CHATHISTORY TARGETS {target} {Stamp(time)}", tags: tag);
            }));
            return;
        }

        Try(archive =>
        {
            var name = m[1];
            // Eine Stelle ist eine Zeit oder die Kennung einer Nachricht. "after" sagt, ob bei einer Zeit alles mit genau dieser Zeit davor liegt.
            (long Time, long Id)? Point(string text, bool after) =>
                TryStamp(text, out var time) ? (time, after ? long.MaxValue : 0)
                : text.StartsWith("msgid=", StringComparison.Ordinal) ? archive.Find(name, text["msgid=".Length..]) : null;

            List<Message> rows;
            var more = false;
            // Eine Zeile mehr zeigt, ob es noch weitere gibt.
            List<Message> Page((long, long)? low, (long, long)? high, int count, bool newest)
            {
                var found = archive.Range(name, low, high, count + 1, newest);
                if (found.Count > count)
                {
                    more = true;
                    found.RemoveAt(found.Count - 1);
                }
                if (newest) found.Reverse();
                return found;
            }

            var first = m[2] == "*" && verb == "LATEST" ? null : Point(m[2], after: verb is "AFTER" or "LATEST");
            if (first is null && !(m[2] == "*" && verb == "LATEST"))
            {
                Fail("INVALID_PARAMS", T("Ungültige Anfrage"));
                return;
            }
            switch (verb)
            {
                case "LATEST": rows = Page(first, null, limit, newest: true); break;
                case "BEFORE": rows = Page(null, first, limit, newest: true); break;
                case "AFTER": rows = Page(first, null, limit, newest: false); break;
                case "AROUND":
                    var half = limit / 2;
                    var (time, id) = first!.Value;
                    rows = Page(null, (time, id), half, newest: true);
                    rows.AddRange(Page((time, id - 1), null, limit - half, newest: false));
                    break;
                default:
                    if (Point(m[3], after: false) is not { } second)
                    {
                        Fail("INVALID_PARAMS", T("Ungültige Anfrage"));
                        return;
                    }
                    var forward = first!.Value.CompareTo(second) < 0;
                    // Bei Zeiten gehört genau diese Zeit auf beiden Seiten nicht dazu.
                    var low = Point(forward ? m[2] : m[3], after: true)!.Value;
                    var high = Point(forward ? m[3] : m[2], after: false)!.Value;
                    rows = Page(low, high, limit, newest: !forward);
                    break;
            }

            Batch(client, "chathistory", name, end: !more, tag =>
            {
                foreach (var row in rows) SendStored(client, row, tag);
            });
            SendReactions(client, rows);
        });
    }

    private void Batch(ClientConnection client, string type, string target, bool end, Action<string[]> content)
    {
        if (!client.Has("batch"))
        {
            content([]);
            return;
        }
        var reference = $"h{++_batch}";
        client.Send($":{ServerName} BATCH +{reference} {type} {target}".TrimEnd(), tags: end && client.Has("message-tags") ? ["draft/chathistory-end"] : null);
        content([$"batch={reference}"]);
        client.Send($":{ServerName} BATCH -{reference}");
    }

    /// <summary>Eine Nachricht aus dem Archiv, mit ihrer Zeit und Kennung.</summary>
    private void SendStored(ClientConnection client, Message m, string[] extra)
    {
        var time = DateTimeOffset.FromUnixTimeMilliseconds(m.Time);
        var text = client.HasServerTime ? m.Text : $"[{time.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture)}] {m.Text}";
        if (m.Kind == "action") text = $"\u0001ACTION {text}\u0001";
        var isChannel = _features.IsChannel(m.Target);
        // Mit der echten Adresse, an ihr erkennt der Client z. B. die Gegenseite bei DCC.
        var from = IsMe(m.Nick) ? Self : $"{m.Nick}!{(m.Host.Length > 0 ? m.Host : $"{m.Nick}@{ServerName}")}";
        // Ein Topic, das sich ohne das Gerät geändert hat, kommt als die Zeile, die es damals war.
        if (m.Kind == "topic")
        {
            client.Send($":{from} TOPIC {m.Target} :{m.Text}", time, extra);
            return;
        }
        // Private Nachrichten anderer gehen an mich, meine eigenen an das Gegenüber.
        var target = isChannel || IsMe(m.Nick) ? m.Target : Nick;
        client.Send($":{from} {(m.Kind == "notice" ? "NOTICE" : "PRIVMSG")} {target} :{text}", time,
            client.Has("message-tags") ? [.. extra, $"msgid={m.MessageId}"] : extra);
    }

    // ---- Lesestand ----

    /// <summary>"MARKREAD ziel [timestamp=…]". Läuft unter <see cref="_gate"/>.</summary>
    private void OnMarkRead(ClientConnection client, IrcMessage m)
    {
        var target = m[0];
        long time = 0;
        if (target.Length == 0 || target.StartsWith(':') || target.Contains(' ') || (m.Parameters.Count > 1 && !TryStamp(m[1], out time)))
        {
            client.Send($":{ServerName} FAIL MARKREAD {(target.Length == 0 ? "NEED_MORE_PARAMS" : "INVALID_PARAMS")} :{T("Ungültige Anfrage")}");
            return;
        }
        if (_archive is null)
        {
            client.Send($":{ServerName} FAIL MARKREAD INTERNAL_ERROR {target} :{T("Es gibt kein Archiv.")}");
            return;
        }
        Try(archive =>
        {
            // Der Stand geht nur vorwärts und nie in die Zukunft.
            time = Math.Min(time, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            if (m.Parameters.Count > 1 && time > (archive.MarkOf(target) ?? 0))
            {
                archive.Mark(target, time);
                Tell(client, target, time);
            }
            else SendMark(client, target, archive.MarkOf(target));
        });
    }

    private void SendMark(ClientConnection client, string target, long? time) =>
        client.Send($":{ServerName} MARKREAD {target} {(time is { } t ? "timestamp=" + Stamp(t) : "*")}");

    /// <summary>Gibt einen neuen Lesestand an alle Geräte weiter, je nachdem, welche Sprache sie dafür sprechen.</summary>
    private void Tell(ClientConnection source, string target, long time)
    {
        foreach (var client in _clients)
        {
            if (client.Has("draft/read-marker")) SendMark(client, target, time);
            else if (client.UsesModule && client != source) Reply(client, $"READ {time} {target}");
        }
    }
}
