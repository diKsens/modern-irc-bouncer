using System.Text.RegularExpressions;
using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>
/// Was der Bouncer übernimmt, wenn gerade kein Gerät dabei ist: abwesend melden und Channels schützen.
/// Den eigenen Nick holt er immer zurück. Die Regeln für den Schutz sind dieselben wie im Client.
/// </summary>
public sealed partial class Network
{
    /// <summary>So oft wird nach dem eigenen Nick gefragt.</summary>
    internal static TimeSpan NickCheck { get; set; } = TimeSpan.FromSeconds(60);

    private bool _autoAway, _manualAway;
    /// <summary>Antworten auf eigene Abfragen, die die Geräte nichts angehen.</summary>
    private int _awayReplies, _nickReplies;
    private string _desiredNick = "";
    private readonly Dictionary<(string Channel, string Host), Queue<DateTime>> _lines = [];
    private readonly Dictionary<string, Queue<DateTime>> _joins = [];
    private readonly HashSet<string> _locked = [];
    private readonly HashSet<string> _split = [];
    private CancellationToken _connected;

    // Ein Netsplit zeigt sich an zwei Servernamen als Grund.
    [GeneratedRegex(@"^\S+\.\S+ \S+\.\S+$")]
    private static partial Regex Netsplit();

    private void ResetCare(CancellationToken connection)
    {
        _connected = connection;
        _autoAway = _manualAway = false;
        _awayReplies = _nickReplies = 0;
        _lines.Clear();
        _joins.Clear();
        _locked.Clear();
        _split.Clear();
        ResetServices();
        _expected.Clear();
    }

    private void Post(string line) => _queue?.Writer.TryWrite(line);

    /// <summary>Meldet abwesend, sobald das letzte Gerät geht, und zurück, sobald wieder eines da ist.</summary>
    private void UpdateAway()
    {
        var text = _config.Away ?? T("Gerade nicht da");
        var away = !HasDevices;
        if (!_registered || _manualAway || text.Length == 0 || away == _autoAway) return;
        _autoAway = away;
        _awayReplies++;
        Post(away ? $"AWAY :{text}" : "AWAY");
    }

    /// <summary>Ob eine Antwort zu einer eigenen Abfrage gehört.</summary>
    private bool OnCareReply(IrcMessage m)
    {
        if (m.Command is "305" or "306" && _awayReplies > 0)
        {
            _awayReplies--;
            return true;
        }
        if (m.Command != "303" || _nickReplies == 0) return false;
        _nickReplies--;
        var taken = m.Last.Split(' ', StringSplitOptions.RemoveEmptyEntries).Any(n => _features.Same(n, _desiredNick));
        if (!taken && !IsMe(_desiredNick)) Post($"NICK {_desiredNick}");
        return true;
    }

    private async Task ReclaimNickAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(NickCheck);
            while (await timer.WaitForNextTickAsync(ct))
                lock (_gate)
                    if (_registered && _config.KeepNick && !IsMe(_desiredNick))
                    {
                        _nickReplies++;
                        Post($"ISON {_desiredNick}");
                    }
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Nach <see cref="Track"/>: Schutz vor Fluten und vor Join-Wellen. Läuft unter <see cref="_gate"/>.</summary>
    private void Guard(IrcMessage m)
    {
        if (m.Command == "QUIT" && Netsplit().IsMatch(m.Last) && m.Nick is { } gone)
        {
            if (_split.Count > 5000) _split.Clear();
            _split.Add(_features.Fold(gone));
        }
        if (!m.IsFromUser || IsMe(m.Nick)) return;
        var joining = m.Command == "JOIN";
        if (!joining && m.Command is not ("PRIVMSG" or "NOTICE")) return;
        var split = joining && _split.Remove(_features.Fold(m.Nick!));
        // Ist ein Gerät da, schützt dessen Client selbst.
        if (HasDevices || Find(joining ? m[0] : m[0].TrimStart([.. _features.PrefixSymbols])) is not { } room) return;
        if (_config.Guards.FirstOrDefault(g => _features.Same(g.Channel, room.Name)) is not { } guard || !IsOperator(room)) return;
        var channel = _features.Fold(room.Name);

        if (joining)
        {
            if (split || guard.Joins <= 0 || _locked.Contains(channel)) return;
            if (!_joins.TryGetValue(channel, out var joins)) _joins[channel] = joins = new();
            if (!IsTooMany(joins, guard.Joins, guard.JoinSeconds)) return;
            _locked.Add(channel);
            Post($"MODE {room.Name} +i");
            Later(guard.LockMinutes, room.Name, $"MODE {room.Name} -i", () => _locked.Remove(channel));
            return;
        }

        // Wer einen Rang hat, darf schnell schreiben. Ein Wechsel des Nicks setzt die Zählung nicht zurück.
        if (guard.Lines <= 0 || !room.Members.TryGetValue(_features.Fold(m.Nick!), out var member) || member.Modes.Length > 0) return;
        var userHost = HostOf(m.Prefix);
        if (_lines.Count > 5000) _lines.Clear();
        if (!_lines.TryGetValue((channel, userHost), out var times)) _lines[(channel, userHost)] = times = new();
        if (!IsTooMany(times, guard.Lines, guard.Seconds)) return;
        if (guard.BanMinutes > 0 && userHost.Split('@') is [_, { Length: > 0 } host])
        {
            Post($"MODE {room.Name} +b *!*@{host}");
            Later(guard.BanMinutes, room.Name, $"MODE {room.Name} -b *!*@{host}");
        }
        Post($"KICK {room.Name} {member.Nick} :Flood");
    }

    private bool IsOperator(Room room)
    {
        var needed = _features.PrefixModes.IndexOf('o');
        return room.Members.TryGetValue(_features.Fold(Nick), out var me)
            && me.Modes.Any(mode => _features.PrefixModes.IndexOf(mode) is >= 0 and var rank && rank <= needed);
    }

    private static bool IsTooMany(Queue<DateTime> times, int count, int seconds)
    {
        var now = DateTime.UtcNow;
        while (times.TryPeek(out var first) && now - first > TimeSpan.FromSeconds(seconds)) times.Dequeue();
        times.Enqueue(now);
        if (times.Count < count) return false;
        times.Clear();
        return true;
    }

    private async void Later(int minutes, string channel, string undo, Action? first = null)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(minutes), _connected);
            lock (_gate)
            {
                first?.Invoke();
                if (Find(channel) is { } room && IsOperator(room)) Post(undo);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log.Write(ex.ToString()); } // In async void beendete er sonst den ganzen Bouncer.
    }
}
