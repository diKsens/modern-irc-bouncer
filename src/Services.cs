using System.Text.RegularExpressions;
using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>
/// Anmeldung bei Diensten und Operator über ChanServ, Q und ähnliche, auch ohne Gerät.
/// Diese Zeilen gehen nur ans Netz, sie werden weder gespeichert noch an Geräte gegeben.
/// </summary>
public sealed partial class Network
{
    /// <summary>In Tests kürzer.</summary>
    internal static TimeSpan RuleSecond { get; set; } = TimeSpan.FromSeconds(1);
    /// <summary>So lange hat der Server Zeit, den Rang selbst zu vergeben, bevor gefragt wird.</summary>
    internal static TimeSpan OpDelay { get; set; } = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan OpWindow = TimeSpan.FromMinutes(10);
    /// <summary>Öfter wird je Channel in <see cref="OpWindow"/> nicht gefragt, sonst entstünde ein Kampf um den Rang.</summary>
    private const int MaxOpRequests = 3;

    private bool _saslDone;
    private readonly Dictionary<string, Queue<DateTime>> _opRequests = [];
    private readonly HashSet<string> _opPending = [];

    [GeneratedRegex(@"^/!?(?:raw|quote) +(.+)$", RegexOptions.IgnoreCase)]
    private static partial Regex RawCommand();

    [GeneratedRegex(@"\[\$konto\] ?|\$(?:me|konto|passwort|chan)\b")]
    private static partial Regex Placeholder();

    /// <summary>Die Zeile hinter /raw oder /quote, sonst null.</summary>
    internal static string? RawLine(string text) => RawCommand().Match(text) is { Success: true } match ? match.Groups[1].Value : null;

    /// <summary>Wie im Client, in einem Durchgang, damit ein Passwort wie "a$me" unverändert bleibt.</summary>
    /// <param name="secrets">Ohne sie bleibt $passwort leer, etwa in opText, den jedes Gerät ändern darf.</param>
    private string Fill(string text, string channel = "", bool secrets = true) => Placeholder().Replace(text, m => m.Value switch
    {
        "$me" => Nick,
        "$chan" => channel,
        "$konto" => _config.Account.Length > 0 ? _config.Account : _config.Nick,
        "$passwort" => secrets ? _config.AccountPassword : "",
        _ => _config.Account.Length > 0 ? _config.Account + (m.Value.EndsWith(' ') ? " " : "") : "",
    });

    private void ResetServices()
    {
        _saslDone = false;
        _opRequests.Clear();
        _opPending.Clear();
    }

    /// <summary>Nach der Begrüßung: erst die Dienste, dann die Channels.</summary>
    private async Task StartOnNetworkAsync(CancellationToken ct)
    {
        try
        {
            foreach (var command in _config.Perform) Post(command);
            await RunRulesAsync(afterJoin: false, ct);
            lock (_gate)
            {
                UpdateAway();
                foreach (var (channel, key) in _wanted) Post(key.Length > 0 ? $"JOIN {channel} {key}" : $"JOIN {channel}");
            }
            await RunRulesAsync(afterJoin: true, ct);
        }
        catch (OperationCanceledException) { }
    }

    private async Task RunRulesAsync(bool afterJoin, CancellationToken ct)
    {
        foreach (var rule in _config.Rules.Where(r => r.Enabled && r.AfterJoin == afterJoin))
        {
            ct.ThrowIfCancellationRequested();
            bool sent;
            lock (_gate) sent = Run(rule);
            if (sent && rule.WaitSeconds > 0) await Task.Delay(rule.WaitSeconds * RuleSecond, ct);
        }
    }

    /// <returns>Ob etwas gesendet wurde.</returns>
    private bool Run(ConnectRule rule)
    {
        if (rule.NeedsPassword)
        {
            // Schon per SASL angemeldet, oder der Server hat das Passwort gerade abgelehnt.
            if (_saslDone) return false;
            if (_config.AccountPassword.Length == 0)
            {
                Log.Write($"{_id}: {T("Regel „{0}“ übersprungen, weil accountPassword fehlt.", rule.Name)}");
                return false;
            }
        }
        Post(rule.Target.Length > 0 ? $"PRIVMSG {rule.Target} :{Fill(rule.Text)}" : Fill(RawLine(rule.Text)!));
        return true;
    }

    /// <summary>Nach <see cref="Track"/>, unter <see cref="_gate"/>.</summary>
    private void WatchServices(IrcMessage m, bool regainedNick)
    {
        // Nach dem Zurückholen des Nicks noch einmal anmelden, sonst nimmt ihn NickServ wieder weg.
        if (regainedNick)
            foreach (var rule in _config.Rules.Where(r => r.Enabled && r.NeedsPassword).ToList()) Run(rule);

        if (m.Command == "366") RequestOp(m[1]);
        // Wer sich selbst den Rang nimmt, will das so.
        else if (m.Command == "MODE" && m[1].Contains('-') && !IsMe(m.Nick)) RequestOp(m[0]);
    }

    /// <summary>Eine Anmeldung später als gedacht: jetzt klappt es vielleicht mit dem Operator.</summary>
    private void OnLoggedIn()
    {
        foreach (var room in _rooms.Values.ToList()) RequestOp(room.Name);
    }

    private async void RequestOp(string channel)
    {
        var key = _features.Fold(channel);
        if (!_config.AutoOp.Any(c => _features.Same(c, channel)) || !_opPending.Add(key)) return;
        var ct = _connected;
        try
        {
            // Ein zweiter Versuch, falls der Dienst uns beim ersten noch nicht erkannt hat.
            foreach (var wait in (TimeSpan[])[OpDelay, OpDelay * 6])
            {
                await Task.Delay(wait, ct);
                lock (_gate)
                {
                    if (!_registered || Find(channel) is not { } room || IsOperator(room)) break;
                    if (!_opRequests.TryGetValue(key, out var times)) _opRequests[key] = times = new();
                    while (times.TryPeek(out var first) && DateTime.UtcNow - first > OpWindow) times.Dequeue();
                    if (times.Count >= MaxOpRequests) break;
                    times.Enqueue(DateTime.UtcNow);
                    Post($"PRIVMSG {_config.OpService} :{Fill(_config.OpText, room.Name, secrets: false)}");
                }
            }
        }
        catch (OperationCanceledException) { return; } // Die nächste Verbindung beginnt von vorn.
        catch (Exception ex) { Log.Write(ex.ToString()); } // In async void beendete er sonst den ganzen Bouncer.
        lock (_gate)
            if (ct == _connected) _opPending.Remove(key);
    }
}
