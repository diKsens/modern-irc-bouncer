using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>Ein Gerät, das sich am Bouncer anmeldet. Gesendet wird über eine Warteschlange, damit niemand die anderen aufhält.</summary>
public sealed partial class ClientConnection(Stream stream, IPAddress remote, string fingerprint, BouncerServer server, (Network Network, string Secret)? script = null)
{
    /// <summary>Die Skripte des Bouncers hängen wie ein Gerät am Netz, zählen aber nicht als eines.</summary>
    public bool IsScript => script is not null;
    private const int MaxLine = 8192;
    /// <summary>Mehr braucht keine Anmeldung. Sonst ließe sich ohne Passwort mit Antworten der Speicher füllen.</summary>
    private const int MaxRegistrationLines = 64;
    private const int MaxPingEcho = 200;
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);
    private const int Backlog = 20_000;
    private static readonly TimeSpan RegistrationLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan IdleLimit = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan PingAfter = TimeSpan.FromMinutes(3);

    private readonly Channel<string> _outgoing = Channel.CreateBounded<string>(Backlog);
    private readonly CancellationTokenSource _closed = new();
    private readonly CancellationTokenSource _leaving = new();
    private readonly StringBuilder _sasl = new();
    private readonly HashSet<string> _caps = new(StringComparer.Ordinal);
    private bool _negotiating;
    private string _pass = "";
    private string _nick = "";
    private string _user = "";
    private (string Login, string Password)? _saslLogin;
    private string _mechanism = "";
    private string _account = "";

    public string Fingerprint => fingerprint;
    public bool HasServerTime => Has("server-time");
    /// <summary>Ob das Gerät diese IRCv3-Fähigkeit angefordert hat.</summary>
    public bool Has(string capability) => _caps.Contains(capability);
    /// <summary>Ob das Gerät sich bei "*modernirc" gemeldet hat.</summary>
    public bool UsesModule { get; set; }
    /// <summary>Unter diesem Namen merkt sich der Bouncer, was das Gerät schon hat.</summary>
    public string DeviceId { get; private set; } = "";
    /// <summary>Ob das Gerät alles Verpasste bekommen hat.</summary>
    public bool CaughtUp { get; set; }
    /// <summary>Ob das Gerät DCC über das Relais abwickelt.</summary>
    public bool UsesRelay { get; set; }

    /// <summary>Ob das Gerät später angebotene Fähigkeiten versteht (CAP 302).</summary>
    public bool TakesNewCaps { get; private set; }

    /// <summary>Wird gerufen, sobald die Verbindung angemeldet ist.</summary>
    public Action? Accepted { get; init; }

    public void Close() => _closed.Cancel();

    /// <summary>Trennt, liefert aber noch aus, was schon unterwegs ist.</summary>
    public void Leave() => _leaving.Cancel();

    public string Account => _account;
    /// <summary>Ob die Anmeldung am Passwort hängt und nicht an einem Zertifikat.</summary>
    public bool ByPassword { get; private set; }
    /// <summary>Eine Verwaltungsanfrage, die in Stücken ankommt.</summary>
    internal BouncerServer.AdminBuffer AdminRequest { get; } = new();
    public Network? Network { get; private set; }

    /// <param name="time">Wann die Nachricht kam, ohne Angabe jetzt.</param>
    public void Send(string line, DateTimeOffset? time = null, IReadOnlyList<string>? tags = null)
    {
        var all = new List<string>();
        if (HasServerTime) all.Add($"time={(time ?? DateTimeOffset.UtcNow).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture)}");
        if (tags is not null) all.AddRange(tags);
        if (all.Count > 0) line = $"@{string.Join(';', all)} {line}";
        // Wer nicht mehr abholt, wird getrennt, statt den Speicher zu füllen.
        if (!_outgoing.Writer.TryWrite(line)) _closed.Cancel();
    }

    public void Notice(string nick, string text) => Send($":{Network.ServerName} NOTICE {nick} :{text}");

    public async Task RunAsync(CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _closed.Token);
        var writing = WriteAsync(linked.Token);
        Network? network = null;
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(linked.Token, _leaving.Token);
        idle.CancelAfter(RegistrationLimit);
        try
        {
            var lines = 0;
            await foreach (var line in ReadAsync(idle.Token))
            {
                if (network is null && !_setup && ++lines > MaxRegistrationLines) break;
                if (network is not null || _setup) idle.CancelAfter(IdleLimit);
                if (IrcMessage.Parse(line) is not { } m) continue;
                if (m.Command == "QUIT") break; // Nur dieses Gerät geht, der Bouncer bleibt im Netz.
                if (m.Command == "PING") Send($":{Network.ServerName} PONG {Network.ServerName} :{(m.Last.Length > MaxPingEcho ? m.Last[..MaxPingEcho] : m.Last)}");
                else if (m.Command == "PONG") continue;
                else if (_setup) OnSetupLine(m);
                else if (network is null)
                {
                    if (script is { } own)
                    {
                        if (!OnRegistration(m)) continue;
                        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(_pass), Encoding.UTF8.GetBytes(own.Secret))) break;
                        network = Network = own.Network;
                        idle.CancelAfter(IdleLimit);
                        network.Attach(this);
                        _ = KeepAliveAsync(linked.Token);
                    }
                    else if (m.Command == "RELAY")
                    {
                        // Ab hier gehört die Leitung der Weiterleitung. Gelesen wird von hier nicht mehr.
                        await server.RelayAsync(remote, m[0], stream, () => Accepted?.Invoke());
                        break;
                    }
                    else if (m.Command == "PAIR")
                    {
                        OnPair(m);
                        break;
                    }
                    else
                    {
                        if (!OnRegistration(m)) continue;
                        var login = _saslLogin ?? PasswordLogin();
                        if (await server.LoginAsync(remote, fingerprint, login, idle.Token) is not { } found)
                        {
                            Send($":{Network.ServerName} 464 {_nick} :{T("Anmeldung abgelehnt. Erwartet wird nutzer/netz:passwort oder ein hinterlegtes Zertifikat.")}");
                            break;
                        }
                        Accepted?.Invoke();
                        (_account, var joined, ByPassword) = found;
                        Network = network = joined;
                        // Das Zertifikat kennt das Gerät am besten, sonst der Name aus "nutzer/netz@gerät".
                        var at = login.Login.IndexOf('@');
                        DeviceId = fingerprint.Length > 0 ? fingerprint : at >= 0 ? "@" + login.Login[(at + 1)..].ToLowerInvariant() : "";
                        idle.CancelAfter(IdleLimit);
                        if (network is null)
                        {
                            _setup = true;
                            Welcome(_nick.Length > 0 ? _nick : _account);
                        }
                        else network.Attach(this);
                        _ = KeepAliveAsync(linked.Token);
                    }
                }
                // Anmeldebefehle danach gehören nicht ins Netz.
                else if (m.Command == "PRIVMSG" && m[0].Equals(Bouncer.Network.Module, StringComparison.OrdinalIgnoreCase) && m[1].StartsWith("ADMIN ", StringComparison.Ordinal))
                {
                    // Skripte dürfen nichts verwalten.
                    if (!IsScript) server.Admin(this, network, network.Nick, m[1]);
                }
                else if (m.Command == "PRIVMSG" && m[0].Equals(Commands.Target, StringComparison.OrdinalIgnoreCase) && !IsScript)
                {
                    foreach (var answer in server.Manage(this, network, network.Nick, m[1]) ?? Commands.Run(server, _account, network, fingerprint, m[1]))
                        Send($":{Commands.Target}!bouncer@{Network.ServerName} NOTICE {network.Nick} :{answer}");
                }
                // Als NOTICE oder in einer Empfängerliste ginge der Text, etwa ein Passwort, an Fremde.
                else if (Misaddressed(m))
                    Send($":{Commands.Target}!bouncer@{Network.ServerName} NOTICE {network.Nick} :{T("Nicht gesendet: An {0} geht nur /msg allein, ohne weitere Empfänger.", Commands.Target)}");
                else if (m.Command == "CAP") OnCapability(m, network.Nick);
                else if (m.Command is not ("PASS" or "USER" or "AUTHENTICATE")) network.FromClient(this, m, line);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidDataException) { }
        finally
        {
            network?.Detach(this);
            _outgoing.Writer.TryComplete();
            // Die letzte Antwort, etwa eine Ablehnung, noch ausliefern.
            _closed.CancelAfter(TimeSpan.FromSeconds(5));
            await writing;
        }
    }

    /// <summary>"PAIR code :gerätename" vor der Anmeldung. Das Gerät zeigt dabei das Zertifikat, das es künftig benutzt.</summary>
    private void OnPair(IrcMessage m)
    {
        if (server.Pair(remote, fingerprint, m[0], m[1]) is not { } paired)
        {
            Send($":{Network.ServerName} 464 * :{T("Der Code ist falsch oder abgelaufen.")}");
            return;
        }
        foreach (var (name, nick) in paired.Networks) Send($":{Network.ServerName} PAIRED {paired.User} {name} {nick}");
        Send($":{Network.ServerName} PAIRED {paired.User}");
    }

    /// <returns>Ob alles für die Anmeldung da ist.</returns>
    private bool OnRegistration(IrcMessage m)
    {
        var star = _nick.Length > 0 ? _nick : "*";
        switch (m.Command)
        {
            case "PASS": _pass = m[0]; break;
            case "NICK" when m[0].Length > 0: _nick = m[0]; break;
            case "USER": _user = m[0]; break;
            case "CAP": OnCapability(m, star); break;
            case "AUTHENTICATE": OnAuthenticate(m[0], star); break;
        }
        return !_negotiating && _nick.Length > 0 && _user.Length > 0;
    }

    private void OnCapability(IrcMessage m, string nick)
    {
        switch (m[0].ToUpperInvariant())
        {
            case "LS":
                _negotiating = true;
                TakesNewCaps = int.TryParse(m[1], out var asked) && asked >= 302;
                // Ab Version 302 darf hinter einer Fähigkeit ein Wert stehen.
                var offered = string.Join(' ', (IsScript ? Caps.Scripts : Caps.Offered).Select(c => c == "sasl" && int.TryParse(m[1], out var version) && version >= 302 ? "sasl=PLAIN,EXTERNAL" : c));
                Send($":{Network.ServerName} CAP {nick} LS :{offered}");
                break;
            case "LIST":
                Send($":{Network.ServerName} CAP {nick} LIST :{string.Join(' ', _caps)}");
                break;
            case "REQ":
                _negotiating = true;
                var wanted = m[1].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var known = wanted.All(c => (IsScript ? Caps.Scripts : Caps.Offered).Contains(c.TrimStart('-')) || (!IsScript && c == Caps.Redaction));
                var answer = $":{Network.ServerName} CAP {nick} {(known ? "ACK" : "NAK")} :{m[1]}";
                Send(answer);
                if (!known) break;
                foreach (var capability in wanted)
                    if (capability.StartsWith('-')) _caps.Remove(capability[1..]);
                    else _caps.Add(capability);
                break;
            case "END": _negotiating = false; break;
        }
    }

    private void OnAuthenticate(string argument, string nick)
    {
        if (_mechanism.Length == 0)
        {
            var mechanism = argument.ToUpperInvariant();
            if (mechanism == "PLAIN" || (mechanism == "EXTERNAL" && fingerprint.Length > 0))
            {
                _mechanism = mechanism;
                Send("AUTHENTICATE +");
            }
            else Send($":{Network.ServerName} 904 {nick} :SASL authentication failed");
            return;
        }

        if (argument != "+") _sasl.Append(argument);
        if (argument.Length == 400 && _sasl.Length < 2000) return;
        try
        {
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(_sasl.ToString()));
            if (_mechanism == "EXTERNAL") _saslLogin = (text, "");
            else
            {
                var parts = text.Split('\0');
                if (parts.Length != 3) throw new FormatException();
                _saslLogin = (parts[1], parts[2]);
            }
            // Ob Passwort oder Zertifikat stimmen, zeigt sich erst bei der Anmeldung. Sonst endet sie mit 464.
            Send($":{Network.ServerName} 903 {nick} :SASL authentication successful");
        }
        catch (FormatException) { Send($":{Network.ServerName} 904 {nick} :SASL authentication failed"); }
        _mechanism = "";
        _sasl.Clear();
    }

    /// <summary>
    /// Wie bei ZNC "nutzer/netz:passwort" als Serverpasswort, oder nutzer/netz als Benutzername und nur das Passwort.
    /// Mit Zertifikat reicht "nutzer/netz" als Serverpasswort.
    /// </summary>
    private (string Login, string Password) PasswordLogin()
    {
        var colon = _pass.IndexOf(':');
        if (colon > 0 && _pass.AsSpan(0, colon).Contains('/')) return (_pass[..colon], _pass[(colon + 1)..]);
        if (fingerprint.Length > 0 && colon < 0 && _pass.Contains('/')) return (_pass, "");
        return (_user, _pass);
    }

    private async Task KeepAliveAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(PingAfter);
            while (await timer.WaitForNextTickAsync(ct)) Send($"PING :{Network.ServerName}");
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException) { }
    }

    private async IAsyncEnumerable<string> ReadAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        var buffer = new byte[MaxLine];
        var filled = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(filled), ct);
            if (read == 0) yield break;
            filled += read;
            var start = 0;
            int end;
            while ((end = Array.IndexOf(buffer, (byte)'\n', start, filled - start)) >= 0)
            {
                var line = Decode(buffer.AsSpan(start, end - start).TrimEnd((byte)'\r'));
                start = end + 1;
                // Ein einzelnes CR oder NUL würde beim Weiterreichen Befehle einschleusen.
                if (line.Length > 0 && line.AsSpan().IndexOfAny('\r', '\0') < 0) yield return line;
            }
            filled -= start;
            Buffer.BlockCopy(buffer, start, buffer, 0, filled);
            if (filled == buffer.Length) throw new InvalidDataException();
        }
    }

    /// <summary>Manche Geräte senden noch Latin-1, deshalb der Rückfall bei ungültigem UTF-8.</summary>
    private static string Decode(ReadOnlySpan<byte> bytes)
    {
        try { return StrictUtf8.GetString(bytes); }
        catch (DecoderFallbackException) { return Encoding.Latin1.GetString(bytes); }
    }

    private async Task WriteAsync(CancellationToken ct)
    {
        try
        {
            // Nach dem Ende der Eingabe noch leeren, dafür gilt die Frist in RunAsync.
            await foreach (var line in _outgoing.Reader.ReadAllAsync(ct))
            {
                await stream.WriteAsync(Encoding.UTF8.GetBytes(line + "\r\n"), ct);
                if (_outgoing.Reader.Count == 0) await stream.FlushAsync(ct);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            _closed.Cancel();
        }
    }

    private static bool Misaddressed(IrcMessage m)
    {
        if (m.Command is not ("PRIVMSG" or "NOTICE" or "TAGMSG" or "SQUERY" or "CPRIVMSG" or "CNOTICE")) return false;
        var targets = m[0].Split(',');
        static bool Own(string target) => target.Equals(Commands.Target, StringComparison.OrdinalIgnoreCase) || target.Equals(Bouncer.Network.Module, StringComparison.OrdinalIgnoreCase);
        // Allein per PRIVMSG wurde schon oben behandelt oder geht an das eigene Modul.
        return targets.Any(Own) && !(targets.Length == 1 && m.Command == "PRIVMSG" && targets[0].Equals(Bouncer.Network.Module, StringComparison.OrdinalIgnoreCase));
    }
}
