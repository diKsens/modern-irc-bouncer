using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading.Channels;
using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>
/// Die dauerhafte Verbindung eines Nutzers zu einem Netz samt allem, was ein neu angemeldetes Gerät erfahren muss.
/// Zustand und Geräteliste ändern sich nur unter <see cref="_gate"/>.
/// </summary>
public sealed partial class Network : IDisposable
{
    public const string ServerName = "modern-irc-bouncer";
    private const int QueueLimit = 500;
    private static readonly TimeSpan PingAfter = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan DeadAfter = TimeSpan.FromSeconds(240);

    private sealed class Room(string name)
    {
        public string Name { get; } = name;
        public string Topic = "";
        public string TopicBy = "";
        public string TopicAt = "";
        /// <summary>Gefaltete Nicks mit Schreibweise und Rangmodi.</summary>
        public readonly Dictionary<string, (string Nick, string Modes, string Host)> Members = [];
    }

    private readonly object _gate = new();
    private NetworkConfig _config;
    private readonly ChannelStore _store;
    private readonly string _id;
    private readonly string _user;
    private readonly Relay _relay;
    private readonly SyncStore _sync;
    private readonly List<ClientConnection> _clients = [];
    private readonly Dictionary<string, Room> _rooms = [];
    private readonly Dictionary<string, string> _wanted = [];
    private readonly HashSet<string> _parted = [];
    private readonly Dictionary<string, string> _keys = [];
    /// <summary>Die Numerics 001 bis 005 ohne Absender und Empfänger.</summary>
    private readonly List<(string Command, string Text)> _welcome = [];
    private ServerFeatures _features = new();
    private Channel<string>? _queue;
    /// <summary>Die Fähigkeiten, die das Netz bestätigt hat.</summary>
    private readonly HashSet<string> _upstream = new(StringComparer.Ordinal);
    private string _account = "";
    private bool _registered;
    private int _nickAttempts;

    public Network(string user, NetworkConfig config, ChannelStore store, string dataFolder, Relay relay, SyncStore sync)
    {
        _sync = sync;
        _user = user;
        _relay = relay;
        var folder = Storage.Folder(dataFolder, user, config.Name);
        Inbox = new FileInbox(Path.Combine(folder, "files"));
        _archive = new Archive(Path.Combine(folder, "archive.db"));
        _config = config;
        _store = store;
        _id = $"{user}/{config.Name}".ToLowerInvariant();
        Nick = config.Nick;
        _desiredNick = config.Nick;
        var saved = store.Load(_id);
        foreach (var channel in saved.Parted) _parted.Add(channel);
        foreach (var channel in config.Channels.Where(c => !_parted.Contains(_features.Fold(c)))) _wanted[channel] = "";
        foreach (var (channel, key) in saved.Joined) _wanted[channel] = key;
    }

    public string Nick { get; private set; }
    public string Name => _config.Name;
    /// <summary>Die Skripte dieses Netzes, sie laufen erst mit dem Server.</summary>
    public ScriptRunner? Scripts { get; set; }
    public IdentServer? Ident { get; set; }
    /// <summary>Angenommene Dateien und wer welche schicken darf.</summary>
    public FileInbox Inbox { get; }
    private string _userHost = "";
    private string Self => _userHost.Length > 0 ? $"{Nick}!{_userHost}" : $"{Nick}!{Nick}@{ServerName}";

    // ---- Geräte ----

    public void Attach(ClientConnection client)
    {
        lock (_gate)
        {
            if (_registered && _welcome.Count > 0)
            {
                foreach (var (command, text) in _welcome) client.Send($":{ServerName} {command} {Nick} {text}");
            }
            else client.Send($":{ServerName} 001 {Nick} :{T("Willkommen beim Bouncer")}");
            if (client.Has("draft/chathistory")) client.Send($":{ServerName} 005 {Nick} CHATHISTORY={MaxHistory} MSGREFTYPES=timestamp,msgid :are supported by this server");
            client.Send($":{ServerName} 376 {Nick} :End of /MOTD command.");
            if (!_registered) client.Notice(Nick, _config.Enabled ? T("Der Bouncer ist gerade nicht mit {0} verbunden und versucht es weiter.", _config.Name)
                : T("{0} wurde auf dem Server getrennt.", _config.Name));

            foreach (var room in _rooms.Values) Describe(client, room);
            // Ohne Netz sind die Channels noch nicht betreten, dann beim nächsten Mal.
            // Wer chathistory kann, holt sich das Verpasste selbst, nur Topic-Wechsel stehen dort nicht.
            // Skripte sollen nie auf Altes reagieren.
            if (_registered && !client.IsScript)
            {
                if (client.Has("draft/chathistory")) ReplayTopics(client);
                else Replay(client);
            }
            _clients.Add(client);
            if (_upstream.Contains(Caps.Redaction)) OfferRedaction(client);
            UpdateAway();
        }
    }

    public void Detach(ClientConnection client)
    {
        lock (_gate)
        {
            // Wer alles Verpasste bekommen hat, hat auch alles bis jetzt gesehen.
            if (!_clients.Remove(client)) return;
            if (client.CaughtUp) Try(archive => archive.SetSeen(client.DeviceId, archive.LastId));
            UpdateAway();
        }
    }

    /// <summary>Beitritt, Topic und Namensliste, so wie der Server sie beim Betreten schickt.</summary>
    private void Describe(ClientConnection client, Room room)
    {
        client.Send(client.Has("extended-join") ? $":{Self} JOIN {room.Name} {(_account.Length > 0 ? _account : "*")} :{RealName}" : $":{Self} JOIN {room.Name}");
        if (room.Topic.Length > 0)
        {
            client.Send($":{ServerName} 332 {Nick} {room.Name} :{room.Topic}");
            if (room.TopicBy.Length > 0) client.Send($":{ServerName} 333 {Nick} {room.Name} {room.TopicBy} {room.TopicAt}");
        }

        var line = new StringBuilder();
        foreach (var (nick, modes, host) in room.Members.Values)
        {
            var ranks = string.Concat(modes.Select(mode => _features.PrefixModes.IndexOf(mode)).Where(i => i >= 0).Order().Select(i => _features.PrefixSymbols[i]));
            if (!client.Has("multi-prefix") && ranks.Length > 1) ranks = ranks[..1];
            var name = ranks + (client.Has("userhost-in-names") && host.Length > 0 ? $"{nick}!{host}" : nick);
            if (line.Length > 0 && Encoding.UTF8.GetByteCount(line.ToString()) + Encoding.UTF8.GetByteCount(name) > 350) Flush();
            line.Append(line.Length > 0 ? " " : "").Append(name);
        }
        if (line.Length > 0) Flush();
        if (client.Has("draft/read-marker")) Try(archive => SendMark(client, room.Name, archive.MarkOf(room.Name)));
        client.Send($":{ServerName} 366 {Nick} {room.Name} :End of /NAMES list.");

        void Flush()
        {
            client.Send($":{ServerName} 353 {Nick} = {room.Name} :{line}");
            line.Clear();
        }
    }

    /// <summary>Eine Zeile eines Geräts für das Netz.</summary>
    public void FromClient(ClientConnection client, IrcMessage m, string line)
    {
        lock (_gate)
        {
            // Fragen an den Bouncer gehen nicht ins Netz und auch ohne Verbindung.
            if (m.Command == "PRIVMSG" && m[0].Equals(Module, StringComparison.OrdinalIgnoreCase))
            {
                Ask(client, m[1]);
                return;
            }
            if (m.Command == "CHATHISTORY")
            {
                OnChatHistory(client, m);
                return;
            }
            if (m.Command == "MARKREAD")
            {
                OnMarkRead(client, m);
                return;
            }

            var (tags, body) = SplitTags(line);
            // Nur Tags von Client zu Client dürfen weiter, alles andere setzt der Server.
            tags = client.Has("message-tags") ? string.Join(';', tags.Split(';').Where(t => t.StartsWith('+'))) : "";
            var isChat = m.Command is "PRIVMSG" or "NOTICE" && m.Parameters.Count >= 2 || m.Command == "TAGMSG" && m.Parameters.Count >= 1;

            if (!_registered || _queue is null)
            {
                if (m.Command != "TAGMSG") client.Notice(Nick, T("Nicht gesendet: Der Bouncer ist gerade nicht mit {0} verbunden.", _config.Name));
                return;
            }

            if (m.Command == "JOIN")
            {
                // Schlüssel merken, damit der Channel nach einem Neustart wieder betreten werden kann.
                var keys = m[1].Split(',');
                foreach (var (channel, i) in m[0].Split(',').Select((c, i) => (c, i)))
                    if (i < keys.Length && keys[i].Length > 0) _keys[_features.Fold(channel)] = keys[i];
            }

            // Was das Gerät selbst einstellt, gilt: eigene Abwesenheit und eigener Nick.
            if (m.Command == "AWAY") (_manualAway, _autoAway) = (m[0].Length > 0, false);
            if (m.Command == "NICK" && m[0].Length > 0) _desiredNick = m[0];

            var outgoing = body;
            if (_upstream.Contains("message-tags") && tags.Length > 0 && Encoding.UTF8.GetByteCount($"@{tags} {body}") <= IrcConnection.MaxLineBytes)
                outgoing = $"@{tags} {body}";
            // Ohne message-tags beim Netz gibt es kein TAGMSG.
            else if (m.Command == "TAGMSG") return;

            if (!_queue.Writer.TryWrite(outgoing))
            {
                client.Notice(Nick, T("Nicht gesendet: Zu viele Zeilen warten auf den Versand."));
                return;
            }

            // Die anderen Geräte sollen sehen, was dieses geschrieben hat, es selbst nur mit echo-message.
            if (!isChat) return;
            // Schickt das Netz die Zeile selbst zurück, kommt sie von dort, mit ihrer Kennung.
            if (_upstream.Contains("echo-message"))
            {
                foreach (var target in m[0].Split(',', StringSplitOptions.RemoveEmptyEntries)) Expect(client, target, m);
                return;
            }
            foreach (var target in m[0].Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var echo = m.Command == "TAGMSG" ? $":{Self} TAGMSG {target}" : $":{Self} {m.Command} {target} :{m[1]}";
                var msgid = m.Command == "TAGMSG" ? "" : Store(target, Nick, m.Command, m[1]);
                var all = msgid.Length > 0 ? $"{tags};msgid={msgid}" : tags;
                if (m.Command == "TAGMSG") NoteReaction(target, Nick, tags);
                Deliver(IrcMessage.Parse(echo)!, echo, all, client.Has("echo-message") ? null : client);
            }
        }
    }

    private static string TagValue(string tags, string name) =>
        tags.Split(';').FirstOrDefault(t => t.StartsWith(name + "=", StringComparison.Ordinal))?[(name.Length + 1)..] ?? "";

    private static (string Tags, string Line) SplitTags(string line)
    {
        if (!line.StartsWith('@') || line.IndexOf(' ') is not (> 0 and var space)) return ("", line);
        return (line[1..space], line[(space + 1)..].TrimStart(' '));
    }

    /// <summary>Gibt eine Zeile an die Geräte, jedem in der Form, die es versteht. Läuft unter <see cref="_gate"/>.</summary>
    private void Deliver(IrcMessage m, string line, string tags = "", ClientConnection? except = null, bool skipRelayClients = false)
    {
        foreach (var client in _clients)
        {
            if (client == except || (skipRelayClients && client.UsesRelay) || (client.IsScript && !ForScripts(m))) continue;
            if (Caps.Adapt(m, line, client, _features, Nick) is { } adapted) client.Send(adapted, m.Time, Caps.Tags(tags, client));
        }
    }

    private bool HasDevices => _clients.Any(c => !c.IsScript);

    /// <summary>
    /// Skripte bekommen weder Eigenes anderer Geräte noch CTCP: Auf beides würde sonst zusätzlich zu den Geräten geantwortet.
    /// </summary>
    private bool ForScripts(IrcMessage m) => m.Command is not ("PRIVMSG" or "NOTICE")
        || !IsMe(m.Nick) && (!m[1].StartsWith('\u0001') || m[1].StartsWith("\u0001ACTION ", StringComparison.Ordinal));

    /// <summary>Ausgaben und Fehler der Skripte an die Geräte.</summary>
    public void NoticeFromScripts(string text)
    {
        lock (_gate)
            foreach (var client in _clients.Where(c => !c.IsScript)) client.Notice(Nick, text);
    }

    /// <summary>Ob das Netz den Bouncer angenommen hat.</summary>
    public bool IsOnline
    {
        get { lock (_gate) return _registered; }
    }

    private void Broadcast(string line)
    {
        foreach (var client in _clients) client.Send(line);
    }

    private void Notice(string text)
    {
        lock (_gate)
            foreach (var client in _clients) client.Notice(Nick, text);
    }

    // ---- Verbindung zum Netz ----

    /// <summary>Bricht die laufende Verbindung ab, um sofort neu zu verbinden.</summary>
    private CancellationTokenSource _kick = new();
    private int _attempt;
    private ServerAddress _server = new();

    public void Reconnect()
    {
        lock (_gate)
        {
            _attempt = 0;
            _ = _kick.CancelAsync();
        }
    }

    public async Task RunAsync(CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(5);
        while (!ct.IsCancellationRequested)
        {
            var started = DateTime.UtcNow;
            CancellationTokenSource kick;
            if (await WaitWhileDisabledAsync(ct)) continue;
            lock (_gate)
            {
                if (_kick.IsCancellationRequested) _kick = new();
                kick = _kick;
                // Reihum die erste Adresse und die Ersatzserver.
                var servers = _config.Fallbacks.Prepend(new() { Host = _config.Host, Port = _config.Port, Tls = _config.Tls }).ToList();
                _server = servers[_attempt++ % servers.Count];
            }
            using var both = CancellationTokenSource.CreateLinkedTokenSource(ct, kick.Token);
            try
            {
                await ConnectOnceAsync(both.Token);
                Report(T("Der Server hat die Verbindung geschlossen."));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (OperationCanceledException) when (kick.IsCancellationRequested) { Report(T("Verbindet neu.")); }
            // Alles fangen: Sonst bliebe das Netz nach einer unerwarteten Zeile bis zum Neustart stumm.
            catch (Exception ex)
            {
                if (ex is not (IOException or SocketException or AuthenticationException or OperationCanceledException)) Log.Write($"{_id}: {ex}");
                Report(ex is OperationCanceledException ? T("Zeitüberschreitung.") : ex.Message);
            }

            lock (_gate)
            {
                _registered = false;
                _queue = null;
                _rooms.Clear();
                _upstream.Clear();
                _account = "";
            }

            if (DateTime.UtcNow - started > TimeSpan.FromMinutes(5))
            {
                delay = TimeSpan.FromSeconds(5);
                lock (_gate) _attempt = 0;
            }
            if (kick.IsCancellationRequested) delay = TimeSpan.FromSeconds(1);
            try { await Task.Delay(delay, kick.IsCancellationRequested ? ct : both.Token); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (OperationCanceledException) { delay = TimeSpan.FromSeconds(5); continue; }
            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 300));
        }
    }

    /// <summary>Wartet, solange das Netz auf dem Server getrennt wurde, bis sich daran etwas ändert.</summary>
    private async Task<bool> WaitWhileDisabledAsync(CancellationToken ct)
    {
        CancellationToken changed;
        lock (_gate)
        {
            if (_config.Enabled) return false;
            if (_kick.IsCancellationRequested) _kick = new();
            changed = _kick.Token;
            LastError = null;
        }
        using var both = CancellationTokenSource.CreateLinkedTokenSource(ct, changed);
        try { await Task.Delay(Timeout.Infinite, both.Token); }
        catch (OperationCanceledException) { }
        return true;
    }

    /// <summary>Warum die Verbindung zuletzt nicht klappte, bis sie wieder steht.</summary>
    public (DateTimeOffset Time, string Text)? LastError { get; private set; }

    private sealed class Forget(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    private void Report(string reason)
    {
        Log.Write($"{_id}: {reason}");
        lock (_gate) LastError = (DateTimeOffset.Now, reason);
        Notice(T("Verbindung zu {0} getrennt: {1}", _config.Name, reason));
    }

    private async Task ConnectOnceAsync(CancellationToken ct)
    {
        await using var connection = new IrcConnection { AllowAddress = _config.PublicOnly ? DccRequest.IsPublic : null };
        using var alive = CancellationTokenSource.CreateLinkedTokenSource(ct);
        alive.CancelAfter(TimeSpan.FromSeconds(30));
        // Das Netz fragt gleich nach dem Verbinden, noch während TLS ausgehandelt wird.
        connection.SocketConnected = (local, remote) => Ident?.Add(connection, local, remote, UserName(_config.Nick));
        using var forget = new Forget(() => Ident?.Remove(connection));
        await connection.ConnectAsync(_server.Host, _server.Port, _server.Tls, alive.Token);
        alive.CancelAfter(DeadAfter);

        var queue = Channel.CreateBounded<string>(QueueLimit);
        lock (_gate)
        {
            _features = new();
            _welcome.Clear();
            _rooms.Clear();
            _userHost = "";
            _nickAttempts = 0;
            _queue = queue;
            _upstream.Clear();
            ResetCare(alive.Token);
        }

        Task Direct(string line) => connection.SendAsync(line, urgent: true, alive.Token);

        if (_config.ServerPassword.Length > 0) await Direct($"PASS :{_config.ServerPassword}");
        // Ein Server ohne IRCv3 überhört das und meldet uns gleich an.
        await Direct("CAP LS 302");
        var offered = new List<string>();
        Rename(_config.Nick);
        await Direct($"NICK {_config.Nick}");
        await Direct($"USER {UserName(_config.Nick)} 0 * :{RealName}");

        var sender = SendQueuedAsync(connection, queue.Reader, alive.Token);
        var pinger = PingAsync(connection, alive.Token);
        var reclaimer = ReclaimNickAsync(alive.Token);
        var startup = Task.CompletedTask;
        try
        {
            await foreach (var line in connection.ReadLinesAsync(alive.Token))
            {
                alive.CancelAfter(DeadAfter);
                if (IrcMessage.Parse(line) is not { } m) continue;
                // Unter diesen Namen spricht nur der Bouncer selbst. Ein Server im Netz darf sich nicht dafür ausgeben.
                if (m.Nick is { } speaker && (speaker.Equals(Module, StringComparison.OrdinalIgnoreCase) || speaker.Equals(Commands.Target, StringComparison.OrdinalIgnoreCase))) continue;
                switch (m.Command)
                {
                    case "PING": await Direct($"PONG :{m.Last}"); continue;
                    case "PONG": continue;
                    case "CAP":
                        await OnCapabilityAsync(m, offered, Direct);
                        continue;
                    case "AUTHENTICATE" when m[0] == "+": await AuthenticateAsync(Direct); continue;
                    case "900":
                        _account = m[2];
                        lock (_gate) OnLoggedIn();
                        continue;
                    case "901" or "908": continue;
                    case "902" or "904" or "905" or "906":
                        Log.Write($"{_id}: {T("SASL-Anmeldung abgelehnt: {0}", m.Last)}");
                        lock (_gate) LastError = (DateTimeOffset.Now, T("SASL-Anmeldung abgelehnt: {0}", m.Last));
                        Notice(T("SASL-Anmeldung abgelehnt: {0}", m.Last));
                        _saslDone = true;
                        await Direct("CAP END");
                        continue;
                    case "903" or "907":
                        _saslDone = true;
                        await Direct("CAP END");
                        continue;
                    case "432" or "433" or "436" or "437" when !_registered:
                        if (++_nickAttempts > 5) throw new IOException(T("Kein freier Nick."));
                        var next = _config.Nick + new string('_', _nickAttempts);
                        Rename(next);
                        await Direct($"NICK {next}");
                        continue;
                }

                var welcomed = false;
                lock (_gate)
                {
                    if (OnCareReply(m)) continue;
                    if (_upstream.Contains("echo-message") && m.Command is "PRIVMSG" or "NOTICE" or "TAGMSG" && m.IsFromUser && IsMe(m.Nick))
                    {
                        OnEcho(m, line);
                        continue;
                    }
                    // Wird der eigene Nick frei, gleich zugreifen.
                    var freed = _config.KeepNick && _registered && m.Command is "QUIT" or "NICK" && m.IsFromUser && !IsMe(m.Nick)
                        && _features.Same(m.Nick!, _desiredNick) && !IsMe(_desiredNick);
                    var regained = _registered && m.Command == "NICK" && IsMe(m.Nick) && !IsMe(_desiredNick) && _features.Same(m[0], _desiredNick);
                    var stored = Track(m, line);
                    if (m.Command == "REDACT" && m.Parameters.Count >= 2) Retract(m);
                    Guard(m);
                    WatchServices(m, regained);
                    if (freed) Post($"NICK {_desiredNick}");
                    if (m.Command == "001") welcomed = true;
                    var (tags, body) = SplitTags(line);
                    var handled = m.Command == "PRIVMSG" && m.IsFromUser && IsMe(m[0]) && m[1].StartsWith("\u0001DCC ", StringComparison.Ordinal)
                        && OnPeerDcc(m.Prefix!, TagValue(tags, "account"), m[1][5..].TrimEnd('\u0001'));
                    if (stored.Length > 0 && !tags.Contains("msgid=")) tags = $"{tags};msgid={stored}";
                    if (m.Command == "TAGMSG" && m.IsFromUser && m.Parameters.Count > 0)
                    {
                        var room = m[0].TrimStart([.. _features.PrefixSymbols]);
                        NoteReaction(_features.IsChannel(room) ? room : m.Nick!, m.Nick!, tags);
                    }
                    // Geräte mit Relais bekommen das Angebot als eigene Nachricht, die anderen unverändert.
                    Deliver(m, body, tags, skipRelayClients: handled);
                    if (m.Command == "JOIN" && IsMe(m.Nick))
                        Try(archive =>
                        {
                            foreach (var client in _clients.Where(c => c.Has("draft/read-marker"))) SendMark(client, m[0], archive.MarkOf(m[0]));
                        });
                }
                if (welcomed)
                {
                    Log.Write($"{_id}: {T("verbunden")}");
                    startup = StartOnNetworkAsync(alive.Token);
                }
            }
        }
        finally
        {
            alive.Cancel();
            await Task.WhenAll(sender, pinger, reclaimer, startup);
        }
    }

    private string RealName => _config.RealName.Length > 0 ? _config.RealName : _config.Nick;

    private static string HostOf(string? prefix) => prefix?.IndexOf('!') is >= 0 and var bang ? prefix[(bang + 1)..] : "";

    /// <summary>Die Antworten des Netzes beim Aushandeln, auch später bei cap-notify.</summary>
    private async Task OnCapabilityAsync(IrcMessage m, List<string> offered, Func<string, Task> send)
    {
        var verb = m[1].ToUpperInvariant();
        var names = m.Last.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(c => c.Split('=')[0]).ToList();
        var wanted = _config.AccountPassword.Length > 0 ? Caps.Upstream.Append("sasl") : Caps.Upstream;
        switch (verb)
        {
            case "LS" or "NEW":
                offered.AddRange(names);
                if (m[2] == "*") return; // Die Liste geht noch weiter.
                var request = offered.Intersect(wanted).ToList();
                offered.Clear();
                if (request.Count > 0) await send($"CAP REQ :{string.Join(' ', request)}");
                else if (verb == "LS") await send("CAP END");
                break;
            case "ACK":
                lock (_gate)
                {
                    _upstream.UnionWith(names);
                    // Geräte, die schon warten, erfahren es jetzt.
                    if (names.Contains(Caps.Redaction))
                        foreach (var client in _clients) OfferRedaction(client);
                }
                if (names.Contains("sasl") && _config.AccountPassword.Length > 0) await send("AUTHENTICATE PLAIN");
                else if (!_registered) await send("CAP END");
                break;
            case "NAK" when !_registered: await send("CAP END"); break;
            case "DEL":
                lock (_gate) _upstream.ExceptWith(names);
                break;
        }
    }

    private static string UserName(string nick)
    {
        var name = string.Concat(nick.Where(char.IsAsciiLetterOrDigit));
        return name.Length > 0 ? name.ToLowerInvariant() : "user";
    }

    private async Task AuthenticateAsync(Func<string, Task> send)
    {
        var account = _config.Account.Length > 0 ? _config.Account : _config.Nick;
        var secret = Convert.ToBase64String(Encoding.UTF8.GetBytes($"\0{account}\0{_config.AccountPassword}"));
        for (var i = 0; i < secret.Length; i += 400) await send($"AUTHENTICATE {secret.Substring(i, Math.Min(400, secret.Length - i))}");
        if (secret.Length % 400 == 0) await send("AUTHENTICATE +");
    }

    private async Task SendQueuedAsync(IrcConnection connection, ChannelReader<string> queue, CancellationToken ct)
    {
        try
        {
            await foreach (var line in queue.ReadAllAsync(ct))
            {
                try { await connection.SendAsync(line, ct: ct); }
                catch (ArgumentException ex) { Notice(T("Nicht gesendet: {0}", ex.Message)); }
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException) { } // Die Leseschleife meldet die Trennung.
    }

    private static async Task PingAsync(IrcConnection connection, CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(PingAfter);
            while (await timer.WaitForNextTickAsync(ct)) await connection.SendAsync($"PING :{ServerName}", urgent: true, ct);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException) { }
    }

    private void Rename(string nick)
    {
        lock (_gate)
        {
            if (nick == Nick) return;
            Broadcast($":{Self} NICK {nick}");
            Nick = nick;
        }
    }

    // ---- Zustand ----

    public void Dispose()
    {
        lock (_gate)
        {
            _archive?.Dispose();
            _archive = null;
        }
    }

    private bool IsMe(string? nick) => nick is not null && _features.Same(nick, Nick);

    private Room? Find(string channel) => _rooms.GetValueOrDefault(_features.Fold(channel));

    /// <summary>Läuft unter <see cref="_gate"/> und vor dem Weiterreichen, damit die Geräte denselben Stand sehen.</summary>
    private string Track(IrcMessage m, string line)
    {
        var stored = "";
        var sender = m.Nick is { } nick ? _features.Fold(nick) : "";
        if (IsMe(m.Nick) && m.IsFromUser) _userHost = m.Prefix![(m.Prefix!.IndexOf('!') + 1)..];
        switch (m.Command)
        {
            case "TOPIC" when Find(m[0]) is { } changed && m.IsFromUser && !IsMe(m.Nick):
                (changed.Topic, changed.TopicBy, changed.TopicAt) = (m[1], m.Nick ?? "", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString());
                stored = Store(changed.Name, m.Nick!, m.Command, m[1], HostOf(m.Prefix), m.Time?.ToUnixTimeMilliseconds());
                break;
            case "PRIVMSG" or "NOTICE" when m.IsFromUser && !IsMe(m.Nick):
                // Gespeichert wird unter dem Channel oder, privat, unter dem Gegenüber.
                var host = m.Prefix![(m.Prefix!.IndexOf('!') + 1)..];
                var msgid = TagValue(SplitTags(line).Tags, "msgid");
                var time = m.Time?.ToUnixTimeMilliseconds();
                if (_features.IsChannel(m[0])) stored = Store(m[0], m.Nick!, m.Command, m[1], host, time, msgid);
                else if (IsMe(m[0])) stored = Store(m.Nick!, m.Nick!, m.Command, m[1], host, time, msgid);
                break;
            case "001" or "002" or "003" or "004" or "005":
                if (m.Command == "001")
                {
                    _registered = true;
                    LastError = null;
                    // Geräte, die schon warten, führen noch den alten Nick.
                    Rename(m[0]);
                }
                _welcome.Add((m.Command, string.Join(' ', m.Parameters.Skip(1).Where(p => !p.StartsWith("CHATHISTORY=", StringComparison.Ordinal) && !p.StartsWith("MSGREFTYPES=", StringComparison.Ordinal)).Select((p, i) => i == m.Parameters.Count - 2 && (p.Contains(' ') || p.StartsWith(':')) ? ":" + p : p))));
                if (m.Command == "005") _features.Apply(m.Parameters.Skip(1).SkipLast(1));
                break;
            case "JOIN":
                if (IsMe(m.Nick))
                {
                    _rooms[_features.Fold(m[0])] = new(m[0]);
                    Remember(m[0], join: true);
                }
                if (Find(m[0]) is { } joined) joined.Members[sender] = (m.Nick!, "", HostOf(m.Prefix));
                break;
            case "PART":
                if (IsMe(m.Nick))
                {
                    _rooms.Remove(_features.Fold(m[0]));
                    Remember(m[0], join: false);
                }
                else Find(m[0])?.Members.Remove(sender);
                break;
            case "KICK":
                if (IsMe(m[1])) _rooms.Remove(_features.Fold(m[0]));
                else Find(m[0])?.Members.Remove(_features.Fold(m[1]));
                break;
            case "QUIT":
                foreach (var room in _rooms.Values) room.Members.Remove(sender);
                break;
            case "NICK":
                foreach (var room in _rooms.Values)
                    if (room.Members.Remove(sender, out var member)) room.Members[_features.Fold(m[0])] = (m[0], member.Modes, member.Host);
                if (IsMe(m.Nick)) Nick = m[0];
                break;
            case "CHGHOST":
                foreach (var room in _rooms.Values)
                    if (room.Members.TryGetValue(sender, out var changed)) room.Members[sender] = (changed.Nick, changed.Modes, $"{m[0]}@{m[1]}");
                if (IsMe(m.Nick)) _userHost = $"{m[0]}@{m[1]}";
                break;
            case "ACCOUNT" when IsMe(m.Nick): _account = m[0] == "*" ? "" : m[0]; break;
            case "MODE" when Find(m[0]) is { } channel:
                TrackModes(channel, m);
                break;
            case "TOPIC" when Find(m[0]) is { } channel:
                (channel.Topic, channel.TopicBy, channel.TopicAt) = (m[1], m.Nick ?? "", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString());
                break;
            case "331" when Find(m[1]) is { } channel: channel.Topic = ""; break;
            case "332" when Find(m[1]) is { } channel: channel.Topic = m[2]; break;
            case "333" when Find(m[1]) is { } channel: (channel.TopicBy, channel.TopicAt) = (m[2], m[3]); break;
            case "353" when Find(m[2]) is { } channel:
                foreach (var entry in m[3].Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    var full = entry.TrimStart([.. _features.PrefixSymbols]);
                    var name = full.Split('!')[0];
                    var modes = string.Concat(entry[..^full.Length].Select(s => _features.PrefixModes[_features.PrefixSymbols.IndexOf(s)]));
                    var key = _features.Fold(name);
                    // Ohne multi-prefix nennt der Server nur den höchsten Rang, was schon bekannt ist, bleibt.
                    var (known, host2) = channel.Members.TryGetValue(key, out var old) ? (old.Modes, old.Host) : ("", "");
                    channel.Members[key] = (name, string.Concat(known.Union(modes)), full.Contains('!') ? HostOf(full) : host2);
                }
                break;
        }
        return stored;
    }

    private void TrackModes(Room channel, IrcMessage m)
    {
        var adding = true;
        var next = 2;
        foreach (var mode in m[1])
        {
            if (mode is '+' or '-') adding = mode == '+';
            else if (_features.ModeTakesParameter(mode, adding))
            {
                var parameter = m[next++];
                if (!_features.PrefixModes.Contains(mode)) continue;
                var key = _features.Fold(parameter);
                if (channel.Members.TryGetValue(key, out var member))
                    channel.Members[key] = (member.Nick, adding ? string.Concat(member.Modes.Union([mode])) : member.Modes.Replace(mode.ToString(), ""), member.Host);
            }
        }
    }

    private void Remember(string channel, bool join)
    {
        var folded = _features.Fold(channel);
        var existing = _wanted.Keys.FirstOrDefault(c => _features.Same(c, channel));
        if (join)
        {
            var key = _keys.GetValueOrDefault(folded) ?? (existing is null ? "" : _wanted[existing]);
            if (existing is not null) _wanted.Remove(existing);
            _wanted[channel] = key;
            _parted.Remove(folded);
        }
        else
        {
            if (existing is not null) _wanted.Remove(existing);
            _parted.Add(folded);
        }
        _store.Save(_id, _wanted, _parted);
    }
}
