using System.Globalization;

namespace IrcClient.Bouncer;

/// <summary>
/// Die Befehle für das DCC-Relais, ebenfalls an "*modernirc". Geräte, die "HELLO 2" melden, können es nutzen;
/// andere bekommen Angebote unverändert.
/// </summary>
public sealed partial class Network
{
    private const int MaxOffers = 20;
    private const int MaxReceiving = 4;
    private int _receivingCount;
    private static readonly TimeSpan OfferLifetime = TimeSpan.FromMinutes(3);

    private readonly Dictionary<int, (string Nick, DccRequest Request, DateTime Since)> _offers = [];
    /// <summary>Angebote aus dem Eingang: Nummer und Datei.</summary>
    private readonly Dictionary<int, StoredFile> _stored = [];
    private int _lastOffer;

    /// <summary>Ein CTCP "DCC …" der Gegenseite. Läuft unter <see cref="_gate"/>.</summary>
    /// <returns>Welche Geräte die Zeile nicht unverändert bekommen sollen.</returns>
    private bool OnPeerDcc(string from, string account, string argument)
    {
        var nick = from.Split('!')[0];
        if (_relay is not { IsEnabled: true } relay) return false;
        var (kind, _, fields) = DccRequest.Split(argument);

        // Die Gegenseite hat den Anfang einer Datei schon.
        if (kind == "RESUME" && fields.Length >= 2 && int.TryParse(fields[0], out var port) && long.TryParse(fields[1], out var position))
        {
            var token = fields.ElementAtOrDefault(2) ?? "";
            if (relay.Waiting(_user, nick, port, token) is not { } session || position <= 0 || position >= session.Size) return false;
            session.StartAt = position;
            var (_, file, _) = DccRequest.Split(argument);
            SendCtcp(nick, $"DCC ACCEPT \"{DccRequest.CleanName(file)}\" {port} {position} {token}".TrimEnd());
            return true;
        }
        // Antwort auf unsere Frage, ab einer Stelle weiterzumachen.
        if (kind == "ACCEPT" && fields.Length >= 2 && int.TryParse(fields[0], out var acceptedPort) && long.TryParse(fields[1], out var accepted))
        {
            var key = (nick.ToLowerInvariant(), acceptedPort, fields.ElementAtOrDefault(2) ?? "");
            if (!_resumes.Remove(key, out var waiting)) return false;
            waiting.TrySetResult(accepted);
            return true;
        }

        if (DccRequest.Parse(argument) is not { } request) return false;
        // Niemand da: Von erlaubten Absendern nimmt der Bouncer die Datei selbst an.
        if (!HasDevices)
        {
            if (request.IsChat || !Inbox.Accepts(from, account)) return false;
            _ = KeepFileAsync(relay, from, request);
            return true;
        }
        if (!_clients.Any(c => c.UsesRelay)) return false;
        foreach (var old in _offers.Where(o => DateTime.UtcNow - o.Value.Since > OfferLifetime).Select(o => o.Key).ToList()) _offers.Remove(old);
        if (_offers.Count >= MaxOffers) return true;
        var id = ++_lastOffer;
        _offers[id] = (nick, request, DateTime.UtcNow);
        foreach (var client in _clients.Where(c => c.UsesRelay))
            Reply(client, $"RELAY OFFER {id} {from} {(request.IsChat ? "CHAT" : "SEND")} {request.Size} {request.FileName}");
        return true;
    }

    private async Task KeepFileAsync(Relay relay, string from, DccRequest request)
    {
        var nick = from.Split('!')[0];
        var used = Inbox.Files().Sum(f => f.Size) + Interlocked.Read(ref _receiving);
        // Sonst hielte ein Absender mit vielen kleinen Angeboten beliebig viele Verbindungen offen.
        if (_receivingCount >= MaxReceiving) return;
        if (!relay.Fits(request.Size) || request.Size <= 0 || request.Size > relay.InboxLimit - used)
        {
            Log.Write($"{_id}: {T("Datei von {0} passt nicht in den Eingang.", nick)}");
            return;
        }
        Interlocked.Add(ref _receiving, request.Size);
        Interlocked.Increment(ref _receivingCount);
        try
        {
            var session = new RelaySession(_user) { Nick = nick, Size = request.Size, DccToken = request.Token };
            await using var peer = await relay.ReachAsync(session, request, port =>
            {
                lock (_gate) SendCtcp(nick, $"DCC SEND \"{request.FileName}\" {relay.Address} {port} {request.Size} {request.Token}");
            }, _connected);
            await Inbox.ReceiveAsync(peer, from, request.FileName, request.Size, _connected);
            Log.Write($"{_id}: {T("Datei von {0} angenommen.", nick)}");
        }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException or OperationCanceledException or ObjectDisposedException or UnauthorizedAccessException)
        {
            Log.Write($"{_id}: {T("Datei von {0} ging nicht: {1}", nick, ex.Message)}");
        }
        finally
        {
            Interlocked.Add(ref _receiving, -request.Size);
            Interlocked.Decrement(ref _receivingCount);
        }
    }

    private long _receiving;

    /// <summary>Bietet einem Gerät an, was inzwischen angekommen ist. Läuft unter <see cref="_gate"/>.</summary>
    private void OfferStored(ClientConnection client)
    {
        foreach (var file in Inbox.Files())
        {
            var known = _stored.FirstOrDefault(s => s.Value.Id == file.Id).Key;
            var id = known > 0 ? known : ++_lastOffer;
            _stored[id] = file;
            Reply(client, $"RELAY OFFER {id} {file.Sender} SEND {file.Size} {file.Name}");
        }
    }

    private readonly Dictionary<(string Nick, int Port, string Token), TaskCompletionSource<long>> _resumes = [];

    private void SendCtcp(string nick, string text) => _queue?.Writer.TryWrite($"PRIVMSG {nick} :\u0001{text}\u0001");

    /// <summary>"RELAY …" eines Geräts. Läuft unter <see cref="_gate"/>.</summary>
    private void OnRelayCommand(ClientConnection client, string command)
    {
        var words = command.Split(' ', 6);
        if (words.Length < 4 || !long.TryParse(words[2], NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return;
        var relay = _relay;
        // RELAY TUNNEL <Anfrage> <Host> <Port>
        if (words[1] == "TUNNEL")
        {
            if (!relay.OffersTunnel || words.Length < 5 || !int.TryParse(words[4], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535) return;
            var session = new RelaySession(_user) { IsTunnel = true };
            if (relay.Tunnel(session, words[3], port) is { } problem) Fail(client, "T", number, problem);
            else Reply(client, $"RELAY GO T {number} {session.Token}");
            return;
        }
        // RELAY SYNC <Anfrage> 0
        if (words[1] == "SYNC")
        {
            if (!relay.OffersTunnel) return;
            var session = new RelaySession(_user) { IsTunnel = true };
            if (relay.Serve(session, _sync.Open()) is { } problem) Fail(client, "Y", number, problem);
            else Reply(client, $"RELAY GO Y {number} {session.Token}");
            return;
        }
        if (!relay.IsEnabled) return;
        switch (words[1])
        {
            // RELAY ACCEPT <Angebot> <vorhandene Bytes>
            case "ACCEPT" when long.TryParse(words[3], NumberStyles.None, CultureInfo.InvariantCulture, out var existing):
                if (_stored.TryGetValue((int)number, out var file)) Fetch(client, relay, (int)number, file, existing);
                else if (!_offers.Remove((int)number, out var offer)) Fail(client, "A", number, T("Das Angebot ist abgelaufen oder schon angenommen."));
                else _ = AcceptOfferAsync(client, relay, (int)number, offer.Nick, offer.Request, existing);
                break;
            // RELAY SEND <Anfrage> <Nick> <Größe> <Dateiname>
            case "SEND" when words.Length >= 6 && long.TryParse(words[4], NumberStyles.None, CultureInfo.InvariantCulture, out var size) && size > 0:
                Offer(client, relay, number, words[3], DccRequest.CleanName(command.Split(' ', 6)[5]), size);
                break;
            // RELAY CHAT <Anfrage> <Nick>
            case "CHAT":
                Offer(client, relay, number, words[3], "", 0);
                break;
        }
    }

    private void Fetch(ClientConnection client, Relay relay, int id, StoredFile file, long existing)
    {
        var start = existing > 0 && existing < file.Size ? existing : 0;
        var session = new RelaySession(_user) { Nick = file.Sender.Split('!')[0], Size = file.Size, StartAt = start };
        Stream content;
        try { content = Inbox.Open(file, start); }
        catch (IOException)
        {
            Fail(client, "A", id, T("Das Angebot ist abgelaufen oder schon angenommen."));
            return;
        }
        if (relay.Serve(session, content) is { } problem) Fail(client, "A", id, problem);
        else Reply(client, $"RELAY GO A {id} {session.Token}");
    }

    private void Fail(ClientConnection client, string kind, long number, string reason) => Reply(client, $"RELAY FAIL {kind} {number} {reason}");

    /// <summary>Der Bouncer bietet der Gegenseite an, was das Gerät senden will.</summary>
    private void Offer(ClientConnection client, Relay relay, long request, string nick, string file, long size)
    {
        if (_queue is null || nick.Length == 0 || _features.IsChannel(nick) || nick.AsSpan().IndexOfAny(",:") >= 0 || !relay.Fits(size))
        {
            Fail(client, "S", request, T("Diese Übertragung geht über das Relais nicht."));
            return;
        }
        var session = new RelaySession(_user) { Nick = nick, Size = size };
        if (relay.Listen(session) is { } problem)
        {
            Fail(client, "S", request, problem);
            return;
        }
        SendCtcp(nick, size == 0 ? $"DCC CHAT chat {relay.Address} {session.Port}" : $"DCC SEND \"{file}\" {relay.Address} {session.Port} {size}");
        Reply(client, $"RELAY GO S {request} {session.Token}");
    }

    private async Task AcceptOfferAsync(ClientConnection client, Relay relay, int id, string nick, DccRequest request, long existing)
    {
        long start = 0;
        if (!request.IsChat && existing > 0 && existing < request.Size)
        {
            var key = (nick.ToLowerInvariant(), request.Port, request.Token);
            var answer = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_gate)
            {
                _resumes[key] = answer;
                SendCtcp(nick, $"DCC RESUME \"{request.FileName}\" {request.Port} {existing} {request.Token}".TrimEnd());
            }
            try { start = await answer.Task.WaitAsync(TimeSpan.FromSeconds(20)); }
            catch (TimeoutException) { } // Die Gegenseite kennt das Verfahren wohl nicht, also von vorn.
            lock (_gate) _resumes.Remove(key);
            if (start > existing) start = 0;
        }

        lock (_gate)
        {
            var session = new RelaySession(_user) { Nick = nick, Size = request.Size, DccToken = request.Token, StartAt = start };
            var problem = !relay.Fits(request.Size) ? T("Die Datei ist zu groß für das Relais.")
                : request.Port > 0 ? relay.Connect(session, request.Address, request.Port)
                : relay.Listen(session);
            if (problem is not null)
            {
                Fail(client, "A", id, problem);
                return;
            }
            // Passives DCC: Die Gegenseite verbindet sich zu uns.
            if (request.Port == 0)
                SendCtcp(nick, request.IsChat ? $"DCC CHAT chat {relay.Address} {session.Port} {request.Token}"
                    : $"DCC SEND \"{request.FileName}\" {relay.Address} {session.Port} {request.Size} {request.Token}");
            Reply(client, $"RELAY GO A {id} {session.Token}");
        }
    }
}
