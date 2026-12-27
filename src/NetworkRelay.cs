using System.Globalization;

namespace IrcClient.Bouncer;

/// <summary>
/// Die Befehle für das DCC-Relais, ebenfalls an "*modernirc". Geräte, die "HELLO 2" melden, können es nutzen;
/// andere bekommen Angebote unverändert.
/// </summary>
public sealed partial class Network
{
    private const int MaxOffers = 20;
    private static readonly TimeSpan OfferLifetime = TimeSpan.FromMinutes(3);

    private readonly Dictionary<int, (string Nick, DccRequest Request, DateTime Since)> _offers = [];
    private int _lastOffer;

    /// <summary>Ein CTCP "DCC …" der Gegenseite. Läuft unter <see cref="_gate"/>.</summary>
    /// <returns>Welche Geräte die Zeile nicht unverändert bekommen sollen.</returns>
    private bool OnPeerDcc(string from, string argument)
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

        if (!_clients.Any(c => c.UsesRelay) || DccRequest.Parse(argument) is not { } request) return false;
        foreach (var old in _offers.Where(o => DateTime.UtcNow - o.Value.Since > OfferLifetime).Select(o => o.Key).ToList()) _offers.Remove(old);
        if (_offers.Count >= MaxOffers) return true;
        var id = ++_lastOffer;
        _offers[id] = (nick, request, DateTime.UtcNow);
        foreach (var client in _clients.Where(c => c.UsesRelay))
            Reply(client, $"RELAY OFFER {id} {from} {(request.IsChat ? "CHAT" : "SEND")} {request.Size} {request.FileName}");
        return true;
    }

    private readonly Dictionary<(string Nick, int Port, string Token), TaskCompletionSource<long>> _resumes = [];

    private void SendCtcp(string nick, string text) => _queue?.Writer.TryWrite($"PRIVMSG {nick} :\u0001{text}\u0001");

    /// <summary>"RELAY …" eines Geräts. Läuft unter <see cref="_gate"/>.</summary>
    private void OnRelayCommand(ClientConnection client, string command)
    {
        var words = command.Split(' ', 6);
        if (words.Length < 4 || _relay is not { IsEnabled: true } relay || !long.TryParse(words[2], NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return;
        switch (words[1])
        {
            // RELAY ACCEPT <Angebot> <vorhandene Bytes>
            case "ACCEPT" when long.TryParse(words[3], NumberStyles.None, CultureInfo.InvariantCulture, out var existing):
                if (!_offers.Remove((int)number, out var offer)) Fail(client, "A", number, T("Das Angebot ist abgelaufen oder schon angenommen."));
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
