using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace IrcClient.Bouncer;

/// <summary>Ein Angebot "DCC SEND" oder "DCC CHAT" der Gegenseite.</summary>
public sealed record DccRequest(bool IsChat, string FileName, IPAddress Address, int Port, long Size, string Token)
{
    public static (string Kind, string File, string[] Fields) Split(string argument)
    {
        var (kind, rest) = Next(argument);
        string file;
        if (rest.StartsWith('"') && rest.IndexOf('"', 1) is > 0 and var quote) (file, rest) = (rest[1..quote], rest[(quote + 1)..].TrimStart());
        else (file, rest) = Next(rest);
        return (kind.ToUpperInvariant(), file, rest.Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    private static (string, string) Next(string text)
    {
        text = text.TrimStart();
        var space = text.IndexOf(' ');
        return space < 0 ? (text, "") : (text[..space], text[(space + 1)..].TrimStart());
    }

    public static DccRequest? Parse(string argument)
    {
        var (kind, file, fields) = Split(argument);
        if (kind is not ("SEND" or "CHAT") || fields.Length < 2 || !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port)) return null;
        IPAddress? address = null;
        if (uint.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out var number))
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, number);
            address = new IPAddress(bytes);
        }
        else if (fields[0].Contains(':')) IPAddress.TryParse(fields[0], out address);
        if (address is null || port is not 0 and (< 1024 or > 65535)) return null;

        long size = 0;
        if (kind == "SEND" && (fields.Length < 3 || !long.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out size))) return null;
        var token = fields.ElementAtOrDefault(kind == "CHAT" ? 2 : 3) ?? "";
        if (port == 0 && token.Length == 0) return null;
        return new(kind == "CHAT", kind == "CHAT" ? "chat" : CleanName(file), address, port, size, token);
    }

    /// <summary>Der Name landet in IRC-Zeilen und beim Empfänger auf der Platte.</summary>
    public static string CleanName(string name)
    {
        name = name[(name.LastIndexOfAny(['/', '\\']) + 1)..];
        name = string.Concat(name.Select(c => char.IsControl(c) || c == '"' ? '_' : c)).Trim();
        return name.Length == 0 ? "file" : name.Length > 150 ? name[..100] + name[^50..] : name;
    }

    /// <summary>Die Adresse bestimmt ein Fremder. Der Bouncer darf damit nicht ins eigene Netz greifen.</summary>
    public static bool IsPublic(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var b = address.GetAddressBytes();
        if (b.Length == 4)
            return b[0] is not (0 or 10 or 127 or >= 224) && !(b[0] == 100 && b[1] is >= 64 and <= 127) && !(b[0] == 169 && b[1] == 254)
                && !(b[0] == 172 && b[1] is >= 16 and <= 31) && !(b[0] == 192 && b[1] == 168) && !(b[0] == 192 && b[1] == 0 && b[2] is 0 or 2)
                && !(b[0] == 198 && b[1] is 18 or 19);
        // Nur global zugewiesene IPv6-Adressen, ohne die Übergangsnetze 6to4 und Teredo, die auf IPv4 zeigen.
        return (b[0] & 0xE0) == 0x20 && !(b[0] == 0x20 && b[1] == 0x02) && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0);
    }
}

/// <summary>Eine Weiterleitung: Der Client verbindet sich mit seinem Einmal-Schlüssel, die Gegenseite klassisch per DCC.</summary>
public sealed class RelaySession(string user)
{
    public string User { get; } = user;
    public string Token { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    /// <summary>Der Port, auf dem die Gegenseite erwartet wird, 0 wenn der Bouncer selbst verbindet.</summary>
    public int Port { get; set; }
    public string Nick { get; init; } = "";
    public bool IsTunnel { get; init; }
    public string DccToken { get; init; } = "";
    public long Size { get; init; }
    public long StartAt { get; set; }
    public TaskCompletionSource<Stream> Client { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    /// <summary>Die Gegenseite: ihr Datenstrom und ihre Adresse.</summary>
    public TaskCompletionSource<(Stream Stream, IPAddress Address)> Peer { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Finished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
}

/// <summary>
/// DCC-Relais für Geräte hinter CGNAT: Beide Seiten verbinden sich zum Bouncer, er leitet durch und speichert nichts.
/// </summary>
public sealed class Relay(DccConfig config)
{
    private const int MaxPerUser = 4;
    private static readonly TimeSpan ClientWait = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan PeerWait = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan IdleLimit = TimeSpan.FromMinutes(3);

    private readonly object _gate = new();
    private readonly Dictionary<string, RelaySession> _sessions = [];

    public bool IsEnabled => config.Address.Length > 0;

    /// <summary>Ob Geräte Webseiten für die Vorschau durch den Bouncer laden können. Braucht TLS zu den Geräten.</summary>
    public bool OffersTunnel { get; init; }

    private const int MaxTunnelsPerUser = 16;

    /// <summary>
    /// Eine Leitung zu einer Webseite, damit diese die Adresse des Geräts nicht sieht. Die Verschlüsselung läuft zwischen
    /// Gerät und Webseite, der Bouncer leitet nur durch.
    /// </summary>
    public string? Tunnel(RelaySession session, string host, int port)
    {
        if (!AllowPrivatePeers && port is not (80 or 443)) return T("Die Adresse der Gegenseite ist nicht erlaubt.");
        if (!Add(session)) return T("Es laufen schon zu viele Übertragungen.");
        _ = RunAsync(session, async ct =>
        {
            // Erst nach der Namensauflösung prüfen, sonst könnte ein fremder Name ins eigene Netz zeigen.
            var addresses = (await Dns.GetHostAddressesAsync(host, ct)).Where(a => AllowPrivatePeers || DccRequest.IsPublic(a)).ToArray();
            if (addresses.Length == 0) throw new IOException(T("Die Adresse der Gegenseite ist nicht erlaubt."));
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(addresses, port, ct);
                return (new NetworkStream(socket, ownsSocket: true), IPAddress.None);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        });
        return null;
    }

    /// <summary>Nur für Tests auf einem einzigen Rechner.</summary>
    internal bool AllowPrivatePeers { get; set; }

    /// <summary>Ob eine Übertragung dorthin darf. An der eigenen Adresse nur zu den Ports des Relais, dort liegen sonst andere Dienste.</summary>
    internal bool MayReach(IPAddress address, int port)
    {
        if (AllowPrivatePeers) return true;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var own = IPAddress.TryParse(config.Address, out var parsed) && parsed.Equals(address);
        return DccRequest.IsPublic(address) && (!own || (port >= config.FirstPort && port <= config.LastPort));
    }

    /// <summary>Die Adresse, die der Gegenseite genannt wird.</summary>
    public string Address
    {
        get
        {
            var address = IPAddress.Parse(config.Address);
            return address.AddressFamily == AddressFamily.InterNetwork
                ? BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes()).ToString(CultureInfo.InvariantCulture)
                : address.ToString();
        }
    }

    public long InboxLimit => config.InboxMb * 1024L * 1024;

    public bool Fits(long size) => config.MaxSizeMb <= 0 || size <= config.MaxSizeMb * 1024L * 1024;

    /// <summary>Wartet auf die Gegenseite, indem der Bouncer selbst zu ihr verbindet.</summary>
    /// <returns>Null, wenn schon zu viele Übertragungen laufen oder die Adresse nicht erlaubt ist.</returns>
    public string? Connect(RelaySession session, IPAddress address, int port)
    {
        if (!MayReach(address, port)) return T("Die Adresse der Gegenseite ist nicht erlaubt.");
        if (!Add(session)) return T("Es laufen schon zu viele Übertragungen.");
        _ = RunAsync(session, async ct =>
        {
            var tcp = new TcpClient(address.AddressFamily);
            try
            {
                await tcp.ConnectAsync(address, port, ct);
                return (tcp.GetStream(), address);
            }
            catch
            {
                tcp.Dispose();
                throw;
            }
        });
        return null;
    }

    /// <summary>Öffnet einen Port aus dem freigegebenen Bereich für die Gegenseite.</summary>
    public string? Listen(RelaySession session)
    {
        if (OpenPort(session, out var listener) is { } problem) return problem;
        _ = RunAsync(session, async ct =>
        {
            var open = listener!;
            using (open)
            {
                var tcp = await open.AcceptTcpClientAsync(ct);
                return (tcp.GetStream(), ((IPEndPoint)tcp.Client.RemoteEndPoint!).Address);
            }
        }, listener);
        return null;
    }

    /// <summary>Der Client holt etwas ab, das beim Bouncer liegt.</summary>
    public string? Serve(RelaySession session, Stream content)
    {
        if (!Add(session))
        {
            content.Dispose();
            return T("Es laufen schon zu viele Übertragungen.");
        }
        _ = RunAsync(session, _ => Task.FromResult((content, IPAddress.None)));
        return null;
    }

    /// <summary>Verbindet für den Bouncer selbst zur Gegenseite oder wartet auf sie, ohne Client.</summary>
    /// <param name="announce">Nennt bei passivem DCC der Gegenseite den Port.</param>
    public async Task<Stream> ReachAsync(RelaySession session, DccRequest request, Action<int> announce, CancellationToken ct)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(PeerWait);
        if (request.Port > 0)
        {
            if (!MayReach(request.Address, request.Port)) throw new IOException(T("Die Adresse der Gegenseite ist nicht erlaubt."));
            var tcp = new TcpClient(request.Address.AddressFamily);
            try
            {
                await tcp.ConnectAsync(request.Address, request.Port, wait.Token);
                return tcp.GetStream();
            }
            catch
            {
                tcp.Dispose();
                throw;
            }
        }
        if (OpenPort(session, out var listener) is { } problem) throw new IOException(problem);
        try
        {
            announce(session.Port);
            return (await listener!.AcceptTcpClientAsync(wait.Token)).GetStream();
        }
        finally
        {
            listener!.Stop();
            lock (_gate) _sessions.Remove(session.Token);
        }
    }

    private string? OpenPort(RelaySession session, out TcpListener? opened)
    {
        TcpListener? listener = null;
        opened = null;
        lock (_gate)
        {
            for (var port = config.FirstPort; port <= config.LastPort && listener is null; port++)
            {
                if (_sessions.Values.Any(s => s.Port == port)) continue;
                var candidate = new TcpListener(IPAddress.Any, port);
                try
                {
                    candidate.Start(1);
                    listener = candidate;
                    session.Port = port;
                }
                catch (SocketException) { candidate.Stop(); }
            }
            if (listener is null) return T("Kein Port für das Relais frei.");
            if (!Add(session))
            {
                listener.Stop();
                return T("Es laufen schon zu viele Übertragungen.");
            }
        }
        opened = listener;
        return null;
    }

    private bool Add(RelaySession session)
    {
        lock (_gate)
        {
            if (_sessions.Values.Count(s => s.User == session.User && s.IsTunnel == session.IsTunnel) >= (session.IsTunnel ? MaxTunnelsPerUser : MaxPerUser)) return false;
            _sessions[session.Token] = session;
            return true;
        }
    }

    /// <summary>Die Weiterleitung, die auf diesem Port auf die Gegenseite wartet, für DCC RESUME.</summary>
    public RelaySession? Waiting(string user, string nick, int port, string dccToken)
    {
        lock (_gate)
            return _sessions.Values.FirstOrDefault(s => s.User == user && s.Nick.Equals(nick, StringComparison.OrdinalIgnoreCase)
                && !s.Peer.Task.IsCompleted && s.Port == port && (port != 0 || s.DccToken == dccToken));
    }

    /// <summary>Der Client hat sich mit seinem Schlüssel gemeldet. Kehrt erst zurück, wenn die Übertragung vorbei ist.</summary>
    /// <returns>False bei einem unbekannten Schlüssel.</returns>
    public async Task<bool> AttachAsync(string token, Stream client, Action accepted)
    {
        RelaySession? session;
        lock (_gate) _sessions.TryGetValue(token, out session);
        if (session is null || !session.Client.TrySetResult(client)) return false;
        accepted();
        await session.Finished.Task;
        return true;
    }

    private async Task RunAsync(RelaySession session, Func<CancellationToken, Task<(Stream, IPAddress)>> connect, TcpListener? listener = null)
    {
        Stream? client = null, peer = null;
        using var end = new CancellationTokenSource(PeerWait);
        var connecting = connect(end.Token);
        try
        {
            client = await session.Client.Task.WaitAsync(ClientWait, end.Token);
            (peer, var address) = await connecting;
            session.Peer.TrySetResult((peer, address));
            // Kam die Gegenseite auf unseren Port, kann das jeder sein. Mit der Adresse prüft der Client, ob sie zum Nick passt.
            var seen = listener is null ? "" : $" {address}";
            await client.WriteAsync(Encoding.ASCII.GetBytes($"OK {session.StartAt}{seen}\r\n"), end.Token);
            await client.FlushAsync(end.Token);

            end.CancelAfter(IdleLimit);
            var up = CopyAsync(client, peer, end);
            var down = CopyAsync(peer, client, end);
            await Task.WhenAny(up, down);
            // Die letzte Bestätigung soll noch ankommen.
            end.CancelAfter(TimeSpan.FromSeconds(10));
            await Task.WhenAll(up, down);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or TimeoutException or ObjectDisposedException)
        {
            if (client is not null && peer is null)
            {
                try { await client.WriteAsync(Encoding.UTF8.GetBytes($"FAIL {T("Die Gegenseite ist nicht erreichbar oder hat nicht reagiert.")}\r\n")); }
                catch (Exception inner) when (inner is IOException or ObjectDisposedException) { }
            }
        }
        finally
        {
            lock (_gate) _sessions.Remove(session.Token);
            listener?.Stop();
            peer?.Dispose();
            // Meldet sich der Client nie, bleibt eine schon stehende Verbindung zur Gegenseite sonst offen.
            end.Cancel();
            _ = connecting.ContinueWith(t =>
            {
                if (t.IsCompletedSuccessfully) t.Result.Item1.Dispose();
                else _ = t.Exception;
            }, TaskScheduler.Default);
            session.Client.TrySetCanceled();
            session.Finished.TrySetResult();
        }
    }

    private static async Task CopyAsync(Stream from, Stream to, CancellationTokenSource end)
    {
        var buffer = new byte[64 * 1024];
        try
        {
            int read;
            while ((read = await from.ReadAsync(buffer, end.Token)) > 0)
            {
                end.CancelAfter(IdleLimit);
                await to.WriteAsync(buffer.AsMemory(0, read), end.Token);
                await to.FlushAsync(end.Token);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
    }
}
