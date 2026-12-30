using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace IrcClient.Bouncer;

/// <summary>
/// Ein kleiner Ident-Dienst (RFC 1413). Er nennt den Benutzernamen nur für Verbindungen, die der Bouncer selbst aufgebaut hat,
/// und nur dem Server am anderen Ende. Alle anderen bekommen keine Antwort.
/// </summary>
public sealed class IdentServer
{
    private const int MaxQueries = 20;
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    private readonly ConcurrentDictionary<object, (IPEndPoint Local, IPEndPoint Remote, string User)> _connections = new();
    private readonly SemaphoreSlim _queries = new(MaxQueries);
    private readonly TcpListener? _listener;

    public IdentServer(IdentConfig config)
    {
        if (config.Port < 0) return;
        var address = config.Address == "*" ? BouncerConfig.Everywhere : IPAddress.Parse(config.Address);
        _listener = new TcpListener(address, config.Port);
        if (config.Address == "*" && address.AddressFamily == AddressFamily.InterNetworkV6) _listener.Server.DualMode = true;
    }

    public int Port => _listener is null ? 0 : ((IPEndPoint)_listener.LocalEndpoint).Port;

    public void Add(object connection, IPEndPoint local, IPEndPoint remote, string user) => _connections[connection] = (local, remote, user);

    public void Remove(object connection) => _connections.TryRemove(connection, out _);

    /// <summary>Ein belegter oder gesperrter Port kostet nur den Ident, nicht den Bouncer.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        if (_listener is null) return;
        try { _listener.Start(); }
        catch (SocketException ex)
        {
            Log.Write(T("Ident geht nicht: {0}", ex.Message));
            return;
        }
        Log.Write(T("Ident lauscht auf Port {0}.", Port));
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(ct);
                if (_queries.Wait(0, CancellationToken.None)) _ = AnswerAsync(client, ct);
                else client.Dispose();
            }
        }
        catch (OperationCanceledException) { }
        finally { _listener.Stop(); }
    }

    private async Task AnswerAsync(TcpClient client, CancellationToken ct)
    {
        try
        {
            using (client)
            {
                var from = Plain(((IPEndPoint)client.Client.RemoteEndPoint!).Address);
                if (!_connections.Values.Any(c => Plain(c.Remote.Address).Equals(from))) return;
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(Patience);
                await using var stream = client.GetStream();

                var buffer = new byte[64];
                var filled = 0;
                while (Array.IndexOf(buffer, (byte)'\n', 0, filled) < 0)
                {
                    var read = filled < buffer.Length ? await stream.ReadAsync(buffer.AsMemory(filled), limit.Token) : 0;
                    if (read == 0) return;
                    filled += read;
                }
                if (Reply(from, Encoding.ASCII.GetString(buffer, 0, filled)) is { } reply) await stream.WriteAsync(Encoding.ASCII.GetBytes(reply + "\r\n"), limit.Token);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        finally { _queries.Release(); }
    }

    /// <summary>"port-bei-uns , port-beim-server".</summary>
    internal string? Reply(IPAddress from, string query)
    {
        var parts = query.Split('\n')[0].Split(',');
        if (parts.Length != 2 || !ushort.TryParse(parts[0].Trim(), out var ours) || !ushort.TryParse(parts[1].Trim(), out var theirs)) return null;
        var candidates = _connections.Values.Where(c => Plain(c.Remote.Address).Equals(from) && c.Remote.Port == theirs).ToList();
        var found = candidates.Where(c => c.Local.Port == ours).ToList();
        // Hinter NAT, etwa in Docker, kann der Server einen anderen Port sehen. Eindeutig ist es nur bei einer Verbindung dorthin.
        if (found.Count == 0) found = candidates;
        return found.Count == 1 ? $"{ours}, {theirs} : USERID : UNIX : {found[0].User}" : $"{ours}, {theirs} : ERROR : NO-USER";
    }

    private static IPAddress Plain(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
