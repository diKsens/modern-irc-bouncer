using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace IrcClient.Bouncer;

/// <summary>
/// Die Verbindung zwischen der Kommandozeile und dem laufenden Bouncer: ein Unix-Socket im Datenordner, je Verbindung
/// eine JSON-Zeile hin und eine zurück. Wer ihn öffnen darf, darf ohnehin die Konfiguration lesen.
/// </summary>
public static class Control
{
    private const int MaxRequest = 4096;

    public static string SocketPath(string dataFolder) => Path.Combine(dataFolder, "control.sock");

    /// <returns>Die Antwort, oder null, wenn kein Bouncer läuft.</returns>
    public static JsonObject? Ask(string dataFolder, JsonObject request)
    {
        try
        {
            using var socket = Connect(SocketPath(dataFolder));
            if (socket is null) return null;
            socket.SendTimeout = socket.ReceiveTimeout = 10_000;
            using var stream = new NetworkStream(socket);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
            writer.WriteLine(request.ToJsonString());
            using var reader = new StreamReader(stream);
            return reader.ReadLine() is { } line ? JsonNode.Parse(line) as JsonObject : null;
        }
        catch (Exception ex) when (ex is IOException or SocketException or JsonException) { return null; }
    }

    private static Socket? Connect(string path)
    {
        if (!File.Exists(path)) return null;
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Connect(new UnixDomainSocketEndPoint(path));
            return socket;
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            socket.Dispose(); // Eine Datei, die ein abgebrochener Bouncer liegen gelassen hat.
            return null;
        }
    }

    /// <returns>Der lauschende Socket, oder null, wenn er sich nicht anlegen ließ oder schon ein Bouncer antwortet.</returns>
    internal static Socket? Listen(string dataFolder)
    {
        var path = SocketPath(dataFolder);
        Socket? socket = null;
        try
        {
            using (var other = Connect(path))
                if (other is not null)
                {
                    Log.Write(T("In diesem Ordner läuft schon ein Bouncer, die Kommandozeile erreicht nur ihn."));
                    return null;
                }
            File.Delete(path);
            socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            socket.Bind(new UnixDomainSocketEndPoint(path));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            socket.Listen(8);
            return socket;
        }
        catch (Exception ex) when (ex is IOException or SocketException or UnauthorizedAccessException or ArgumentException)
        {
            // Zu langer Pfad oder ein Dateisystem ohne Sockets: Der Bouncer läuft trotzdem.
            socket?.Dispose();
            Log.Write(T("Die Kommandozeile erreicht den Bouncer nicht: {0}", ex.Message));
            return null;
        }
    }

    internal static async Task<string> ReadRequestAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[MaxRequest];
        var length = 0;
        while (length < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(length), ct);
            if (read == 0) break;
            length += read;
            if (Array.IndexOf(buffer, (byte)'\n', 0, length) >= 0) break;
        }
        return Encoding.UTF8.GetString(buffer, 0, length).Trim();
    }
}

public sealed partial class BouncerServer
{
    private readonly DateTimeOffset _since = DateTimeOffset.Now;
    private volatile string? _configError;

    private async Task ControlAsync(CancellationToken ct)
    {
        // Ohne Konfigurationsdatei (Tests) gibt es auch keine Kommandozeile dazu.
        if (ConfigPath is null || Control.Listen(_dataFolder) is not { } listener) return;
        using (listener)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    using var socket = await listener.AcceptAsync(ct);
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    limit.CancelAfter(TimeSpan.FromSeconds(5));
                    await using var stream = new NetworkStream(socket);
                    var answer = Answer(await Control.ReadRequestAsync(stream, limit.Token));
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(answer.ToJsonString() + "\n"), limit.Token);
                }
                catch (OperationCanceledException) { }
                catch (Exception ex) when (ex is IOException or SocketException) { }
            }
        }
        File.Delete(Control.SocketPath(_dataFolder));
    }

    private JsonObject Answer(string line)
    {
        try
        {
            var asked = JsonNode.Parse(line) as JsonObject ?? throw new InvalidDataException(T("Ungültige Anfrage"));
            string Text(string key) => asked[key]?.GetValue<string>() ?? "";
            var ok = new JsonObject { ["ok"] = true };
            lock (_change)
            {
                Network Found() => _users.TryGetValue(Text("user"), out var u) && u.Networks.TryGetValue(Text("network"), out var network)
                    ? network : throw new InvalidDataException(T("Dieses Netz gibt es nicht."));
                switch (Text("op"))
                {
                    case "status":
                        ok["since"] = _since.ToString("O");
                        ok["port"] = Port;
                        ok["configError"] = _configError;
                        ok["users"] = new JsonArray([.. _users.Values.OrderBy(u => u.User.Name, StringComparer.OrdinalIgnoreCase).Select(u => (JsonNode)new JsonObject
                        {
                            ["name"] = u.User.Name,
                            ["networks"] = new JsonArray([.. u.Networks.Values.Select(n => (JsonNode)n.State())]),
                        })]);
                        break;
                    case "disconnect":
                        if (Text("fingerprint") is { Length: 64 } fingerprint) Disconnect(fingerprint);
                        break;
                    case "reconnect":
                        Found().Reconnect();
                        break;
                    case "scripts":
                        var scripts = Found().Scripts!;
                        switch (Text("action"))
                        {
                            case "list":
                                ok["folder"] = scripts.Folder;
                                ok["scripts"] = new JsonArray([.. scripts.List().Select(s => (JsonNode)new JsonObject { ["name"] = s.Name, ["active"] = s.Active, ["error"] = s.Error })]);
                                break;
                            case "start": scripts.SetActive(Text("name"), true); break;
                            case "stop": scripts.SetActive(Text("name"), false); break;
                            case "reload": scripts.Reload(); break;
                            default: throw new InvalidDataException(T("Ungültige Anfrage"));
                        }
                        break;
                    default:
                        throw new InvalidDataException(T("Ungültige Anfrage"));
                }
            }
            return ok;
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new() { ["ok"] = false, ["error"] = ex.Message };
        }
    }
}
