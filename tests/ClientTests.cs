using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using IrcClient.Bouncer;
using IrcClient.Core;

namespace ModernIrcBouncer.Tests;

/// <summary>Der echte Client-Kern gegen den laufenden Bouncer. Braucht wie ServerTests einen IRC-Server.</summary>
public sealed class ClientTests : IAsyncLifetime
{
    private static readonly string? Upstream = Environment.GetEnvironmentVariable("IRC_TEST_SERVER");
    private readonly string _folder = Directory.CreateTempSubdirectory("bnc").FullName;
    private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(90));
    private readonly List<IDisposable> _open = [];
    private readonly List<IrcSession> _sessions = [];
    private Task _running = Task.CompletedTask;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        foreach (var session in _sessions) await session.QuitAsync();
        foreach (var item in _open) item.Dispose();
        _stop.Cancel();
        await _running;
        Directory.Delete(_folder, true);
    }

    [Fact]
    public async Task Client_catches_up_and_shares_what_was_read()
    {
        if (Upstream is null) return;
        var id = Random.Shared.Next(10000, 99999);
        var (bot, channel, friend, stranger) = ("k" + id, "#k" + id, "f" + id, "g" + id);
        var (host, port) = (Upstream.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        var network = new { name = "test", host, port, tls = false, nick = bot, channels = new[] { channel } };
        var users = new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } };
        var config = BouncerConfig.Parse(JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 1 }, users, dcc = new { address = "" } }));
        config.Listen.Port = 0;
        var server = new BouncerServer(config, _folder);
        server.Start();
        _running = server.RunAsync(_stop.Token);

        var first = await Friend(host, port, friend, channel);
        var proxy = new Proxy(server.Port);
        _open.Add(proxy);
        var a = Device(proxy.Port);
        await Wait("A ist im Channel", () => Chat(a, channel) is { IsJoined: true });
        await Task.Delay(1000, _stop.Token);

        await first.Say($"PRIVMSG {channel} :eins", $"PRIVMSG {bot} :privat eins");
        await Wait("A sieht beides", () => Count(a, channel, "eins") == 1 && Count(a, friend, "privat eins") == 1);

        // Die Leitung reißt ab, währenddessen geht es weiter.
        proxy.Cut(block: true);
        await Wait("A ist getrennt", () => a.State != SessionState.Connected);
        var second = await Friend(host, port, stranger, channel);
        await first.Say($"PRIVMSG {channel} :zwei");
        await second.Say($"PRIVMSG {bot} :privat zwei");
        await first.Say($"TOPIC {channel} :neues Topic");
        // Was keine fünf Sekunden alt ist, hält der Client noch für gerade eben geschehen.
        await Task.Delay(6000, _stop.Token);
        proxy.Cut(block: false);

        await Wait("A holt Verpasstes nach", () => Count(a, channel, "zwei") >= 1 && Count(a, stranger, "privat zwei") >= 1);
        await Task.Delay(1500, _stop.Token);
        Assert.Equal((1, 1, 1, 1), (Count(a, channel, "eins"), Count(a, channel, "zwei"), Count(a, friend, "privat eins"), Count(a, stranger, "privat zwei")));

        // Der Topic-Wechsel kommt als Zeile nach, nicht nur als neuer Stand (daraus entsteht der Eintrag im Posteingang).
        await Wait("A sieht den Topic-Wechsel", () => Chat(a, channel)!.Lines.ToArray().Count(l => l.IsTopic && l.IsReplayed && l.Text.Contains("neues Topic")) == 1);

        // Ein neues Gerät findet Channel und private Chats.
        var b = Device(server.Port);
        await Wait("B bekommt den Verlauf", () => Count(b, channel, "zwei") == 1 && Count(b, friend, "privat eins") == 1 && Count(b, stranger, "privat zwei") == 1);
        await Task.Delay(1500, _stop.Token);
        Assert.Equal((1, 1), (Count(b, channel, "eins"), Count(b, channel, "zwei")));
        var unread = (Chat(b, channel)!.Unread, Chat(b, stranger)!.Unread);

        // Was A liest, gilt auch auf B.
        a.ReportRead(Chat(a, stranger)!);
        a.ReportRead(Chat(a, channel)!);
        await Wait($"B übernimmt den Lesestand (ungelesen vorher {unread})", () => Chat(b, channel)!.Unread == 0 && Chat(b, stranger)!.Unread == 0);

        // Und ein drittes Gerät bekommt ihn beim Verbinden.
        var c = Device(server.Port);
        await Wait("C bekommt den Verlauf", () => Count(c, channel, "zwei") == 1 && Count(c, stranger, "privat zwei") == 1);
        await Task.Delay(1500, _stop.Token);
        Assert.Equal((0, 0), (Chat(c, channel)!.Unread, Chat(c, stranger)!.Unread));
    }

    [Fact]
    public async Task Client_adds_the_first_network_of_a_new_user()
    {
        if (Upstream is null) return;
        var bot = "m" + Random.Shared.Next(10000, 99999);
        var (host, port) = (Upstream.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        var users = new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), admin = true, networks = Array.Empty<object>() } };
        var text = JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 6697 }, users, dcc = new { address = "" } });
        var path = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(path, text);
        var config = BouncerConfig.Parse(text);
        config.Listen.Port = 0;
        var server = new BouncerServer(config, _folder) { ConfigPath = path };
        server.Start();
        _running = server.RunAsync(_stop.Token);

        var session = new IrcSession(new("127.0.0.1", server.Port, false, "anna") { Account = "anna", AccountPassword = "geheim123", UseSasl = true });
        _sessions.Add(session);
        _ = session.RunAsync();
        await Wait("Verwaltung ohne Netz", () => session.HasBouncerAdmin);
        Assert.Empty((await session.BouncerStateAsync()).Networks);
        await session.AdminAsync(new Dictionary<string, object?> { ["op"] = "addNetwork", ["network"] = "test", ["host"] = host, ["port"] = port, ["tls"] = false, ["nick"] = bot });
        // Der Bouncer trennt, der Client verbindet neu und ist im Netz.
        await Wait("im neuen Netz", () => session.Nick == bot && session.HasBouncerAdmin);
        Assert.Equal("test", Assert.Single((await session.BouncerStateAsync()).Networks).Name);
    }

    private IrcSession Device(int port)
    {
        var session = new IrcSession(new("127.0.0.1", port, false, "annar") { ServerPassword = "anna/test:geheim123" });
        _sessions.Add(session);
        _ = session.RunAsync();
        return session;
    }

    private static Conversation? Chat(IrcSession session, string name) => session.Conversations.ToArray().FirstOrDefault(c => c.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    private static int Count(IrcSession session, string name, string text) => Chat(session, name)?.Lines.ToArray().Count(l => l.Text == text) ?? 0;

    private async Task Wait(string what, Func<bool> done)
    {
        for (var i = 0; i < 300; i++)
        {
            try { if (done()) return; }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { } // Liste ändert sich gerade.
            await Task.Delay(100, _stop.Token);
        }
        Assert.Fail(what + "\n" + string.Join("\n", _sessions.SelectMany((s, i) => s.Conversations.Select(c => $"{i} {c.Name} ungelesen={c.Unread}: {string.Join(" | ", c.Lines.Select(l => l.Text))}"))));
    }

    private sealed class Peer(TcpClient client) : IDisposable
    {
        private readonly StreamReader _reader = new(client.GetStream(), Encoding.UTF8);
        private readonly StreamWriter _writer = new(client.GetStream(), new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
        public async Task Say(params string[] lines) { foreach (var line in lines) await _writer.WriteLineAsync(line); }
        public async Task Until(string part, CancellationToken stop)
        {
            while (await _reader.ReadLineAsync(stop) is { } line) if (line.Contains(part)) return;
            throw new IOException("zu");
        }
        public void Dispose() => client.Dispose();
    }

    private async Task<Peer> Friend(string host, int port, string nick, string channel)
    {
        var client = new TcpClient();
        await client.ConnectAsync(host, port, _stop.Token);
        var peer = new Peer(client);
        _open.Add(peer);
        await peer.Say($"NICK {nick}", "USER f 0 * :f", $"JOIN {channel}");
        await peer.Until(" 366 ", _stop.Token);
        return peer;
    }

    /// <summary>Leitet zum Bouncer weiter und lässt die Verbindung auf Wunsch abreißen.</summary>
    private sealed class Proxy : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly List<TcpClient> _links = [];
        private volatile bool _blocked;
        public int Port { get; }

        public Proxy(int target)
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Accept(target);
        }

        private async Task Accept(int target)
        {
            try
            {
                while (true)
                {
                    var from = await _listener.AcceptTcpClientAsync();
                    if (_blocked) { from.Dispose(); continue; }
                    var to = new TcpClient();
                    await to.ConnectAsync(IPAddress.Loopback, target);
                    lock (_links) _links.AddRange([from, to]);
                    _ = from.GetStream().CopyToAsync(to.GetStream()).ContinueWith(_ => to.Dispose());
                    _ = to.GetStream().CopyToAsync(from.GetStream()).ContinueWith(_ => from.Dispose());
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
        }

        public void Cut(bool block)
        {
            _blocked = block;
            if (!block) return;
            lock (_links) { foreach (var link in _links) link.Dispose(); _links.Clear(); }
        }

        public void Dispose() { Cut(true); _listener.Stop(); }
    }
}
