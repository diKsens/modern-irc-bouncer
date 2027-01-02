using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using IrcClient.Bouncer;

namespace ModernIrcBouncer.Tests;

/// <summary>Braucht einen echten IRC-Server, z. B. ngircd: IRC_TEST_SERVER=127.0.0.1:16667. Ohne ihn werden die Tests übersprungen.</summary>
public sealed class ServerTests : IAsyncLifetime
{
    private static readonly string? Upstream = Environment.GetEnvironmentVariable("IRC_TEST_SERVER");
    private readonly string _folder = Directory.CreateTempSubdirectory("bnc").FullName;
    private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(60));
    private readonly List<Peer> _devices = [];
    private Task _running = Task.CompletedTask;
    private BouncerServer? _server;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        foreach (var device in _devices) device.Dispose();
        _stop.Cancel();
        await _running;
        Directory.Delete(_folder, true);
    }

    private void Start(object users, bool tls, object? dcc = null)
    {
        var listen = new Dictionary<string, object> { ["address"] = "127.0.0.1", ["port"] = 1 };
        if (tls)
        {
            using var key = RSA.Create(2048);
            using var certificate = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            File.WriteAllText(Path.Combine(_folder, "cert.pem"), certificate.ExportCertificatePem());
            File.WriteAllText(Path.Combine(_folder, "key.pem"), key.ExportPkcs8PrivateKeyPem());
            listen["certificate"] = Path.Combine(_folder, "cert.pem");
            listen["key"] = Path.Combine(_folder, "key.pem");
        }
        var config = BouncerConfig.Parse(JsonSerializer.Serialize(new { listen, users, dcc = dcc ?? new { address = "" } }));
        config.Listen.Port = 0;
        _server = new BouncerServer(config, _folder);
        _server.Relay.AllowPrivatePeers = true;
        _server.Start();
        _running = _server.RunAsync(_stop.Token);
    }

    [Fact]
    public async Task Logs_in_to_services_and_asks_for_operator_without_devices()
    {
        if (Upstream is null) return;
        IrcClient.Bouncer.Network.OpDelay = TimeSpan.FromMilliseconds(300);
        IrcClient.Bouncer.Network.RuleSecond = TimeSpan.FromMilliseconds(100);
        var (bot, channel) = ("o" + Random.Shared.Next(10000, 99999), "#o" + Random.Shared.Next(10000, 99999));
        var (nickserv, chanserv) = ("N" + bot, "C" + bot);
        var login = await Plain(Upstream);
        await login.Send($"NICK {nickserv}", $"USER s 0 * :s");
        await login.Until(" 376 ");
        var op = await Plain(Upstream);
        await op.Send($"NICK {chanserv}", "USER s 0 * :s", $"JOIN {channel}");
        await op.Until(" 366 ");

        var network = new
        {
            name = "test", host = Upstream.Split(':')[0], port = int.Parse(Upstream.Split(':')[1]), tls = false, nick = bot, channels = new[] { channel },
            account = "konto", accountPassword = "geheim$me",
            rules = new[] { new { name = "NickServ", target = nickserv, text = "IDENTIFY $konto $passwort", waitSeconds = 1 } },
            autoOp = new[] { channel }, opService = chanserv,
        };
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } }, tls: false);

        await login.Until($"PRIVMSG {nickserv} :IDENTIFY konto geheim$me");
        await op.Until($"PRIVMSG {chanserv} :OP {channel}");
        await op.Send($"MODE {channel} +o {bot}");
        await op.Until($"+o {bot}");
        // Nimmt ihm jemand den Rang, holt er ihn zurück.
        await op.Send($"MODE {channel} -o {bot}");
        await op.Until($"PRIVMSG {chanserv} :OP {channel}");

        // Das Passwort taucht bei keinem Gerät auf.
        var device = await Login("anna/test:geheim123");
        await device.Send("PING :fertig");
        var seen = new StringBuilder();
        string line;
        do seen.AppendLine(line = await device.Until("")); while (!line.Contains("fertig"));
        Assert.DoesNotContain("IDENTIFY", seen.ToString());
    }

    [Fact]
    public async Task Runs_scripts_that_answer_once_without_a_device()
    {
        if (Upstream is null) return;
        var (bot, channel) = ("s" + Random.Shared.Next(10000, 99999), "#s" + Random.Shared.Next(10000, 99999));
        var scripts = Directory.CreateDirectory(Path.Combine(_folder, "scripts", "anna", "test")).FullName;
        File.WriteAllText(Path.Combine(scripts, "a.js"), "irc.on('text', e => { if (e.text === '!js') e.reply('pong js ' + irc.me); });");
        File.WriteAllText(Path.Combine(scripts, "b.py"), "def text(e):\n    if e.text == '!py':\n        e.reply('pong py')\nirc.on('text', text)\n");
        File.WriteAllText(Path.Combine(scripts, "c.mrc"), "alias gruss { msg $chan gruss an $1 }\non *:TEXT:!mrc:#:{ msg $chan pong mrc $nick }\n");
        var peer = await Plain(Upstream);
        var other = "p" + bot;
        await peer.Send($"NICK {other}", "USER p 0 * :p", $"JOIN {channel}");
        await peer.Until(" 366 ");
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { Network(bot, channel) } } }, tls: false);
        await peer.Until($"JOIN ");
        await Task.Delay(4000, _stop.Token); // Die Skripte melden sich nach dem Netz an.

        await peer.Send($"PRIVMSG {channel} :!js");
        await peer.Until($"pong js {bot}");
        await peer.Send($"PRIVMSG {channel} :!py");
        await peer.Until("pong py");
        await peer.Send($"PRIVMSG {channel} :!mrc");
        await peer.Until($"pong mrc {other}");

        var device = await Login("anna/test:geheim123");
        await device.Send("PRIVMSG *bouncer :scripts");
        await device.Until("c.mrc");
        // Was das Gerät selbst schreibt, löst die Skripte nicht aus, und CTCP beantworten sie nicht.
        await device.Send($"PRIVMSG {channel} :!js", $"PRIVMSG {channel} :ende");
        await peer.Send($"PRIVMSG {bot} :\u0001VERSION\u0001");
        var seen = new StringBuilder();
        await peer.Until(":ende");
        await device.Send($"PRIVMSG *bouncer :run {channel} gruss alle");
        await peer.Until("gruss an alle");
        File.WriteAllText(Path.Combine(scripts, "d.js"), "irc.on('text', e => { if (e.text === '!neu') e.reply('pong neu'); });");
        await device.Send("PRIVMSG *bouncer :scripts reload");
        await Task.Delay(4000, _stop.Token);
        await peer.Send($"PRIVMSG {channel} :!neu");
        await peer.Until("pong neu");
        await Task.Delay(1500, _stop.Token);
        await peer.Send("PING :fertig");
        string line;
        do seen.AppendLine(line = await peer.Until("")); while (!line.Contains("fertig"));
        Assert.DoesNotContain("pong", seen.ToString());
        Assert.DoesNotContain("VERSION", seen.ToString());

        // Ein angehaltenes Skript schweigt, die übrigen antworten weiter.
        await device.Send("PRIVMSG *bouncer :scripts stop a.js");
        await Task.Delay(5000, _stop.Token);
        await peer.Send($"PRIVMSG {channel} :!js", $"PRIVMSG {channel} :!py", $"PRIVMSG {channel} :fertig");
        await device.Until(":fertig");
        await Task.Delay(1500, _stop.Token);
        await peer.Send("PING :ende2");
        seen.Clear();
        do seen.AppendLine(line = await peer.Until("")); while (!line.Contains("ende2"));
        Assert.Contains("pong py", seen.ToString());
        Assert.DoesNotContain("pong js", seen.ToString());
    }

    [Fact]
    public async Task Scripts_are_uploaded_edited_started_and_stopped_from_a_device()
    {
        var network = new { name = "test", host = "127.0.0.1", port = 1, tls = false, nick = "bot" };
        Start(new object[]
        {
            new { name = "anna", passwordHash = Passwords.Hash("geheim123"), manageScripts = true, networks = new[] { network } },
            new { name = "bert", passwordHash = Passwords.Hash("geheim456"), manageScripts = false, networks = new[] { network } },
        }, tls: false);
        var device = await Login("anna/test:geheim123");
        await device.Send("PRIVMSG *modernirc :HELLO 2");
        await device.Until("ADMIN ON 1");
        var number = 0;
        Task<JsonElement> Ask(Peer peer, object request) => Admin_(peer, $"{++number}", request);
        static bool Ok(JsonElement answer) => answer.GetProperty("ok").GetBoolean();
        var folder = Path.Combine(_folder, "scripts", "anna", "test");

        Assert.True((await Ask(device, new { op = "get" })).GetProperty("manageScripts").GetBoolean());
        // Länger als eine gewöhnliche Anfrage sein darf.
        var text = "// " + new string('ä', 5000) + "\n";
        foreach (var name in new[] { "../x.js", "/etc/x.js", ".x.js", "x.sh", "a\\b.js" })
            Assert.False(Ok(await Ask(device, new { op = "writeScript", network = "test", name, text })), name);
        Assert.True((await Ask(device, new { op = "writeScript", network = "test", name = "a.js", text })).GetProperty("created").GetBoolean());
        var shared = Path.Combine(_folder, "shared-scripts", "a.js");
        Assert.Equal(text, File.ReadAllText(shared));

        async Task<JsonElement> Only() => Assert.Single((await Ask(device, new { op = "listScripts", network = "test" })).GetProperty("scripts").EnumerateArray().ToArray());
        Assert.False((await Only()).GetProperty("active").GetBoolean());
        Assert.True(Ok(await Ask(device, new { op = "setScript", network = "test", name = "a.js", active = true })));
        Assert.True((await Only()).GetProperty("active").GetBoolean());
        Assert.False(Ok(await Ask(device, new { op = "writeScript", network = "test", name = "a.js", text = "neu" })));
        Assert.True(Ok(await Ask(device, new { op = "writeScript", network = "test", name = "a.js", text = "neu", replace = true })));
        Assert.Equal("neu", (await Ask(device, new { op = "readScript", network = "test", name = "a.js" })).GetProperty("text").GetString());
        Assert.True((await Only()).GetProperty("active").GetBoolean());
        await device.Send("PRIVMSG *bouncer :scripts stop a.js");
        await device.Until("a.js ");
        Assert.False((await Only()).GetProperty("active").GetBoolean());
        Assert.True(Ok(await Ask(device, new { op = "deleteScript", network = "test", name = "a.js" })));
        Assert.False(File.Exists(shared));

        // Eine von Hand abgelegte Datei gehört nur zu diesem Netz und läuft wie bisher gleich.
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "eigen.js"), "alt");
        var mine = await Only();
        Assert.True(mine.GetProperty("active").GetBoolean());
        Assert.False(mine.GetProperty("shared").GetBoolean());
        Assert.True(Ok(await Ask(device, new { op = "writeScript", network = "test", name = "eigen.js", text = "neu", replace = true })));
        Assert.Equal("neu", File.ReadAllText(Path.Combine(folder, "eigen.js")));
        Assert.True(Ok(await Ask(device, new { op = "deleteScript", network = "test", name = "eigen.js" })));
        Assert.True(Ok(await Ask(device, new { op = "writeScript", network = "test", name = "g.js", text = "eins" })));

        var other = await Login("bert/test:geheim456");
        await other.Send("PRIVMSG *modernirc :HELLO 2");
        await other.Until("ADMIN ON 1");
        Assert.False((await Ask(other, new { op = "get" })).GetProperty("manageScripts").GetBoolean());
        foreach (var request in new object[]
        {
            new { op = "writeScript", network = "test", name = "b.js", text = "x" },
            new { op = "readScript", network = "test", name = "b.js" },
            new { op = "deleteScript", network = "test", name = "b.js" },
        })
            Assert.False(Ok(await Ask(other, request)));
        Assert.False(Directory.Exists(Path.Combine(_folder, "scripts", "bert")));

        // Das gemeinsame Skript startet jeder nur für sich.
        async Task<bool> Active(Peer peer) => Assert.Single((await Ask(peer, new { op = "listScripts", network = "test" })).GetProperty("scripts").EnumerateArray().ToArray()).GetProperty("active").GetBoolean();
        Assert.False(await Active(other));
        Assert.True(Ok(await Ask(other, new { op = "setScript", network = "test", name = "g.js", active = true })));
        Assert.True(await Active(other));
        Assert.False(await Active(device));
        // Nach Löschen und neuem Hochladen ist es wieder für alle angehalten.
        Assert.True(Ok(await Ask(device, new { op = "deleteScript", network = "test", name = "g.js" })));
        Assert.True(Ok(await Ask(device, new { op = "writeScript", network = "test", name = "g.js", text = "zwei" })));
        Assert.False(await Active(other));
    }

    [Fact]
    public void The_admin_is_set_from_the_command_line()
    {
        var config = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(config, """{ "listen": { "address": "127.0.0.1" }, "users": [ { "name": "anna", "passwordHash": "%" } ] }""".Replace("%", Passwords.Hash("geheim123")));
        Admin.SetAdmin(config, "Anna", true);
        Assert.True(BouncerConfig.Parse(File.ReadAllText(config)).Users[0].IsAdmin);
        Admin.SetAdmin(config, "anna", false);
        Assert.False(BouncerConfig.Parse(File.ReadAllText(config)).Users[0].IsAdmin);
    }

    /// <summary>ngircd kann weder echo-message noch Zurückziehen, deshalb spielt der Test hier selbst das Netz.</summary>
    [Fact]
    public async Task Own_messages_carry_the_id_of_the_network_and_can_be_retracted()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var network = new { name = "test", host = "127.0.0.1", port = ((IPEndPoint)listener.LocalEndpoint).Port, tls = false, nick = "bot", channels = new[] { "#c" }, accountPassword = "",
            rules = new[] { new { name = "NickServ", target = "NickServ", text = "IDENTIFY geheim" } } };
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } }, tls: false);
        using var tcp = await listener.AcceptTcpClientAsync(_stop.Token);
        var server = new Peer(tcp, tcp.GetStream(), _stop.Token);
        await server.Until("CAP LS");
        await server.Send(":s CAP * LS :message-tags echo-message draft/message-redaction");
        var request = await server.Until("CAP REQ");
        await server.Send($":s CAP * ACK {request[request.IndexOf(':')..]}");
        await server.Until("CAP END");
        await server.Send(":s 001 bot :Hallo", ":s 376 bot :Ende");
        await server.Until("JOIN #c");
        await server.Send(":bot!b@h JOIN #c", ":s 366 bot #c :Ende");

        var device = await Connect();
        await device.Send("CAP LS 302", "PASS :anna/test:geheim123", "NICK egal", "USER egal 0 * :egal", "CAP REQ :message-tags echo-message", "CAP END");
        await device.Until("NEW :draft/message-redaction");
        await device.Send("CAP REQ :draft/message-redaction", "PRIVMSG #c :hallo");
        await device.Until("ACK :draft/message-redaction");
        await server.Until("PRIVMSG #c :hallo");
        // Das Echo der Anmeldung darf nirgends ankommen.
        await server.Send("@msgid=geheim :bot!b@h PRIVMSG NickServ :IDENTIFY geheim", "@msgid=abc :bot!b@h PRIVMSG #c :hallo");
        var seen = await device.Until("PRIVMSG");
        Assert.Contains("msgid=abc", seen);
        Assert.EndsWith("PRIVMSG #c :hallo", seen);

        // Reaktionen stehen nicht im Verlauf des Netzes, der Bouncer reicht sie einem neuen Gerät nach.
        // Der Client zeigt Reaktionen nur von Leuten, die im Channel sind.
        await server.Send(":eva!e@h JOIN #c");
        await server.Send("@+reply=abc;+draft/react=👍 :eva!e@h TAGMSG #c", "@+reply=abc;+draft/react=🎉 :eva!e@h TAGMSG #c",
            "@+reply=abc;+draft/unreact=🎉 :eva!e@h TAGMSG #c", "@+reply=unbekannt;+draft/react=👍 :eva!e@h TAGMSG #c");
        await device.Until("+reply=unbekannt");
        var later = await Connect();
        await later.Send("CAP REQ :message-tags server-time batch draft/chathistory", "PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a", "CAP END");
        await later.Until(" 366 ");
        await later.Send("CHATHISTORY LATEST #c * 10");
        await later.Until("BATCH -");
        var reaction = await later.Until("TAGMSG #c");
        Assert.Contains("+reply=abc;+draft/react=👍", reaction);
        Assert.Contains(":eva!", reaction);
        await later.Send("PING ende");
        Assert.DoesNotContain("TAGMSG", await later.Until("PONG"));

        // Der Client selbst setzt sie an die nachgeholte Zeile.
        var session = new IrcClient.Core.IrcSession(new("127.0.0.1", _server!.Port, false, "a") { ServerPassword = "anna/test:geheim123" });
        _ = session.RunAsync();
        bool Shown()
        {
            try { return session.Conversations.ToArray().SelectMany(c => c.Lines.ToArray()).Any(l => l.MessageId == "abc" && l.Reactions.Any(r => r.Emoji == "👍" && r.Nicks.Contains("eva"))); }
            catch (InvalidOperationException) { return false; } // Liste ändert sich gerade.
        }
        for (var i = 0; i < 100 && !Shown(); i++) await Task.Delay(100, _stop.Token);
        Assert.True(Shown());
        await session.QuitAsync();

        await device.Send("REDACT #c abc");
        await server.Until("REDACT #c abc");
        await server.Send(":bot!b@h REDACT #c abc");
        await device.Until("REDACT #c abc");
        await device.Send("PRIVMSG *modernirc :SEARCH 1 10 * hallo");
        Assert.EndsWith("END 1 0", await device.Until("*modernirc!"));
    }

    [Fact]
    public async Task A_certificate_made_on_the_server_logs_in_right_away()
    {
        if (Upstream is null) return;
        var nick = "k" + Random.Shared.Next(10000, 99999);
        Start(new[] { new { name = "anna", networks = new[] { Network(nick) } } }, tls: true);
        var config = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(config, $$"""
            // Kommentar
            { "listen": { "port": 6697, "certificate": "{{_folder}}/cert.pem", "key": "{{_folder}}/key.pem" },
              "users": [ { "name": "anna", "networks": [] } ] }
            """.Replace("\\", "/"));

        Assert.True(Admin.AddUser(config, "bert", "libera", "irc.libera.chat", "bert", "geheim123"));
        Assert.False(Admin.AddUser(config, "Bert", "oftc", "irc.oftc.net:6667", "bert", ""));
        Assert.Throws<InvalidDataException>(() => Admin.AddUser(config, "bert", "libera", "irc.libera.chat", "bert", ""));
        var parsed = BouncerConfig.Parse(File.ReadAllText(config));
        Assert.Equal(["libera", "oftc"], parsed.Users[1].Networks.Select(n => n.Name));
        Assert.False(parsed.Users[1].Networks[1].Tls);

        var (_, file, fingerprint) = Admin.CreateCertificate(config, "anna", null);
        Assert.Equal(fingerprint, IrcClient.Core.ClientCertificate.Fingerprint(file));
        Assert.Equal(fingerprint, Admin.Trust(config, "bert", file, "laptop").Fingerprint);
        Admin.CreateCertificate(config, "anna", Path.Combine(_folder, "zweites.pem"));

        using var certificate = IrcClient.Core.ClientCertificate.Load(Path.Combine(_folder, "zweites.pem"));
        var device = await Connect(certificate, tls: true);
        await device.Send("PASS :anna/test", "NICK egal", "USER egal 0 * :egal");
        await device.Until(" 001 ");
    }

    [Fact]
    public async Task Ident_names_the_user_only_to_the_server_of_the_connection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var network = new { name = "test", host = "127.0.0.1", port, tls = false, nick = "Dik_", channels = Array.Empty<string>() };
        var config = BouncerConfig.Parse(JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 1 }, ident = new { address = "127.0.0.1", port = 0 },
            users = new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } } }));
        config.Listen.Port = 0;
        _server = new BouncerServer(config, _folder);
        _server.Start();
        _running = _server.RunAsync(_stop.Token);

        using var tcp = await listener.AcceptTcpClientAsync(_stop.Token);
        var local = ((IPEndPoint)tcp.Client.RemoteEndPoint!).Port;
        // Erst wenn der Bouncer etwas gesendet hat, kennt sein Ident die Verbindung.
        await new Peer(tcp, tcp.GetStream(), _stop.Token).Until("CAP LS");
        async Task<string> Ask(string query)
        {
            while (_server.Ident.Port == 0) await Task.Delay(50, _stop.Token);
            var peer = await Plain($"127.0.0.1:{_server.Ident.Port}");
            await peer.Send(query);
            return await peer.Line();
        }

        Assert.Equal($"{local}, {port} : USERID : UNIX : dik", await Ask($"{local}, {port}"));
        // Ein durch NAT veränderter Port findet die einzige Verbindung dorthin trotzdem.
        Assert.EndsWith("USERID : UNIX : dik", await Ask($"1, {port}"));
        Assert.EndsWith("ERROR : NO-USER", await Ask($"{local}, 1"));
        Assert.Equal("", await Ask("unsinn"));
        Assert.Null(_server.Ident.Reply(IPAddress.Parse("192.0.2.1"), "x"));
        Assert.EndsWith("NO-USER", _server.Ident.Reply(IPAddress.Parse("192.0.2.1"), $"{local}, {port}")!);
    }

    private static async Task<JsonElement> Admin_(Peer device, string id, object request)
    {
        var json = JsonSerializer.Serialize(request);
        // In Stücken, so wie lange Anfragen ankommen.
        var chunks = json.Chunk(Math.Clamp(json.Length / 2, 1, 350)).Select(c => new string(c)).ToList();
        await device.Send([.. chunks.Select((c, i) => $"PRIVMSG *modernirc :ADMIN {id} {(i < chunks.Count - 1 ? 1 : 0)} {c}")]);
        var answer = new StringBuilder();
        while (true)
        {
            var line = await device.Until($"ADMIN {id} ");
            var parts = line[line.IndexOf($"ADMIN {id} ", StringComparison.Ordinal)..].Split(' ', 4);
            answer.Append(parts[3]);
            if (parts[2] == "0") return JsonDocument.Parse(answer.ToString()).RootElement.Clone();
        }
    }

    [Fact]
    public async Task Networks_are_managed_while_the_bouncer_runs()
    {
        if (Upstream is null) return;
        var (nick, channel) = ("v" + Random.Shared.Next(10000, 99999), "#v" + Random.Shared.Next(10000, 99999));
        var (host, port) = (Upstream.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        var first = new { name = "test", host, port, tls = false, nick, accountPassword = "geheim-netz" };
        var users = new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), admin = true, networks = new[] { first } } };
        Start(users, tls: false);
        var path = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(path, "// Kommentar\n" + JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 1 }, users }));
        _server!.ConfigPath = path;

        var peer = await Plain(Upstream);
        await peer.Send($"NICK p{nick}", "USER p 0 * :p", $"JOIN {channel}");
        await peer.Until(" 366 ");

        var device = await Login("anna/test:geheim123");
        await device.Send("PRIVMSG *modernirc :HELLO 2");
        await device.Until("ADMIN ON 1");
        var got = await Admin_(device, "1", new { op = "get" });
        Assert.True(got.GetProperty("networks")[0].GetProperty("hasAccountPassword").GetBoolean());
        Assert.DoesNotContain("geheim-netz", got.ToString());

        // Ein zweites Netz kommt dazu, ohne Neustart.
        var two = "w" + nick;
        Assert.True((await Admin_(device, "2", new { op = "addNetwork", network = "zwei", host, port, tls = false, nick = two })).GetProperty("ok").GetBoolean());
        Assert.True((await Admin_(device, "3", new { op = "join", network = "zwei", channel })).GetProperty("ok").GetBoolean());
        await peer.Until($":{two}!");
        Assert.False((await Admin_(device, "4", new { op = "addNetwork", network = "zwei", host, port, nick = two })).GetProperty("ok").GetBoolean());
        Assert.False((await Admin_(device, "5", new { op = "setNetwork", network = "zwei", host = "" })).GetProperty("ok").GetBoolean());
        Assert.False((await Admin_(device, "6", new { op = "join", network = "fremd", channel })).GetProperty("ok").GetBoolean());

        // Umbenennen und auf einen anderen Server zeigen: Channels ziehen mit, das Passwort nicht.
        Assert.True((await Admin_(device, "7", new { op = "setNetwork", network = "zwei", newName = "drei" })).GetProperty("ok").GetBoolean());
        await peer.Until($"JOIN ");
        got = await Admin_(device, "8", new { op = "get" });
        var third = got.GetProperty("networks").EnumerateArray().Single(n => n.GetProperty("name").GetString() == "drei");
        Assert.Equal(channel, third.GetProperty("channels")[0].GetProperty("name").GetString());
        var moved = await Admin_(device, "9", new { op = "setNetwork", network = "test", host = "localhost", autoOp = new[] { channel } });
        Assert.True(moved.GetProperty("ok").GetBoolean());
        got = await Admin_(device, "10", new { op = "get" });
        var changed = got.GetProperty("networks").EnumerateArray().Single(n => n.GetProperty("name").GetString() == "test");
        Assert.False(changed.GetProperty("hasAccountPassword").GetBoolean());
        Assert.Equal("localhost", changed.GetProperty("host").GetString());
        Assert.DoesNotContain("geheim-netz", File.ReadAllText(path));

        Assert.True((await Admin_(device, "11", new { op = "removeNetwork", network = "drei" })).GetProperty("ok").GetBoolean());
        await peer.Until(" QUIT ");

        // Was von außen in die Datei kommt, gilt nach wenigen Sekunden.
        Admin.AddUser(path, "bert", "test", $"{host}:{port}", "b" + nick, "geheim456");
        await Task.Delay(3000, _stop.Token);
        var bert = await Login("bert/test:geheim456");
        await bert.Until(" 001 ");
    }

    private static object Network(string nick, params string[] channels)
    {
        var (host, port) = (Upstream!.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        return new { name = "test", host, port, tls = false, nick, channels };
    }

    [Fact]
    public async Task Networks_are_managed_with_commands_to_the_bouncer()
    {
        if (Upstream is null) return;
        var nick = "c" + Random.Shared.Next(10000, 99999);
        var channel = "#" + nick;
        var (host, port) = (Upstream.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        var network = new { name = "test", host, port, tls = false, nick, accountPassword = "sehrgeheim" };
        var users = new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), admin = true, networks = new[] { network } } };
        Start(users, tls: false);
        var config = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 6697 }, users, dcc = new { address = "" } }));
        _server!.ConfigPath = config;
        var device = await Login("anna/test:geheim123");

        var seen = new StringBuilder();
        async Task<string> Say(string command, string expected)
        {
            await device.Send("PRIVMSG *bouncer :" + command);
            string line;
            try { do seen.AppendLine(line = await device.Until("*bouncer!")); while (!line.Contains(expected)); }
            catch (OperationCanceledException) { throw new Exception(command + " ohne " + expected + "\n" + seen); }
            return line;
        }
        NetworkConfig Saved(string name = "test") => BouncerConfig.Parse(File.ReadAllText(config)).Users[0].Networks.Single(n => n.Name == name);

        await Say("help", "addnetwork");
        await Say("help", "pair:");
        await Say("join " + channel, channel);
        await device.Until(" 366 ");
        await Say("autoop add " + channel, "Gespeichert");
        await Say("away bin weg", "Gespeichert");
        Assert.Equal(("bin weg", channel), (Saved().Away, Saved().AutoOp.Single()));
        await Say("away default", "Gespeichert");
        await Say("autoop remove " + channel, "Gespeichert");
        Assert.Null(Saved().Away);
        Assert.Empty(Saved().AutoOp);
        await Say("status", "Abwesend");

        await Say("addnetwork zwei irc.invalid 6667", "ohne TLS");
        Assert.Equal((6667, false, nick), (Saved("zwei").Port, Saved("zwei").Tls, Saved("zwei").Nick));
        await Say("networks", "zwei: irc.invalid:6667");
        await Say("delnetwork zwei", "entfernt");
        await Say("delnetwork zwei", "gibt es nicht");

        await Say("addserver irc.invalid +7000", "Passwörter gelöscht");
        Assert.Equal(("irc.invalid", 7000, true, ""), (Saved().Fallbacks[0].Host, Saved().Fallbacks[0].Port, Saved().Fallbacks[0].Tls, Saved().AccountPassword));
        await Say("set password neu und geheim", "Gespeichert");
        Assert.Equal("neu und geheim", Saved().AccountPassword);
        await Say("delserver irc.invalid", "Passwörter gelöscht");
        Assert.Empty(Saved().Fallbacks);
        await Say("addnetwork drei irc.invalid abc", "Port");
        await Say("set unsinn 1", "set nick");
        Assert.DoesNotContain("geheim", seen.ToString());

        await Say("set password", "set nick");
        Assert.Equal("", Saved().AccountPassword);
        await Say("set password bleibt", "Gespeichert");
        await Say("set password", "set nick");
        Assert.Equal("bleibt", Saved().AccountPassword);
        await Say("unset password", "Gelöscht");
        Assert.Equal("", Saved().AccountPassword);
        await Say("delnetwork test", "letzte Netz");

        // Falsch adressiert geht nichts ans Netz.
        var other = await Plain(Upstream);
        await other.Send($"NICK z{nick[1..]}", "USER z 0 * :z", "JOIN " + channel);
        await other.Until(" 366 ");
        // Nach den Änderungen verbindet der Bouncer neu, erst danach kommt wieder etwas an.
        var reached = other.Until(":bereit");
        while (!reached.IsCompleted)
        {
            await device.Send("JOIN " + channel, $"PRIVMSG {channel} :bereit");
            await Task.WhenAny(reached, Task.Delay(1000, _stop.Token));
        }
        await reached;
        await device.Send($"PRIVMSG *bouncer,{channel} :set password streng", $"NOTICE *Bouncer :set password streng", $"NOTICE *modernirc,z{nick[1..]} :streng", $"PRIVMSG {channel} :danach");
        var upstream = new StringBuilder();
        string got;
        do upstream.AppendLine(got = await other.Until("")); while (!got.Contains("danach"));
        Assert.DoesNotContain("streng", upstream.ToString());
    }

    [Fact]
    public async Task Networks_of_one_user_never_reach_the_data_of_another()
    {
        object Net(string name) => new { name, host = "127.0.0.1", port = 1, tls = false, nick = "n" };
        var users = new[]
        {
            new { name = "anna", passwordHash = Passwords.Hash("geheim123"), admin = true, networks = new[] { Net("test") } },
            new { name = "anna_b", passwordHash = Passwords.Hash("geheim456"), admin = false, networks = new[] { Net("priv"), Net("alt") } },
        };
        Start(users, tls: false);
        var config = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 6697 }, users, dcc = new { address = "" } }));
        _server!.ConfigPath = config;
        var theirs = Storage.Folder(_folder, "anna_b", "priv");
        var written = File.GetLastWriteTimeUtc(Path.Combine(theirs, "archive.db"));

        var device = await Login("anna/test:geheim123");
        async Task Say(string command, string expected)
        {
            await device.Send("PRIVMSG *bouncer :" + command);
            while (!(await device.Until("*bouncer!")).Contains(expected)) { }
        }
        await Say("addnetwork b_priv irc.invalid 6667", "ohne TLS");
        Assert.NotEqual(theirs, Storage.Folder(_folder, "anna", "b_priv"));
        await Say("addnetwork .. irc.invalid", "geht nicht");
        await Say("rename .", "geht nicht");
        await Say("delnetwork b_priv", "entfernt");
        // Die Daten des entfernten Netzes werden beim Umbenennen nicht überschrieben.
        await Say("rename b_priv", "früheren Netzes");
        Assert.Equal(written, File.GetLastWriteTimeUtc(Path.Combine(theirs, "archive.db")));
    }

    [Fact]
    public async Task Empty_list_entries_are_refused()
    {
        foreach (var list in (string[])["autoOp", "fallbacks", "channels", "rules", "guards", "perform"])
            Assert.Throws<InvalidDataException>(() => BouncerConfig.Parse($$"""
                { "listen": { "address": "127.0.0.1" }, "users": [ { "name": "a", "passwordHash": "{{Passwords.Hash("geheim123")}}",
                  "networks": [ { "name": "n", "host": "h", "nick": "n", "{{list}}": [null] } ] } ] }
                """));
        Assert.Throws<InvalidDataException>(() => BouncerConfig.Parse("""{ "users": [null] }"""));
        await Task.CompletedTask;
    }

    [Fact]
    public void Old_data_moves_to_its_new_place_unless_it_is_ambiguous()
    {
        var hash = Passwords.Hash("geheim123");
        var config = BouncerConfig.Parse(JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1" }, users = new[]
        {
            new { name = "anna", passwordHash = hash, networks = new[] { new { name = "b_priv", host = "h", nick = "n" }, new { name = "eins", host = "h", nick = "n" } } },
            new { name = "anna_b", passwordHash = hash, networks = new[] { new { name = "priv", host = "h", nick = "n" }, new { name = "x", host = "h", nick = "n" } } },
        } }));
        Directory.CreateDirectory(Path.Combine(_folder, "archive"));
        Directory.CreateDirectory(Path.Combine(_folder, "files", "anna_eins"));
        File.WriteAllText(Path.Combine(_folder, "archive", "anna_eins.db"), "a");
        File.WriteAllText(Path.Combine(_folder, "archive", "anna_b_priv.db"), "b");
        File.WriteAllText(Path.Combine(_folder, "archive", "anna_b_x.db"), "x");

        Storage.Migrate(config, _folder);

        Assert.Equal("a", File.ReadAllText(Path.Combine(Storage.Folder(_folder, "anna", "eins"), "archive.db")));
        Assert.True(Directory.Exists(Path.Combine(Storage.Folder(_folder, "anna", "eins"), "files")));
        // anna/b_priv und anna_b/priv hießen früher gleich, deren Datei bekommt niemand.
        Assert.False(File.Exists(Path.Combine(Storage.Folder(_folder, "anna", "b_priv"), "archive.db")));
        Assert.False(File.Exists(Path.Combine(Storage.Folder(_folder, "anna_b", "priv"), "archive.db")));
        Assert.True(File.Exists(Path.Combine(_folder, "archive", "anna_b_priv.db")));
        Assert.Equal("x", File.ReadAllText(Path.Combine(Storage.Folder(_folder, "anna_b", "x"), "archive.db")));
    }

    [Fact]
    public async Task A_user_without_a_network_adds_the_first_one_after_logging_in()
    {
        if (Upstream is null) return;
        var nick = "n" + Random.Shared.Next(10000, 99999);
        var (host, port) = (Upstream.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { Network(nick) } } }, tls: false);
        var config = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 6697 }, users = Array.Empty<object>(), dcc = new { address = "" } }));
        Assert.True(Admin.AddUser(config, "bert", null, "", "", "geheim456"));
        Assert.Throws<InvalidDataException>(() => Admin.AddUser(config, "bert", null, "", "", ""));
        _server!.Apply(BouncerConfig.Parse(File.ReadAllText(config)));
        _server.ConfigPath = config;

        // Einmal wie das Fenster, einmal wie im Chat.
        var device = await Bert();
        await device.Until(" 376 ");
        await device.Send("PRIVMSG *modernirc :HELLO 2");
        await device.Until("ADMIN ON 1");
        var state = await Admin_(device, "1", new { op = "get" });
        Assert.Equal(0, state.GetProperty("networks").GetArrayLength());
        await device.Send("PRIVMSG *bouncer :join #x");
        await device.Until("addnetwork");
        await device.Send($"PRIVMSG *bouncer :addnetwork test {host} {port} {nick}b");
        await device.Until("angelegt");
        // Die Verbindung endet, beim nächsten Mal ist man im Netz.
        await Assert.ThrowsAsync<IOException>(() => device.Until("kommt nie"));
        var again = await Bert();
        Assert.Contains($" {nick}b ", await again.Until(" 001 "));
    
        async Task<Peer> Bert()
        {
            var peer = await Connect();
            await peer.Send("PASS :geheim456", "NICK bert", "USER bert 0 * :bert");
            return peer;
        }
    }

    private async Task<Peer> Connect(X509Certificate2? certificate = null, bool tls = false)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync("127.0.0.1", _server!.Port, _stop.Token);
        Stream stream = tcp.GetStream();
        if (tls)
        {
            var secure = new SslStream(stream);
            await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
                ClientCertificates = certificate is null ? null : [certificate],
            }, _stop.Token);
            stream = secure;
        }
        var device = new Peer(tcp, stream, _stop.Token);
        _devices.Add(device);
        return device;
    }

    private async Task<Peer> Login(string password)
    {
        var device = await Connect();
        await device.Send($"PASS :{password}", "NICK egal", "USER egal 0 * :egal");
        return device;
    }

    [Fact]
    public async Task Stays_connected_and_tells_every_device_the_state()
    {
        if (Upstream is null) return;
        var nick = "b" + Random.Shared.Next(10000, 99999);
        var channel = "#" + nick;
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { Network(nick, channel) } } }, tls: false);

        var first = await Login("anna/test:geheim123");
        await first.Until($"366 {nick} {channel}");
        await first.Send($"TOPIC {channel} :Hallo Welt");
        await first.Until("TOPIC");

        var second = await Login("anna/test:geheim123");
        await second.Until($"332 {nick} {channel} :Hallo Welt");
        await second.Until($"353 {nick} = {channel} :@{nick}");

        // Was ein Gerät schreibt, sieht auch das andere.
        await first.Send($"PRIVMSG {channel} :von Gerät eins");
        Assert.Contains($":{nick}!", await second.Until("von Gerät eins"));

        // Geht ein Gerät, bleibt der Bouncer im Channel.
        await first.Send("QUIT :tschüss");
        await second.Send($"NAMES {channel}");
        await second.Until($"= {channel} :@{nick}");

        // Verlassene Channels bleiben auch nach einem Neustart verlassen.
        await second.Send($"PART {channel}");
        await second.Until("PART");
        Assert.Contains(channel, File.ReadAllText(Path.Combine(_folder, "channels.json")));
        var saved = new ChannelStore(Path.Combine(_folder, "channels.json")).Load("anna/test");
        Assert.Empty(saved.Joined);
        Assert.Contains(channel, saved.Parted);
    }

    [Fact]
    public async Task Refuses_wrong_passwords_and_blocks_guessing()
    {
        if (Upstream is null) return;
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { Network("b" + Random.Shared.Next(10000, 99999)) } } }, tls: false);
        for (var i = 0; i < 5; i++) await (await Login("anna/test:falsch")).Until(" 464 ");
        // Danach hilft auch das richtige Passwort nicht.
        var blocked = await Connect();
        await Assert.ThrowsAnyAsync<IOException>(async () =>
        {
            await blocked.Send("PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a");
            await blocked.Until(" 001 ");
        });
    }

    [Fact]
    public async Task Certificate_replaces_the_password()
    {
        if (Upstream is null) return;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var made = new CertificateRequest("CN=anna", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var mine = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherMade = new CertificateRequest("CN=anna", otherKey, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var other = X509CertificateLoader.LoadPkcs12(otherMade.Export(X509ContentType.Pkcs12), null);
        var nick = "b" + Random.Shared.Next(10000, 99999);
        // Ohne passwordHash geht es nur mit Zertifikat.
        Start(new[] { new { name = "anna", certificates = new[] { mine.GetCertHashString(HashAlgorithmName.SHA256) }, networks = new[] { Network(nick) } } }, tls: true);

        // Serverpasswort "nutzer/netz".
        var byPass = await Connect(mine, tls: true);
        await byPass.Send("PASS :anna/test", "NICK a", "USER a 0 * :a");
        await byPass.Until(" 001 ");

        // SASL EXTERNAL, wie es viele Clients können.
        var bySasl = await Connect(mine, tls: true);
        await bySasl.Send("CAP LS 302", "NICK a", "USER a 0 * :a", "CAP REQ :sasl", "AUTHENTICATE EXTERNAL");
        await bySasl.Until("AUTHENTICATE +");
        await bySasl.Send("AUTHENTICATE +");
        await bySasl.Until(" 903 ");
        await bySasl.Send("CAP END");
        await bySasl.Until(" 001 ");

        var stranger = await Connect(other, tls: true);
        await stranger.Send("PASS :anna/test", "NICK a", "USER a 0 * :a");
        await stranger.Until(" 464 ");
    }

    [Fact]
    public async Task Keeps_what_a_device_missed_and_can_search_it()
    {
        if (Upstream is null) return;
        var nick = "b" + Random.Shared.Next(10000, 99999);
        var channel = "#" + nick;
        var other = nick + "o";
        var hash = Passwords.Hash("geheim123");
        Start(new[]
        {
            new { name = "anna", passwordHash = hash, networks = new[] { Network(nick, channel) } },
            new { name = "bert", passwordHash = hash, networks = new[] { Network(other, channel) } },
        }, tls: false);

        var laptop = await Login("anna/test@laptop:geheim123");
        await laptop.Until($"366 {nick} {channel}");
        var bert = await Login("bert/test:geheim123");
        await bert.Until($"366 {other} {channel}");
        await laptop.Send("QUIT");
        await Assert.ThrowsAnyAsync<IOException>(() => laptop.Until("nie"));

        await bert.Send($"PRIVMSG {channel} :verpasste \u0002Nachricht\u0002", $"PRIVMSG {nick} :privat für dich", "PRIVMSG NickServ :IDENTIFY geheim", $"TOPIC {channel} :neues Thema");
        await Task.Delay(1000);

        var back = await Connect();
        await back.Send("CAP REQ :server-time", "PASS :anna/test@laptop:geheim123", "NICK a", "USER a 0 * :a", "CAP END");
        var missed = await back.Until("verpasste");
        Assert.StartsWith("@time=", missed);
        Assert.Contains($" PRIVMSG {channel} :verpasste \u0002Nachricht", missed);
        await back.Until($" PRIVMSG {nick} :privat für dich");
        var topic = await back.Until($" TOPIC {channel} :neues Thema");
        Assert.Contains($" :{other}!", topic);

        await back.Send("PRIVMSG *modernirc :HELLO 1");
        await back.Until(":HELLO 3");
        await back.Send($"PRIVMSG *modernirc :READ {channel}", "PRIVMSG *modernirc :SEARCH 7 10 * nachricht");
        var hit = await back.Until("HIT 7 ");
        Assert.EndsWith($"{channel} {other} msg verpasste Nachricht", hit);
        await back.Until("END 7 0");

        // Ein anderes Gerät erfährt den Lesestand.
        var phone = await Login("anna/test@phone:geheim123");
        await phone.Send("PRIVMSG *modernirc :HELLO 1");
        await phone.Until($" {channel}");
        await phone.Send("PRIVMSG *modernirc :status");
        Assert.Contains("2 ", await phone.Until("Arch"));
    }

    [Fact]
    public async Task Pairs_a_device_once_and_can_revoke_it()
    {
        if (Upstream is null) return;
        using var mine = NewCertificate();
        using var thief = NewCertificate();
        var nick = "b" + Random.Shared.Next(10000, 99999);
        Start(new[] { new { name = "anna", networks = new[] { Network(nick) } } }, tls: true);
        var code = _server!.Devices.CreateCode("anna");

        var pairing = await Connect(mine, tls: true);
        await pairing.Send($"PAIR {code.ToLowerInvariant()} :Mein Laptop");
        Assert.EndsWith($"PAIRED anna test {nick}", await pairing.Until("PAIRED"));

        // Ein Code gilt nur einmal.
        var again = await Connect(thief, tls: true);
        await again.Send($"PAIR {code} :x");
        await again.Until(" 464 ");

        var device = await Connect(mine, tls: true);
        await device.Send("CAP REQ :sasl", "NICK a", "USER a 0 * :a", "AUTHENTICATE EXTERNAL");
        await device.Until("AUTHENTICATE +");
        await device.Send("AUTHENTICATE " + Convert.ToBase64String("anna/test"u8.ToArray()), "CAP END");
        await device.Until(" 001 ");
        await device.Send("PRIVMSG *bouncer :devices");
        await device.Until("MeinLaptop");
        await device.Send("PRIVMSG *bouncer :revoke meinlaptop");
        await Assert.ThrowsAnyAsync<IOException>(() => device.Until("nie"));

        var after = await Connect(mine, tls: true);
        await after.Send("PASS :anna/test", "NICK a", "USER a 0 * :a");
        await after.Until(" 464 ");
    }

    [Fact]
    public async Task Relays_files_in_both_directions()
    {
        if (Upstream is null) return;
        var nick = "b" + Random.Shared.Next(10000, 99999);
        var friend = nick + "f";
        var hash = Passwords.Hash("geheim123");
        Start(new[] { new { name = "anna", passwordHash = hash, networks = new[] { Network(nick) } } }, tls: true,
            dcc: new { address = "127.0.0.1", firstPort = 50100, lastPort = 50105 });

        var device = await Connect(tls: true);
        await device.Send("PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a");
        await device.Until(" 001 ");
        await device.Send("PRIVMSG *modernirc :HELLO 2");
        await device.Until("RELAY ON");

        // Die Gegenseite ist ein gewöhnlicher Client direkt am IRC-Server.
        var peer = await Plain(Upstream);
        await peer.Send($"NICK {friend}", "USER f 0 * :f");
        await peer.Until(" 001 ");
        await Task.Delay(500);

        // Empfangen: Die Gegenseite bietet an und lauscht selbst.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        await peer.Send($"PRIVMSG {nick} :\u0001DCC SEND \"a b.txt\" 2130706433 {port} 5\u0001");
        var offer = await device.Until("RELAY OFFER");
        Assert.Contains($" {friend}!", offer);
        Assert.EndsWith(" SEND 5 a b.txt", offer);
        var id = offer.Split("RELAY OFFER ")[1].Split(' ')[0];
        await device.Send($"PRIVMSG *modernirc :RELAY ACCEPT {id} 0");
        var token = (await device.Until("RELAY GO A")).Split(' ')[^1];

        var download = await Connect(tls: true);
        await download.Send($"RELAY {token}");
        using (var sender = await listener.AcceptTcpClientAsync(_stop.Token))
        {
            await sender.GetStream().WriteAsync("hallo"u8.ToArray(), _stop.Token);
            Assert.Equal("OK 0", await download.Line());
            Assert.Equal("hallo", await download.Bytes(5));
            await download.Raw([0, 0, 0, 5]);
            var ack = new byte[4];
            await sender.GetStream().ReadExactlyAsync(ack, _stop.Token);
            Assert.Equal(5, ack[3]);
        }

        // Senden: Der Bouncer bietet an, die Gegenseite verbindet sich zu ihm.
        await device.Send($"PRIVMSG *modernirc :RELAY SEND 1 {friend} 5 c.txt");
        token = (await device.Until("RELAY GO S")).Split(' ')[^1];
        var made = (await peer.Until("DCC SEND")).TrimEnd('\u0001').Split(' ');
        var upload = await Connect(tls: true);
        await upload.Send($"RELAY {token}");
        using var receiver = new TcpClient();
        await receiver.ConnectAsync(IPAddress.Loopback, int.Parse(made[^2]), _stop.Token);
        Assert.StartsWith("OK 0 ", await upload.Line());
        await upload.Raw("welt!"u8.ToArray());
        var got = new byte[5];
        await receiver.GetStream().ReadExactlyAsync(got, _stop.Token);
        Assert.Equal("welt!"u8.ToArray(), got);

        // Ein Schlüssel gilt nur einmal.
        var thief = await Connect(tls: true);
        await thief.Send($"RELAY {token}");
        await Assert.ThrowsAnyAsync<IOException>(() => thief.Until("OK"));
    }

    [Fact]
    public async Task Speaks_ircv3_with_devices_that_ask_for_it()
    {
        if (Upstream is null) return;
        var nick = "c" + Random.Shared.Next(10000, 99999);
        var friend = nick + "f";
        var channel = "#" + nick;
        var hash = Passwords.Hash("geheim123");
        Start(new[] { new { name = "anna", passwordHash = hash, networks = new[] { Network(nick, channel) } } }, tls: false);
        await Task.Delay(1500);

        var modern = await Connect();
        await modern.Send("CAP LS 302");
        Assert.Contains("draft/chathistory", await modern.Until(" LS "));
        await modern.Send("CAP REQ :message-tags server-time batch echo-message draft/chathistory draft/read-marker", "PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a", "CAP END");
        await modern.Until(" ACK ");
        await modern.Until("CHATHISTORY=200");
        await modern.Until($" MARKREAD {channel} *");
        await modern.Until(" 366 ");

        var plain = await Connect();
        await plain.Send("PASS :anna/test:geheim123", "NICK b", "USER b 0 * :b");
        await plain.Until(" 366 ");

        var peer = await Plain(Upstream);
        await peer.Send($"NICK {friend}", "USER f 0 * :f");
        await peer.Until(" 001 ");
        await peer.Send($"JOIN {channel}");
        await peer.Until(" 366 ");
        foreach (var text in new[] { "eins", "zwei", "drei" }) await peer.Send($"PRIVMSG {channel} :{text}");
        var live = await modern.Until(":drei");
        Assert.StartsWith("@time=", live);
        Assert.Contains("msgid=", live);
        Assert.DoesNotContain("msgid=", await plain.Until(":drei"));

        // Eigene Zeilen kommen nur mit echo-message zurück, bei den anderen Geräten immer.
        await modern.Send($"PRIVMSG {channel} :vier");
        Assert.Contains("msgid=", await modern.Until(":vier"));
        await plain.Until(":vier");

        await modern.Send($"CHATHISTORY LATEST {channel} * 2");
        var open = await modern.Until(" BATCH +");
        Assert.DoesNotContain("chathistory-end", open);
        var third = await modern.Until("PRIVMSG");
        Assert.Contains(":drei", third);
        Assert.Contains(":vier", await modern.Until("PRIVMSG"));
        await modern.Until(" BATCH -");

        var id = third.Split("msgid=")[1].Split(';', ' ')[0];
        await modern.Send($"CHATHISTORY BEFORE {channel} msgid={id} 10");
        Assert.Contains("chathistory-end", await modern.Until(" BATCH +"));
        Assert.Contains(":eins", await modern.Until("PRIVMSG"));
        Assert.Contains(":zwei", await modern.Until("PRIVMSG"));
        await modern.Until(" BATCH -");

        await modern.Send("CHATHISTORY TARGETS timestamp=2020-01-01T00:00:00.000Z timestamp=2099-01-01T00:00:00.000Z 10");
        await modern.Until($"CHATHISTORY TARGETS {channel} ");

        var stamp = third.Split("time=")[1].Split(';', ' ')[0];
        await modern.Send($"MARKREAD {channel} timestamp={stamp}");
        await modern.Until($"MARKREAD {channel} timestamp={stamp}");
        // Zurück geht der Stand nicht.
        await modern.Send($"MARKREAD {channel} timestamp=2020-01-01T00:00:00.000Z");
        await modern.Until($"MARKREAD {channel} timestamp={stamp}");
    }

    [Fact]
    public async Task Looks_after_nick_away_and_channel_while_nobody_is_connected()
    {
        if (Upstream is null) return;
        var nick = "d" + Random.Shared.Next(10000, 99999);
        var channel = "#" + nick;
        var (host, port) = (Upstream.Split(':')[0], int.Parse(Upstream.Split(':')[1]));
        IrcClient.Bouncer.Network.NickCheck = TimeSpan.FromSeconds(1);

        // Jemand sitzt schon auf dem Nick.
        var squatter = await Plain(Upstream);
        await squatter.Send($"NICK {nick}", "USER s 0 * :s");
        await squatter.Until(" 001 ");
        var guards = new[] { new { channel, lines = 3, seconds = 10 } };
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { new { name = "test", host, port, tls = false, nick, channels = new[] { channel }, guards } } } }, tls: false);
        await Task.Delay(1500);
        await squatter.Send("QUIT");
        await Task.Delay(2500);

        // Der Bouncer ist der erste im Channel und damit Operator. Kein Gerät ist da.
        var peer = await Plain(Upstream);
        await peer.Send($"NICK {nick}f", "USER f 0 * :f");
        await peer.Until(" 001 ");
        await peer.Send($"WHOIS {nick}");
        await peer.Until($" 301 {nick}f {nick} :");
        await peer.Send($"JOIN {channel}");
        await peer.Until(" 366 ");
        foreach (var i in Enumerable.Range(1, 3)) await peer.Send($"PRIVMSG {channel} :{i}");
        Assert.Contains($"{nick}f :Flood", await peer.Until(" KICK "));

        // Mit einem Gerät ist die Abwesenheit vorbei.
        var device = await Connect();
        await device.Send("PASS :anna/test:geheim123", "NICK x", "USER x 0 * :x");
        await device.Until(" 366 ");
        await Task.Delay(500);
        await peer.Send($"WHOIS {nick}");
        var whois = new List<string>();
        do whois.Add(await peer.Until($" {nick}f "));
        while (!whois[^1].Contains(" 318 "));
        Assert.DoesNotContain(whois, l => l.Contains(" 301 "));
    }

    [Fact]
    public async Task Keeps_files_from_allowed_nicks_until_a_device_fetches_them()
    {
        if (Upstream is null) return;
        var nick = "e" + Random.Shared.Next(10000, 99999);
        var friend = nick + "f";
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { Network(nick) } } }, tls: true,
            dcc: new { address = "127.0.0.1", firstPort = 50110, lastPort = 50115 });

        var device = await Connect(tls: true);
        await device.Send("PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a");
        await device.Until(" 001 ");
        await Task.Delay(1500);
        await device.Send($"PRIVMSG *bouncer :accept add {friend}");
        await device.Until(friend);
        await device.Send("QUIT");
        await Task.Delay(500);

        var peer = await Plain(Upstream);
        await peer.Send($"NICK {friend}", "USER f 0 * :f");
        await peer.Until(" 001 ");
        await peer.Send($"PRIVMSG {nick} :\u0001DCC SEND brief.txt 2130706433 0 5 9\u0001");
        var answer = (await peer.Until("DCC SEND")).TrimEnd('\u0001').Split(' ');
        using (var sender = new TcpClient())
        {
            await sender.ConnectAsync(IPAddress.Loopback, int.Parse(answer[^3]), _stop.Token);
            await sender.GetStream().WriteAsync("brief"u8.ToArray(), _stop.Token);
            var ack = new byte[4];
            await sender.GetStream().ReadExactlyAsync(ack, _stop.Token);
            Assert.Equal(5, ack[3]);
        }
        await Task.Delay(500);

        var later = await Connect(tls: true);
        await later.Send("PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a");
        await later.Until(" 001 ");
        await later.Send("PRIVMSG *modernirc :HELLO 2");
        var offer = await later.Until("RELAY OFFER");
        Assert.EndsWith(" SEND 5 brief.txt", offer);
        var id = offer.Split("RELAY OFFER ")[1].Split(' ')[0];
        await later.Send($"PRIVMSG *modernirc :RELAY ACCEPT {id} 2");
        var token = (await later.Until("RELAY GO A")).Split(' ')[^1];
        var download = await Connect(tls: true);
        await download.Send($"RELAY {token}");
        Assert.Equal("OK 2", await download.Line());
        Assert.Equal("ief", await download.Bytes(3));
        await download.Raw([0, 0, 0, 5]);
        download.Dispose();
        await Task.Delay(1000);
        await later.Send("PRIVMSG *bouncer :files");
        await later.Until("Eingang ist leer");
    }

    [Fact]
    public async Task Tunnels_to_a_web_server_for_previews()
    {
        if (Upstream is null) return;
        var nick = "g" + Random.Shared.Next(10000, 99999);
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { Network(nick) } } }, tls: true);
        var device = await Connect(tls: true);
        await device.Send("PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a");
        await device.Until(" 001 ");
        await device.Send("PRIVMSG *modernirc :HELLO 2");
        await device.Until("TUNNEL ON");

        using var web = new TcpListener(IPAddress.Loopback, 0);
        web.Start();
        await device.Send($"PRIVMSG *modernirc :RELAY TUNNEL 7 127.0.0.1 {((IPEndPoint)web.LocalEndpoint).Port}");
        var token = (await device.Until("RELAY GO T 7")).Split(' ')[^1];
        var tunnel = await Connect(tls: true);
        await tunnel.Send($"RELAY {token}");
        using var visitor = await web.AcceptTcpClientAsync(_stop.Token);
        Assert.Equal("OK 0", await tunnel.Line());
        await tunnel.Raw("frage"u8.ToArray());
        var got = new byte[5];
        await visitor.GetStream().ReadExactlyAsync(got, _stop.Token);
        await visitor.GetStream().WriteAsync("antwort"u8.ToArray(), _stop.Token);
        Assert.Equal("antwort", await tunnel.Bytes(7));
    }

    [Fact]
    public void Sync_keeps_what_is_newer_on_the_bouncer()
    {
        var folder = Directory.CreateTempSubdirectory().FullName;
        var store = new SyncStore(Path.Combine(folder, "anna.json"));
        var first = store.Exchange(new() { ["a"] = new(0, [1]) });
        Assert.Equal((1L, null as byte[]), (first["a"].Version, first["a"].Data));
        // Ein neues Gerät mit eigenem Inhalt bekommt den vorhandenen.
        Assert.Equal([1], store.Exchange(new() { ["a"] = new(0, [2]) })["a"].Data!);
        // Eine Änderung auf dem aktuellen Stand gilt und erreicht das andere Gerät.
        Assert.Equal(2, store.Exchange(new() { ["a"] = new(1, [3]) })["a"].Version);
        Assert.Equal([3], store.Exchange(new() { ["a"] = new(1, null) })["a"].Data!);
        Directory.Delete(folder, true);
    }

    [Fact]
    public async Task A_new_password_ends_the_sessions_of_the_old_one()
    {
        var network = new { name = "test", host = "127.0.0.1", port = 1, tls = false, nick = "bot" };
        var users = new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } };
        Start(users, tls: false);
        var path = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 1 }, users }));
        _server!.ConfigPath = path;
        var device = await Login("anna/test:geheim123");
        await device.Until(" 001 ");
        Admin.SetPassword(path, "anna", Passwords.Hash("neuesPasswort"));
        await Assert.ThrowsAsync<IOException>(() => device.Until("kommt nie"));
    }

    [Fact]
    public async Task Only_the_admin_sets_servers_and_the_others_choose_from_them()
    {
        object Net(string name, int port) => new { name, host = "127.0.0.1", port, tls = false, nick = "bot" };
        var users = new object[]
        {
            new { name = "anna", passwordHash = Passwords.Hash("geheim123"), admin = true, networks = new[] { Net("test", 1), Net("zwei", 2) } },
            new { name = "bert", passwordHash = Passwords.Hash("geheim456"), networks = new[] { Net("test", 1), Net("alt", 9) } },
        };
        Start(users, tls: false);
        var path = Path.Combine(_folder, "bouncer.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new { listen = new { address = "127.0.0.1", port = 1 }, users }));
        _server!.ConfigPath = path;
        NetworkConfig Saved(int user, string name) => BouncerConfig.Parse(File.ReadAllText(path)).Users[user].Networks.Single(n => n.Name == name);
        async Task<Peer> Manager(string login)
        {
            var peer = await Login(login);
            await peer.Send("PRIVMSG *modernirc :HELLO 2");
            await peer.Until("ADMIN ON 1");
            return peer;
        }
        var number = 0;
        async Task<bool> Ok(Peer peer, object request) => (await Admin_(peer, $"{++number}", request)).GetProperty("ok").GetBoolean();

        var bert = await Manager("bert/test:geheim456");
        var state = await Admin_(bert, "get", new { op = "get" });
        Assert.False(state.GetProperty("admin").GetBoolean());
        Assert.Equal(["test", "zwei"], state.GetProperty("available").EnumerateArray().Select(n => n.GetProperty("name").GetString()!).Order());

        foreach (var request in new object[]
        {
            new { op = "addNetwork", network = "eigen", host = "127.0.0.1", port = 3, tls = false, nick = "n" },
            new { op = "addNetwork", network = "zwei", host = "127.0.0.1", port = 3, tls = false, nick = "n" },
            new { op = "setNetwork", network = "test", port = 3 },
            new { op = "setNetwork", network = "alt", host = "example.org" },
            new { op = "setNetwork", network = "test", newName = "anders" },
        })
            Assert.False(await Ok(bert, request));
        await bert.Send("PRIVMSG *bouncer :setserver example.org");
        await bert.Until("dmin");

        Assert.True(await Ok(bert, new { op = "addNetwork", network = "ZWEI", nick = "berti" }));
        Assert.Equal(("zwei", 2, "berti"), (Saved(1, "zwei").Name, Saved(1, "zwei").Port, Saved(1, "zwei").Nick));
        Assert.True(await Ok(bert, new { op = "setNetwork", network = "test", nick = "neu", accountPassword = "pw" }));

        // Zieht der Admin ein Netz um, gilt das auch für alle, die es gewählt haben, deren Passwörter gehen nicht mit.
        var anna = await Manager("anna/test:geheim123");
        Assert.True(await Ok(anna, new { op = "setNetwork", network = "test", port = 4 }));
        Assert.Equal((4, "neu", ""), (Saved(1, "test").Port, Saved(1, "test").Nick, Saved(1, "test").AccountPassword));
        Assert.Equal(9, Saved(1, "alt").Port);
        Assert.True(await Ok(anna, new { op = "addNetwork", network = "drei", host = "127.0.0.1", port = 5, tls = false, nick = "n" }));
    }

    [Fact]
    public async Task Makes_room_when_strangers_fill_up_the_places()
    {
        var network = new { name = "test", host = "127.0.0.1", port = 1, tls = false, nick = "bot" };
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } }, tls: false);
        var address = $"127.0.0.1:{_server!.Port}";
        // Eine Adresse allein darf nur wenige offen halten, deshalb kommen sie hier von mehreren.
        var idle = new List<Peer>();
        for (var i = 0; i < BouncerServer.MaxUnauthenticated; i++) idle.Add(await Plain(address, $"127.0.0.{2 + i / BouncerServer.MaxPending}"));
        await Task.Delay(500, _stop.Token);
        var device = await Plain(address);
        await device.Send("PASS :anna/test:geheim123", "NICK a", "USER a 0 * :a");
        await device.Until(" 001 ");
        // Die älteste hat Platz gemacht.
        Assert.Equal("", await idle[0].Line());
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("192.168.0.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("192.0.2.1", false)]
    [InlineData("2002:7f00:1::1", false)]
    [InlineData("2001:0:1::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("2a00:1450::1", true)]
    public void Relay_never_connects_into_private_networks(string address, bool allowed) => Assert.Equal(allowed, DccRequest.IsPublic(IPAddress.Parse(address)));

    [Fact]
    public async Task Ends_a_connection_that_floods_before_logging_in()
    {
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = Array.Empty<object>() } }, tls: false);
        var stranger = await Plain($"127.0.0.1:{_server!.Port}");
        await stranger.Send([.. Enumerable.Repeat("PING :" + new string('A', 2000), 100)]);
        var answers = 0;
        try
        {
            while (await stranger.Line() is { Length: > 0 } line)
            {
                Assert.True(line.Length < 300);
                answers++;
            }
        }
        catch (IOException) { } // Die Gegenseite hat hart getrennt, weil noch Ungelesenes anstand.
        Assert.InRange(answers, 0, 64);
    }

    [Fact]
    public async Task Does_not_pass_on_lines_from_the_network_that_pose_as_the_bouncer()
    {
        using var fake = new TcpListener(IPAddress.Loopback, 0);
        fake.Start();
        var network = new { name = "test", host = "127.0.0.1", port = ((IPEndPoint)fake.LocalEndpoint).Port, tls = false, nick = "anna" };
        Start(new[] { new { name = "anna", passwordHash = Passwords.Hash("geheim123"), networks = new[] { network } } }, tls: false);
        using var upstream = await fake.AcceptTcpClientAsync(_stop.Token);
        var server = new Peer(upstream, upstream.GetStream(), _stop.Token);
        await server.Until("USER ");
        await server.Send(":irc.test 001 anna :hi");
        var device = await Login("anna/test:geheim123");
        await device.Until(" 376 ");
        await server.Send(":*modernirc!x@y PRIVMSG anna :SYNC ON", ":*Bouncer!x@y NOTICE anna :gefälscht", ":bob!b@host PRIVMSG anna :echt");
        var seen = new StringBuilder();
        string line;
        do seen.AppendLine(line = await device.Until("")); while (!line.EndsWith(":echt"));
        Assert.DoesNotContain("SYNC ON", seen.ToString());
        Assert.DoesNotContain("gefälscht", seen.ToString());
    }

    [Theory]
    [InlineData("::ffff:192.0.2.7", "192.0.2.7")]
    [InlineData("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::")]
    public void Counts_attempts_per_connection_not_per_ipv6_address(string address, string counted) =>
        Assert.Equal(IPAddress.Parse(counted), BouncerServer.Source(IPAddress.Parse(address)));

    private async Task<Peer> Plain(string server, string? from = null)
    {
        var tcp = from is null ? new TcpClient() : new TcpClient(new IPEndPoint(IPAddress.Parse(from), 0));
        await tcp.ConnectAsync(server.Split(':')[0], int.Parse(server.Split(':')[1]), _stop.Token);
        var peer = new Peer(tcp, tcp.GetStream(), _stop.Token);
        _devices.Add(peer);
        return peer;
    }

    private static X509Certificate2 NewCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var made = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
    }

    private sealed class Peer(TcpClient tcp, Stream stream, CancellationToken ct) : IDisposable
    {
        private readonly StreamReader _reader = new(stream, Encoding.UTF8);

        public async Task Send(params string[] lines) => await stream.WriteAsync(Encoding.UTF8.GetBytes(string.Join("", lines.Select(l => l + "\r\n"))), ct);

        public async Task<string> Until(string part)
        {
            while (await _reader.ReadLineAsync(ct) is { } line)
                if (line.Contains(part)) return line;
            throw new IOException($"Verbindung zu, ohne \"{part}\"");
        }

        /// <summary>Eine Zeile byteweise, damit keine Daten dahinter verschluckt werden.</summary>
        public async Task<string> Line()
        {
            var line = new List<byte>();
            var one = new byte[1];
            while (await stream.ReadAsync(one, ct) == 1 && one[0] != '\n') line.Add(one[0]);
            return Encoding.UTF8.GetString([.. line]).TrimEnd('\r');
        }

        public async Task<string> Bytes(int count)
        {
            var buffer = new byte[count];
            await stream.ReadExactlyAsync(buffer, ct);
            return Encoding.UTF8.GetString(buffer);
        }

        public async Task Raw(byte[] data) => await stream.WriteAsync(data, ct);

        public void Dispose() => tcp.Dispose();
    }
}
