using System.Text.Json.Nodes;
using IrcClient.Bouncer;

namespace ModernIrcBouncer.Tests;

public sealed class CliTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("cli").FullName;
    private string Config => Path.Combine(_folder, "bouncer.json");
    private string _password = "geheim123";

    public CliTests() => File.WriteAllText(Config, """
        { "listen": { "address": "127.0.0.1", "port": 1 },
          "users": [ { "name": "anna", "passwordHash": "HASH", "networks": [ { "name": "test", "host": "127.0.0.1", "port": 1, "tls": false, "nick": "anna" } ] } ] }
        """.Replace("HASH", Passwords.Hash("geheim123")));

    public void Dispose() => Directory.Delete(_folder, true);

    private (int? Code, string Out, string Errors) Run(params string[] args)
    {
        var (output, errors) = (new StringWriter(), new StringWriter());
        var code = new Cli(output, errors, _ => _password, _ => false).Run([args[0], Config, .. args[1..]]);
        return (code, output.ToString(), errors.ToString());
    }

    private JsonObject Json(params string[] args) => JsonNode.Parse(Run([.. args, "--json"]).Out)!.AsObject();

    private BouncerConfig Parsed() => BouncerConfig.Parse(File.ReadAllText(Config));

    [Fact]
    public void Starting_the_bouncer_is_not_a_command()
    {
        var cli = new Cli(TextWriter.Null, TextWriter.Null, _ => "", _ => false);
        Assert.Null(cli.Run([]));
        Assert.Null(cli.Run([Config]));
        Assert.Equal(1, cli.Run(["gibtesnicht", "x", "y"]));
        Assert.Equal(0, cli.Run(["help"]));
    }

    [Fact]
    public void Manages_users_and_networks_in_the_file()
    {
        Assert.Equal(0, Run("adduser", "bert", "libera", "irc.libera.chat", "bert").Code);
        Assert.Equal(0, Run("addnetwork", "bert", "oftc", "irc.oftc.net:6667", "bert").Code);
        Assert.Equal(1, Run("addnetwork", "bert", "OFTC", "irc.oftc.net", "bert").Code);
        Assert.Equal(2, Json("users")["users"]!.AsArray().Count);

        Assert.Equal(0, Run("disconnect", "bert/oftc").Code);
        Assert.False(Parsed().Users[1].Networks[1].Enabled);
        Assert.Equal(0, Run("connect", "bert", "oftc").Code);
        Assert.True(Parsed().Users[1].Networks[1].Enabled);
        Assert.Equal(0, Run("delnetwork", "bert/oftc").Code);
        Assert.Single(Parsed().Users[1].Networks);

        _password = "neuesPasswort";
        Assert.Equal(0, Run("passwd", "bert").Code);
        Assert.True(Passwords.Verify("neuesPasswort", Parsed().Users[1].PasswordHash));
        _password = "kurz";
        Assert.Equal(1, Run("passwd", "bert").Code);
        Assert.Contains("\"ok\": false", Run("passwd", "niemand", "--json").Out);
    }

    [Fact]
    public void Removing_a_user_keeps_the_data_away_from_a_namesake()
    {
        Assert.Equal(0, Run("adduser", "bert").Code);
        var devices = new DeviceStore(_folder);
        devices.Add("bert", new string('A', 64), "laptop");
        var archive = Path.Combine(_folder, "users", "bert", "libera");
        Directory.CreateDirectory(archive);
        var channels = new ChannelStore(Path.Combine(_folder, "channels.json"));
        channels.Save("bert/libera", new Dictionary<string, string> { ["#geheim"] = "schluessel" }, []);
        channels.Save("anna/test", new Dictionary<string, string> { ["#a"] = "" }, []);

        // Ohne Bestätigung passiert nichts.
        Assert.Equal(1, Run("deluser", "bert").Code);
        Assert.Equal(2, Parsed().Users.Count);

        Assert.Equal(0, Run("deluser", "Bert", "--yes").Code);
        Assert.Single(Parsed().Users);
        Assert.Empty(devices.List("bert"));
        Assert.False(Directory.Exists(Path.Combine(_folder, "users", "bert")));
        channels = new ChannelStore(Path.Combine(_folder, "channels.json"));
        Assert.Empty(channels.Load("bert/libera").Joined);
        Assert.Single(channels.Load("anna/test").Joined);
        Assert.Single(Directory.GetDirectories(Path.Combine(_folder, "removed")));
        // Der letzte Nutzer bleibt, sonst startet der Bouncer nicht.
        Assert.Equal(1, Run("deluser", "anna", "--yes").Code);
    }

    [Fact]
    public void Backs_up_and_restores()
    {
        var before = File.ReadAllText(Config);
        var scripts = Path.Combine(_folder, "scripts", "anna", "test");
        Directory.CreateDirectory(scripts);
        File.WriteAllText(Path.Combine(scripts, "a.js"), "// a");
        using (var database = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(scripts, "x.db")};Pooling=False"))
        {
            database.Open();
            using var create = database.CreateCommand();
            create.CommandText = "CREATE TABLE t(x); INSERT INTO t VALUES (1)";
            create.ExecuteNonQuery();
        }
        // Anderes im selben Ordner gehört nicht dem Bouncer und bleibt, wo es ist.
        var foreign = Path.Combine(_folder, "fremd", "notizen.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(foreign)!);
        File.WriteAllText(foreign, "meins");
        var made = Json("backup")["file"]!.GetValue<string>();
        using (var tar = new System.Formats.Tar.TarReader(new System.IO.Compression.GZipStream(File.OpenRead(made), System.IO.Compression.CompressionMode.Decompress)))
            while (tar.GetNextEntry() is { } entry) Assert.DoesNotContain("notizen", entry.Name);

        File.Delete(Path.Combine(scripts, "a.js"));
        Run("adduser", "bert");
        var restored = Json("restore", made);

        Assert.True(restored["ok"]!.GetValue<bool>(), restored.ToJsonString());
        Assert.Equal(before, File.ReadAllText(Config));
        Assert.Equal("// a", File.ReadAllText(Path.Combine(scripts, "a.js")));
        Assert.True(File.Exists(Path.Combine(scripts, "x.db")));
        Assert.Equal("meins", File.ReadAllText(foreign));
        Assert.Contains("bert", File.ReadAllText(Path.Combine(restored["previous"]!.GetValue<string>(), "bouncer.json")));
        File.WriteAllText(Path.Combine(_folder, "kaputt.tar.gz"), "nichts");
        Assert.Equal(1, Run("restore", Path.Combine(_folder, "kaputt.tar.gz")).Code);
        Assert.Equal(before, File.ReadAllText(Config));
    }

    [Fact]
    public async Task Talks_to_the_running_bouncer()
    {
        Assert.Equal(1, Run("status").Code);
        var config = Parsed();
        config.Listen.Port = 0;
        var server = new BouncerServer(config, _folder) { ConfigPath = Config };
        server.Start();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var running = server.RunAsync(stop.Token);
        try
        {
            // Unter Port 1 lauscht niemand, der Fehler muss im Überblick stehen.
            await Until(() => Json("status")["users"]?[0]?["networks"]?[0]?["lastError"] is not null);
            Assert.Contains("anna/test", Run("status").Out);
            Assert.Equal(0, Run("check").Code);
            Assert.Equal(1, Run("restore", "egal.tar.gz").Code);
            Assert.Equal(0, Run("reconnect", "anna/test").Code);

            var scripts = Path.Combine(_folder, "scripts", "anna", "test");
            Directory.CreateDirectory(scripts);
            File.WriteAllText(Path.Combine(scripts, "a.js"), "// a");
            Assert.Equal(0, Run("scripts", "anna/test", "stop", "a.js").Code);
            Assert.False(Json("scripts", "anna/test")["scripts"]![0]!["active"]!.GetValue<bool>());
            Assert.Equal(0, Run("scripts", "anna/test", "start", "a.js").Code);
            Assert.Equal(1, Run("scripts", "anna/test", "start", "../x.js").Code);

            // Ändert die Kommandozeile die Datei, übernimmt das der laufende Bouncer.
            Assert.Equal(0, Run("disconnect", "anna/test").Code);
            await Until(() => Json("status")["users"]![0]!["networks"]![0]! is var n && !n["enabled"]!.GetValue<bool>() && n["lastError"] is null);
        }
        finally
        {
            stop.Cancel();
            await running;
        }
        Assert.False(File.Exists(Control.SocketPath(_folder)));

        static async Task Until(Func<bool> done)
        {
            for (var i = 0; i < 200 && !done(); i++) await Task.Delay(100);
            Assert.True(done());
        }
    }
}
