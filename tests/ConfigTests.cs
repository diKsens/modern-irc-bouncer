using System.Text.RegularExpressions;
using IrcClient.Bouncer;

namespace ModernIrcBouncer.Tests;

public class ConfigTests
{
    private static string Config(string user, string listen = "\"address\": \"127.0.0.1\"") =>
        $$"""{ "listen": { {{listen}} }, "users": [ { {{user}}, "networks": [] } ] }""";

    [Fact]
    public void Password_is_checked_against_its_hash()
    {
        var hash = Passwords.Hash("ein langes Passwort");
        Assert.True(Passwords.Verify("ein langes Passwort", hash));
        Assert.False(Passwords.Verify("ein anderes", hash));
        Assert.False(Passwords.Verify("x", "pbkdf2$1$$"));
    }

    [Fact]
    public void Refuses_dangerous_or_broken_settings()
    {
        var user = $"\"name\": \"anna\", \"passwordHash\": \"{Passwords.Hash("geheim123")}\"";
        BouncerConfig.Parse(Config(user));
        // Ohne TLS nur lokal.
        Assert.Throws<InvalidDataException>(() => BouncerConfig.Parse(Config(user, "\"address\": \"*\"")));
        // Ohne Passwort geht es nur mit TLS.
        Assert.Throws<InvalidDataException>(() => BouncerConfig.Parse(Config("\"name\": \"anna\"")));
        Assert.Throws<InvalidDataException>(() => BouncerConfig.Parse(Config(user.Replace("anna", "an/na"))));
        // Zertifikate brauchen TLS.
        Assert.Throws<InvalidDataException>(() => BouncerConfig.Parse(Config($"\"name\": \"anna\", \"certificates\": [\"{new string('a', 64)}\"]")));
        Assert.Throws<System.Text.Json.JsonException>(() => BouncerConfig.Parse(Config(user + ", \"tippfehler\": 1")));
    }

    [Fact]
    public void Every_text_has_an_english_version()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(folder!.FullName, "src"))) folder = folder.Parent;
        var english = Strings.Load();
        var used = Directory.GetFiles(Path.Combine(folder.FullName, "src"), "*.cs")
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), @"(?<![\w.])T\(\s*""((?:[^""\\]|\\.)*)""").Select(m => m.Groups[1].Value.Replace("\\\"", "\"")))
            .ToHashSet();
        Assert.True(used.Count > 25);
        Assert.Empty(used.Except(english.Keys));
    }
}
