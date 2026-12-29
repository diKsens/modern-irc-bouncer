using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IrcClient.Bouncer;

public sealed record Device(string Name, string Fingerprint, DateTimeOffset Added);

/// <summary>
/// Gekoppelte Geräte und offene Einmal-Codes. Beides liegt als Datei im Datenordner und wird jedes Mal neu gelesen,
/// weil "modern-irc-bouncer pair" als eigener Prozess neben dem laufenden Bouncer schreibt.
/// </summary>
public sealed class DeviceStore(string folder)
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(10);
    private const int MaxDevices = 50;
    private const int MaxCodes = 5;
    // Ohne 0, O, 1 und I, die man beim Abtippen verwechselt.
    private const string Alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    private sealed record Code(string Hash, string User, DateTimeOffset Expires);

    private readonly string _devices = Path.Combine(folder, "devices.json");
    private readonly string _codes = Path.Combine(folder, "pairing.json");
    private readonly object _gate = new();

    /// <returns>Ein Code wie "K7QF2-M9XTR", einmal und zehn Minuten lang gültig.</returns>
    public string CreateCode(string user)
    {
        var code = new string(RandomNumberGenerator.GetItems<char>(Alphabet, 10));
        lock (_gate)
        {
            var codes = LoadCodes();
            var own = codes.Where(c => c.User == user).ToList();
            foreach (var old in own.Take(Math.Max(0, own.Count - MaxCodes + 1))) codes.Remove(old);
            codes.Add(new(Hash(code), user, DateTimeOffset.UtcNow + CodeLifetime));
            Write(_codes, codes);
        }
        return $"{code[..5]}-{code[5..]}";
    }

    /// <summary>Merkt sich ein Zertifikat, das auf dem Server eingetragen wurde.</summary>
    /// <returns>Der Name des Geräts oder null, wenn schon zu viele hinterlegt sind.</returns>
    public string? Add(string user, string fingerprint, string name)
    {
        lock (_gate)
        {
            var all = LoadDevices();
            var devices = all.TryGetValue(user, out var known) ? known : all[user] = [];
            // Kommt dasselbe Zertifikat noch einmal, ersetzt das den alten Eintrag.
            devices.RemoveAll(d => d.Fingerprint == fingerprint);
            if (devices.Count >= MaxDevices) return null;

            var clean = string.Concat(name.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').Take(30));
            if (clean.Length == 0) clean = "device";
            var unique = clean;
            for (var i = 2; devices.Any(d => d.Name.Equals(unique, StringComparison.OrdinalIgnoreCase)); i++) unique = $"{clean}-{i}";
            devices.Add(new(unique, fingerprint, DateTimeOffset.UtcNow));
            Write(_devices, all);
            return unique;
        }
    }

    /// <summary>Löst den Code ein und merkt sich das Gerät.</summary>
    /// <returns>Der Nutzer, zu dem der Code gehört, sonst null.</returns>
    public string? Pair(string code, string fingerprint, string name)
    {
        var hash = Hash(code.Replace("-", "").ToUpperInvariant());
        lock (_gate)
        {
            var codes = LoadCodes();
            if (codes.FirstOrDefault(c => c.Hash == hash) is not { } found) return null;
            codes.Remove(found);
            Write(_codes, codes);

            return Add(found.User, fingerprint, name) is null ? null : found.User;
        }
    }

    public IReadOnlyList<Device> List(string user)
    {
        lock (_gate) return LoadDevices().GetValueOrDefault(user) ?? [];
    }

    /// <summary>Vergisst alle Geräte und offenen Codes eines Nutzers, damit ein späterer mit gleichem Namen sie nicht erbt.</summary>
    public void Forget(string user)
    {
        lock (_gate)
        {
            var all = LoadDevices();
            if (all.Remove(user)) Write(_devices, all);
            var codes = LoadCodes();
            if (codes.RemoveAll(c => c.User.Equals(user, StringComparison.OrdinalIgnoreCase)) > 0) Write(_codes, codes);
        }
    }

    public bool Knows(string user, string fingerprint) => List(user).Any(d => d.Fingerprint == fingerprint);

    /// <returns>Das entfernte Gerät oder null.</returns>
    public Device? Revoke(string user, string name)
    {
        lock (_gate)
        {
            var all = LoadDevices();
            if (all.GetValueOrDefault(user) is not { } devices || devices.Find(d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) is not { } device) return null;
            devices.Remove(device);
            Write(_devices, all);
            return device;
        }
    }

    private Dictionary<string, List<Device>> LoadDevices() => new(Read<Dictionary<string, List<Device>>>(_devices) ?? [], StringComparer.OrdinalIgnoreCase);

    private List<Code> LoadCodes() => (Read<List<Code>>(_codes) ?? []).Where(c => c.Expires > DateTimeOffset.UtcNow).ToList();

    private static string Hash(string code) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

    private static T? Read<T>(string path) where T : class => File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path)) : null;

    private static void Write<T>(string path, T value)
    {
        var next = path + ".neu";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var stream = new FileStream(next, options)) JsonSerializer.Serialize(stream, value);
        File.Move(next, path, overwrite: true);
    }
}
