using System.Text.Json;

namespace IrcClient.Bouncer;

/// <summary>Merkt sich über Neustarts, welche Channels betreten und welche verlassen wurden.</summary>
public sealed class ChannelStore
{
    public sealed class Entry
    {
        /// <summary>Channel und Schlüssel.</summary>
        public Dictionary<string, string> Joined { get; set; } = [];
        public List<string> Parted { get; set; } = [];
    }

    private readonly string _path;
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = [];

    public ChannelStore(string path)
    {
        _path = path;
        if (File.Exists(path)) _entries = JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllText(path)) ?? [];
    }

    public Entry Load(string network)
    {
        lock (_gate) return _entries.TryGetValue(network, out var entry) ? new() { Joined = new(entry.Joined), Parted = [.. entry.Parted] } : new();
    }

    public void Rename(string network, string to)
    {
        Entry? entry;
        lock (_gate)
            if (!_entries.Remove(network, out entry)) return;
        Save(to, entry.Joined, entry.Parted);
    }

    public void Save(string network, IReadOnlyDictionary<string, string> joined, IEnumerable<string> parted)
    {
        lock (_gate)
        {
            _entries[network] = new() { Joined = new(joined), Parted = [.. parted] };
            Write();
        }
    }

    /// <summary>Vergisst die Channels eines Nutzers samt Schlüsseln.</summary>
    public void Forget(string user) => Remove(owner => owner.Equals(user, StringComparison.OrdinalIgnoreCase));

    /// <summary>Behält nur die Channels dieser Nutzer. Ein neuer Nutzer mit dem Namen eines früheren fängt so leer an.</summary>
    public void Keep(IEnumerable<string> users)
    {
        var known = users.ToHashSet(StringComparer.OrdinalIgnoreCase);
        Remove(owner => !known.Contains(owner));
    }

    /// <param name="doomed">Bekommt den Nutzer aus dem Schlüssel "nutzer/netz".</param>
    private void Remove(Func<string, bool> doomed)
    {
        lock (_gate)
        {
            var keys = _entries.Keys.Where(k => doomed(k.Split('/', 2)[0])).ToList();
            foreach (var key in keys) _entries.Remove(key);
            if (keys.Count > 0) Write();
        }
    }

    /// <summary>Unter <see cref="_gate"/>.</summary>
    private void Write()
    {
        try
        {
            // Erst daneben schreiben, damit ein Absturz nichts halb zurücklässt. Channel-Schlüssel soll sonst niemand lesen.
            var next = _path + ".neu";
            var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(next, options)) JsonSerializer.Serialize(stream, _entries);
            File.Move(next, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Write(T("Die Channels ließen sich nicht speichern: {0}", ex.Message));
        }
    }
}

public static class Log
{
    /// <summary>Nie Nachrichten oder Passwörter protokollieren.</summary>
    public static void Write(string message) => Console.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {message}");
}
