using System.Text.Json;

namespace IrcClient.Bouncer;

/// <summary>Änderungen im laufenden Betrieb: Netze und Nutzer kommen und gehen, ohne dass die übrigen Verbindungen abreißen.</summary>
public sealed partial class BouncerServer
{
    private static readonly TimeSpan ConfigCheck = TimeSpan.FromSeconds(2);

    private readonly object _change = new();
    private readonly Dictionary<Network, (CancellationTokenSource Stop, Task Task)> _running = [];
    private readonly List<Task> _ended = [];
    private CancellationToken? _stopping;
    private DateTime _configTime;

    /// <summary>Die Datei, aus der gelesen und in die geschrieben wird. Ohne sie gibt es kein Neuladen.</summary>
    public string? ConfigPath
    {
        get;
        set
        {
            field = value;
            if (value is not null) _configTime = File.GetLastWriteTimeUtc(value);
        }
    }

    private IEnumerable<Network> Networks => _users.Values.SelectMany(u => u.Networks.Values);

    private Network Create(string user, NetworkConfig config)
    {
        var network = new Network(user, config, _store, _dataFolder, Relay, Sync(user)) { Ident = Ident };
        var folder = Path.Combine(_dataFolder, "scripts", user.ToLowerInvariant(), config.Name.ToLowerInvariant());
        network.Scripts = new ScriptRunner(this, network, folder, Path.Combine(_dataFolder, SharedScripts), $"{user}/{config.Name}".ToLowerInvariant());
        return network;
    }

    /// <summary>Unter <see cref="_change"/>.</summary>
    private void Run(Network network)
    {
        if (_stopping is not { } server) return;
        var stop = CancellationTokenSource.CreateLinkedTokenSource(server);
        _running[network] = (stop, Task.WhenAll(network.RunAsync(stop.Token), network.Scripts!.RunAsync(stop.Token)));
    }

    /// <summary>Unter <see cref="_change"/>. Geräte des Netzes werden getrennt, seine Daten bleiben liegen.</summary>
    private void Stop(Network network)
    {
        if (_running.Remove(network, out var running))
        {
            _ = running.Stop.CancelAsync(); // Nicht hier unter der Sperre weiterlaufen lassen.
            _ended.RemoveAll(t => t.IsCompleted);
            _ended.Add(running.Task);
        }
        lock (_sessions)
            foreach (var session in _sessions.Where(s => s.Network == network)) session.Leave();
        network.Dispose();
    }

    private static string Fixed(BouncerConfig c) => JsonSerializer.Serialize(new { c.Listen, c.Dcc, c.Ident, c.Previews });

    /// <summary>Übernimmt Nutzer und Netze. Anschluss, DCC, Ident und Vorschau gelten erst nach einem Neustart.</summary>
    public void Apply(BouncerConfig config)
    {
        lock (_change)
        {
            if (Fixed(config) != Fixed(_config))
                Log.Write(T("Änderungen an listen, dcc, ident oder previews gelten erst nach einem Neustart."));

            var next = new Dictionary<string, (UserConfig, Dictionary<string, Network>)>(StringComparer.OrdinalIgnoreCase);
            var added = new List<Network>();
            foreach (var user in config.Users)
            {
                var old = _users.TryGetValue(user.Name, out var known) ? known.Networks : [];
                var networks = new Dictionary<string, Network>(StringComparer.OrdinalIgnoreCase);
                foreach (var network in user.Networks)
                {
                    if (old.TryGetValue(network.Name, out var existing) && existing.Name == network.Name)
                    {
                        existing.Update(network);
                        networks[network.Name] = existing;
                    }
                    else
                    {
                        var created = Create(user.Name, network);
                        networks[network.Name] = created;
                        added.Add(created);
                    }
                }
                next[user.Name] = (user, networks);
            }

            // Wer auf sein erstes Netz gewartet hat, verbindet neu und landet dort.
            lock (_sessions)
            {
                foreach (var session in _sessions.Where(s => s.IsSetup && (!next.TryGetValue(s.Account, out var u) || u.Item2.Count > 0))) session.Leave();
                // Nach einem neuen Passwort oder einem entfernten Zertifikat gilt die alte Anmeldung nicht weiter.
                foreach (var session in _sessions.Where(s => !s.IsScript && s.Account.Length > 0))
                    if (next.TryGetValue(session.Account, out var now) && _users.TryGetValue(session.Account, out var before) && !StillValid(session, before.User, now.Item1))
                        session.Close();
            }

            var gone = Networks.Except(next.Values.SelectMany(u => u.Item2.Values)).ToList();
            _users = next;
            _config.Users = config.Users;
            foreach (var network in gone) Stop(network);
            foreach (var network in added) Run(network);
            _store.Keep(config.Users.Select(u => u.Name));
        }
    }

    private bool StillValid(ClientConnection session, UserConfig before, UserConfig now) => session.ByPassword
        ? before.PasswordHash == now.PasswordHash
        : now.Certificates.Any(c => BouncerConfig.Fingerprint(c) == session.Fingerprint) || Devices.Knows(now.Name, session.Fingerprint);

    /// <summary>Liest die Datei neu, sobald sie sich ändert, etwa nach "adduser". Eine fehlerhafte Datei ändert nichts.</summary>
    private async Task WatchConfigAsync(CancellationToken ct)
    {
        while (true)
        {
            try { await Task.Delay(ConfigCheck, ct); }
            catch (OperationCanceledException) { return; }
            if (ConfigPath is not { } path) continue;
            lock (_change)
            {
                var changed = File.GetLastWriteTimeUtc(path);
                if (changed == _configTime || !File.Exists(path)) continue;
                _configTime = changed;
                try
                {
                    Apply(BouncerConfig.Parse(File.ReadAllText(path)));
                    _configError = null;
                    Log.Write(T("Konfiguration neu geladen."));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
                {
                    _configError = ex.Message;
                    Log.Write(T("Konfiguration nicht übernommen: {0}", ex.Message));
                }
            }
        }
    }
}
