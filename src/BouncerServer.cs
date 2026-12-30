using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IrcClient.Bouncer;

/// <summary>Hält die Netzverbindungen und nimmt Geräte an.</summary>
public sealed partial class BouncerServer
{
    private const int MaxConnections = 200;
    private const int MaxFailures = 5;
    /// <summary>So viele noch nicht angemeldete Verbindungen darf eine Adresse gleichzeitig offen halten.</summary>
    internal const int MaxPending = 40;
    /// <summary>Für alle Adressen zusammen. Der Rest der Plätze bleibt angemeldeten Geräten.</summary>
    internal const int MaxUnauthenticated = 150;
    private static readonly TimeSpan BlockTime = TimeSpan.FromMinutes(10);

    private BouncerConfig _config;
    /// <summary>Wird bei Änderungen als Ganzes ersetzt, damit Anmeldungen nie einen halben Stand sehen.</summary>
    private volatile Dictionary<string, (UserConfig User, Dictionary<string, Network> Networks)> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly ChannelStore _store;
    private readonly Dictionary<IPAddress, (int Failures, DateTime Since)> _failures = [];
    /// <summary>Noch nicht angemeldete Verbindungen, die älteste vorn.</summary>
    private readonly List<(IPAddress Source, TcpClient Client)> _pending = [];
    private readonly SemaphoreSlim _hashing = new(2);
    private readonly SemaphoreSlim _connections = new(MaxConnections);
    private readonly string _unknownUserHash = Passwords.Hash(Guid.NewGuid().ToString());
    private readonly TcpListener _listener;
    private SslStreamCertificateContext? _certificate;
    private DateTime _certificateTime;
    private readonly HashSet<ClientConnection> _sessions = [];

    public BouncerServer(BouncerConfig config, string dataFolder)
    {
        _config = config;
        _dataFolder = dataFolder;
        Devices = new DeviceStore(dataFolder);
        Relay = new Relay(config.Dcc) { OffersTunnel = config.UsesTls && config.Previews };
        Ident = new IdentServer(config.Ident);
        _store = new ChannelStore(Path.Combine(dataFolder, "channels.json"));
        _store.Keep(config.Users.Select(u => u.Name));
        Storage.Migrate(config, dataFolder);
        foreach (var user in config.Users)
            _users[user.Name] = (user, user.Networks.ToDictionary(n => n.Name, n => Create(user.Name, n), StringComparer.OrdinalIgnoreCase));
        if (config.UsesTls) LoadCertificate(); // Fehler gleich beim Start zeigen.
        _listener = new TcpListener(config.ListenAddress, config.Listen.Port);
        if (config.Listen.Address == "*" && config.ListenAddress.AddressFamily == AddressFamily.InterNetworkV6) _listener.Server.DualMode = true;
    }

    private readonly string _dataFolder;

    public DeviceStore Devices { get; }

    public Relay Relay { get; }

    public IdentServer Ident { get; }

    /// <summary>Je Nutzer ein Speicher, den sich seine Netze teilen.</summary>
    private readonly Dictionary<string, SyncStore> _syncs = [];

    private SyncStore Sync(string user)
    {
        if (!_syncs.TryGetValue(user, out var store)) _syncs[user] = store = new SyncStore(Path.Combine(_dataFolder, "sync", user.ToLowerInvariant() + ".json"));
        return store;
    }

    /// <summary>Ein falscher Schlüssel zählt wie eine falsche Anmeldung.</summary>
    public async Task RelayAsync(IPAddress remote, string token, Stream client, Action accepted)
    {
        if (!IsBlocked(remote) && !await Relay.AttachAsync(token, client, accepted)) Failed(remote);
    }

    public bool UsesTls => _config.UsesTls;

    /// <summary>Trennt alle Verbindungen eines gesperrten Geräts, außer es hat sich mit Passwort angemeldet und kein Zertifikat gezeigt.</summary>
    public void Disconnect(string fingerprint)
    {
        lock (_sessions)
            foreach (var session in _sessions.Where(s => s.Fingerprint == fingerprint)) session.Close();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public void Start()
    {
        _listener.Start();
        Log.Write(T("Lauscht auf Port {0} ({1}).", Port, _config.UsesTls ? "TLS" : T("unverschlüsselt, nur lokal")));
    }

    public async Task RunAsync(CancellationToken ct)
    {
        lock (_change)
        {
            _stopping = ct;
            foreach (var network in Networks) Run(network);
        }
        var services = new List<Task> { Ident.RunAsync(ct), WatchConfigAsync(ct), ControlAsync(ct) };
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(ct);
                if (_connections.Wait(0, CancellationToken.None)) _ = ServeAsync(client, ct);
                else client.Dispose();
            }
        }
        catch (OperationCanceledException) { }
        finally { _listener.Stop(); }
        List<Task> running;
        lock (_change) running = [.. _running.Values.Select(r => r.Task), .. _ended, .. services];
        await Task.WhenAll(running);
        // Erst wenn alle Geräte abgemeldet sind, ist ihr Stand gespeichert.
        using (var patience = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
        {
            try
            {
                for (var i = 0; i < MaxConnections; i++) await _connections.WaitAsync(patience.Token);
            }
            catch (OperationCanceledException) { } // Eine laufende Übertragung wird nicht abgewartet.
        }
        foreach (var network in Networks) network.Dispose();
    }

    /// <summary>
    /// Unter welcher Adresse gezählt wird. Bei IPv6 gehört einem Anschluss meist ein ganzes /64, sonst käme er mit
    /// jeder neuen Adresse wieder von vorn.
    /// </summary>
    internal static IPAddress Source(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) return address.MapToIPv4();
        if (address.AddressFamily != AddressFamily.InterNetworkV6) return address;
        var bytes = address.GetAddressBytes();
        bytes.AsSpan(8).Clear();
        return new IPAddress(bytes);
    }

    /// <summary>
    /// Sind zu viele unangemeldet, weicht die älteste Verbindung der Adresse mit den meisten. So können auch mehrere Adressen
    /// zusammen niemanden aussperren.
    /// </summary>
    /// <returns>Gibt den Platz wieder frei, sobald die Verbindung angemeldet oder zu Ende ist. Null, wenn die Adresse schon zu viele offen hat.</returns>
    private Action? Reserve(IPAddress remote, TcpClient client)
    {
        var entry = (Source: Source(remote), Client: client);
        lock (_pending)
        {
            if (_pending.Count(p => p.Source.Equals(entry.Source)) >= MaxPending) return null;
            if (_pending.Count >= MaxUnauthenticated)
            {
                var busiest = _pending.GroupBy(p => p.Source).MaxBy(g => g.Count())!.First();
                _pending.Remove(busiest);
                // Nur die Leitung kappen, aufgeräumt wird dort, wo sie bedient wird.
                try { busiest.Client.Client.Shutdown(SocketShutdown.Both); }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or NullReferenceException) { }
            }
            _pending.Add(entry);
        }
        return () =>
        {
            lock (_pending) _pending.Remove(entry);
        };
    }

    private async Task ServeAsync(TcpClient client, CancellationToken ct)
    {
        Action? release = null;
        try
        {
            using (client)
            {
                var remote = ((IPEndPoint)client.Client.RemoteEndPoint!).Address;
                if (IsBlocked(remote) || (release = Reserve(remote, client)) is null) return;
                Stream stream = client.GetStream();
                var fingerprint = "";
                if (_config.UsesTls)
                {
                    var tls = new SslStream(stream);
                    stream = tls;
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    limit.CancelAfter(TimeSpan.FromSeconds(15));
                    var certificate = LoadCertificate();
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = certificate,
                        // Geräte dürfen ein Zertifikat zeigen. Geprüft wird nicht die Ausstellerkette, sondern der Fingerabdruck bei der Anmeldung;
                        // dass das Gerät den Schlüssel dazu besitzt, stellt TLS selbst sicher.
                        ClientCertificateRequired = true,
                        RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    }, limit.Token);
                    if (tls.RemoteCertificate is X509Certificate2 shown) fingerprint = shown.GetCertHashString(HashAlgorithmName.SHA256);
                }
                await using (stream)
                {
                    var session = new ClientConnection(stream, remote, fingerprint, this) { Accepted = release };
                    lock (_sessions) _sessions.Add(session);
                    try { await session.RunAsync(ct); }
                    finally
                    {
                        lock (_sessions) _sessions.Remove(session);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException or OperationCanceledException or ObjectDisposedException) { }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Text.Json.JsonException) { Log.Write(ex.Message); }
        finally
        {
            release?.Invoke();
            _connections.Release();
        }
    }

    /// <summary>Lädt das Zertifikat neu, wenn sich die Datei geändert hat, etwa nach der Verlängerung durch Let's Encrypt.</summary>
    private SslStreamCertificateContext LoadCertificate()
    {
        lock (_hashing)
        {
            var changed = File.GetLastWriteTimeUtc(_config.Listen.Certificate);
            if (_certificate is not null && changed == _certificateTime) return _certificate;
            try
            {
                using var pem = X509Certificate2.CreateFromPemFile(_config.Listen.Certificate, _config.Listen.Key);
                // Windows kann mit dem Schlüssel direkt aus der PEM-Datei kein TLS anbieten.
                var leaf = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
                var chain = new X509Certificate2Collection();
                chain.ImportFromPemFile(_config.Listen.Certificate);
                _certificate = SslStreamCertificateContext.Create(leaf, chain, offline: true);
                _certificateTime = changed;
            }
            catch (Exception ex) when (ex is CryptographicException or IOException && _certificate is not null)
            {
                // Mitten im Austausch passen die Dateien kurz nicht zusammen, dann gilt das alte weiter.
                Log.Write(T("Das neue Zertifikat ließ sich nicht laden: {0}", ex.Message));
            }
            return _certificate!;
        }
    }

    private bool IsBlocked(IPAddress address)
    {
        address = Source(address);
        lock (_failures)
        {
            if (!_failures.TryGetValue(address, out var entry)) return false;
            if (DateTime.UtcNow - entry.Since < BlockTime) return entry.Failures >= MaxFailures;
            _failures.Remove(address);
            return false;
        }
    }

    /// <summary>Ein hinterlegtes Zertifikat ersetzt das Passwort.</summary>
    /// <param name="login">Nutzer und Netz als "nutzer/netz" und das Passwort, beides darf bei einem Zertifikat leer sein.</param>
    /// <returns>Nutzer und Netz und ob das Passwort zählte, oder null bei falscher Anmeldung.</returns>
    public async Task<(string User, Network? Network, bool ByPassword)?> LoginAsync(IPAddress remote, string fingerprint, (string Login, string Password) login, CancellationToken ct)
    {
        // "nutzer/netz@gerät": Der Gerätename ist wie bei soju erlaubt und wird noch nicht gebraucht.
        var parts = login.Login.Split('@')[0].Split('/', 2);
        var owners = fingerprint.Length == 0 ? [] : _users.Values.Where(u => u.User.Certificates.Any(c => BouncerConfig.Fingerprint(c) == fingerprint) || Devices.Knows(u.User.Name, fingerprint)).ToList();
        if (IsBlocked(remote)) return null;

        var user = owners.FirstOrDefault(u => u.User.Name.Equals(parts[0], StringComparison.OrdinalIgnoreCase));
        // Gehört das Zertifikat nur einem Nutzer, reicht der Name des Netzes oder gar nichts.
        if (user.User is null && owners.Count == 1 && !_users.ContainsKey(parts[0])) user = owners[0];
        var byPassword = user.User is null;
        if (byPassword) user = await CheckPasswordAsync(remote, parts[0], login.Password, ct);

        if (user.User is null)
        {
            Failed(remote);
            return null;
        }

        // Ohne ein einziges Netz meldet er sich an, um das erste anzulegen.
        if (user.Networks.Count == 0) return (user.User.Name, null, byPassword);
        var name = parts.Length > 1 ? parts[1] : user.Networks.ContainsKey(parts[0]) ? parts[0] : "";
        var network = name.Length > 0 ? user.Networks.GetValueOrDefault(name) : user.Networks.Count == 1 ? user.Networks.Values.First() : null;
        if (network is null) Log.Write(T("{0}: unbekanntes Netz von {1}", user.User.Name, remote));
        return network is null ? null : (user.User.Name, network, byPassword);
    }

    /// <returns>Nutzer und seine Netze mit Nick, oder null bei einem falschen Code.</returns>
    public (string User, IReadOnlyList<(string Network, string Nick)> Networks)? Pair(IPAddress remote, string fingerprint, string code, string name)
    {
        if (IsBlocked(remote)) return null;
        if (fingerprint.Length == 0 || Devices.Pair(code, fingerprint, name) is not { } owner || !_users.TryGetValue(owner, out var user))
        {
            Failed(remote);
            return null;
        }
        Log.Write(T("{0}: neues Gerät gekoppelt von {1}", user.User.Name, remote));
        return (user.User.Name, user.User.Networks.Select(n => (n.Name, n.Nick)).ToList());
    }

    private void Failed(IPAddress remote)
    {
        lock (_failures)
        {
            // Abgelaufene Einträge nicht endlos sammeln.
            if (_failures.Count >= 10_000)
                foreach (var old in _failures.Where(f => DateTime.UtcNow - f.Value.Since >= BlockTime).Select(f => f.Key).ToList()) _failures.Remove(old);
            var source = Source(remote);
            var count = _failures.TryGetValue(source, out var entry) ? entry.Failures : 0;
            _failures[source] = (count + 1, DateTime.UtcNow);
        }
        Log.Write(T("Falsche Anmeldung von {0}", remote));
    }

    private async Task<(UserConfig User, Dictionary<string, Network> Networks)> CheckPasswordAsync(IPAddress remote, string name, string password, CancellationToken ct)
    {
        if (password.Length == 0) return default;
        await _hashing.WaitAsync(ct);
        try
        {
            // Während des Wartens kann die Adresse gesperrt worden sein.
            if (IsBlocked(remote)) return default;
            var known = _users.TryGetValue(name, out var user) && user.User.PasswordHash.Length > 0;
            // Auch für unbekannte Nutzer rechnen, damit die Dauer keine Namen verrät.
            return Passwords.Verify(password, known ? user.User.PasswordHash : _unknownUserHash) && known ? user : default;
        }
        finally { _hashing.Release(); }
    }
}
