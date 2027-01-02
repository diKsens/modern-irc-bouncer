using System.Collections.Concurrent;
using System.Collections.Specialized;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using IrcClient.Core;
using IrcClient.Scripting;

namespace IrcClient.Bouncer;

/// <summary>
/// Die Skripte eines Netzes, in denselben Sprachen wie im Client: die eigenen aus "scripts/nutzer/netz/", die laufen,
/// bis man sie anhält, und die gemeinsamen aus "shared-scripts/", die erst laufen, wenn man sie startet.
/// Sie sehen das Netz wie ein Gerät: Eine eigene Sitzung des gemeinsamen Kerns meldet sich nur innerhalb des Prozesses an.
/// </summary>
public sealed class ScriptRunner(BouncerServer server, Network network, string folder, string shared, string name)
{
    private readonly PumpContext _context = new();
    private volatile bool _reload;
    private volatile Func<string, string, string, bool>? _run;
    private volatile IReadOnlyDictionary<string, string> _errors = new Dictionary<string, string>();
    private readonly object _files = new();

    /// <summary>Namen der angehaltenen Skripte, einer je Zeile. Keine Skriptsprache, wird also nie geladen.</summary>
    private const string DisabledFile = ".disabled";
    /// <summary>Namen der gestarteten gemeinsamen Skripte, einer je Zeile.</summary>
    private const string EnabledFile = ".enabled";
    public const int MaxScriptLength = 100_000;
    private const int MaxScripts = 100;

    public string Folder { get; } = folder;

    /// <summary>Lädt die Skripte neu, auch neu hinzugekommene Dateien.</summary>
    public void Reload() => _reload = true;

    /// <summary>Je Skript eine Zeile mit dem letzten Fehler, für "/msg *bouncer scripts".</summary>
    public IReadOnlyList<string> Status => [.. List().Select(s => (s.Shared ? $"{s.Name} [{T("gemeinsam")}]" : s.Name)
        + (!s.Active ? $" ({T("angehalten")})" : s.Error is { } error ? $": {error}" : ""))];

    /// <summary>Alle Skripte des Ordners, ob sie laufen sollen und ihr letzter Fehler.</summary>
    public IReadOnlyList<(string Name, bool Active, string? Error, bool Shared)> List()
    {
        lock (_files)
        {
            var own = Names(Folder);
            var disabled = Lines(DisabledFile);
            var enabled = Lines(EnabledFile);
            var errors = _errors;
            return [.. own.Select(n => (Name: n, Active: !disabled.Contains(n), Shared: false))
                .Concat(Names(shared).Except(own, StringComparer.Ordinal).Select(n => (Name: n, Active: enabled.Contains(n), Shared: true)))
                .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .Select(s => (s.Name, s.Active, s.Active ? errors.GetValueOrDefault(s.Name) : null, s.Shared))];
        }
    }

    public string Read(string name)
    {
        lock (_files)
        {
            var path = Existing(name);
            if (new FileInfo(path).Length > MaxScriptLength * 4) throw TooLong();
            var text = File.ReadAllText(path);
            return text.Length <= MaxScriptLength ? text : throw TooLong();
        }
    }

    /// <summary>
    /// Ersetzt ein eigenes oder gemeinsames Skript oder legt ein neues gemeinsames an. Ein neues bleibt für alle angehalten,
    /// bis sie es starten.
    /// </summary>
    /// <returns>Ob es neu ist und ob es ein gemeinsames ist.</returns>
    public (bool New, bool Shared) Write(string name, string text)
    {
        CheckName(name);
        if (text.Length > MaxScriptLength) throw TooLong();
        lock (_files)
        {
            var own = File.Exists(Path.Combine(Folder, name));
            var target = own ? Folder : shared;
            Directory.CreateDirectory(target);
            var path = Path.Combine(target, name);
            var isNew = !File.Exists(path);
            if (isNew)
            {
                if (Names(target).Count >= MaxScripts) throw new InvalidDataException(T("Mehr als {0} gemeinsame Skripte gehen nicht.", MaxScripts));
                Forget(name);
            }
            var next = Path.Combine(target, ".neu");
            File.WriteAllText(next, text);
            File.Move(next, path, overwrite: true);
            if (own && !Lines(DisabledFile).Contains(name)) Reload();
            return (isNew, !own);
        }
    }

    /// <returns>Ob es ein gemeinsames war, dann ist es für alle weg.</returns>
    public bool Delete(string name)
    {
        lock (_files)
        {
            var path = Existing(name);
            var isShared = IsShared(name);
            File.Delete(path);
            if (isShared) Forget(name);
            else
            {
                var disabled = Lines(DisabledFile);
                if (disabled.Remove(name)) Save(DisabledFile, disabled);
            }
            Reload();
            return isShared;
        }
    }

    /// <summary>Startet oder hält ein Skript für dieses Netz an. Das gilt auch nach einem Neustart des Bouncers.</summary>
    public void SetActive(string name, bool active)
    {
        lock (_files)
        {
            Existing(name);
            var isShared = IsShared(name);
            var file = isShared ? EnabledFile : DisabledFile;
            var names = Lines(file);
            if (active == isShared ? names.Add(name) : names.Remove(name))
            {
                Directory.CreateDirectory(Folder);
                Save(file, names);
                Reload();
            }
        }
    }

    /// <summary>Ein gemeinsames Skript, das neu kommt oder geht, soll bei niemandem von früher her als gestartet gelten.</summary>
    private void Forget(string name)
    {
        // "scripts/nutzer/netz", auch von Netzen, die es gerade nicht gibt.
        var all = Path.GetDirectoryName(Path.GetDirectoryName(Folder))!;
        if (!Directory.Exists(all)) return;
        foreach (var file in Directory.EnumerateDirectories(all).SelectMany(Directory.EnumerateDirectories).Select(f => Path.Combine(f, EnabledFile)).Where(File.Exists))
        {
            var lines = File.ReadAllLines(file);
            if (lines.Contains(name)) File.WriteAllLines(file, lines.Where(l => l != name));
        }
    }

    /// <summary>Nur ein Dateiname im Ordner, keine Pfade und keine versteckten Dateien.</summary>
    private static void CheckName(string name)
    {
        if (name.Length is 0 or > 64 || name[0] == '.' || name.AsSpan().IndexOfAny("/\\:*?\"<>|") >= 0 || name.Any(char.IsControl) || ScriptManager.LanguageOf(name) is null)
            throw new InvalidDataException(T("Ein Skriptname endet auf .py, .js oder .mrc, hat höchstens 64 Zeichen und keine Pfade."));
    }

    private string Existing(string name)
    {
        CheckName(name);
        var path = Path.Combine(IsShared(name) ? shared : Folder, name);
        return File.Exists(path) ? path : throw new InvalidDataException(T("Dieses Skript gibt es nicht."));
    }

    /// <summary>Eine eigene Datei geht vor.</summary>
    private bool IsShared(string name) => !File.Exists(Path.Combine(Folder, name)) && File.Exists(Path.Combine(shared, name));

    private static InvalidDataException TooLong() => new(T("Das Skript ist zu groß (höchstens {0} Zeichen).", MaxScriptLength));

    private static List<string> Names(string folder) => Directory.Exists(folder)
        ? [.. Directory.EnumerateFiles(folder).Select(f => Path.GetFileName(f)!).Where(f => f[0] != '.' && ScriptManager.LanguageOf(f) is not null).Order(StringComparer.OrdinalIgnoreCase)]
        : [];

    private HashSet<string> Lines(string file)
    {
        var path = Path.Combine(Folder, file);
        return new(File.Exists(path) ? File.ReadAllLines(path).Where(l => l.Length > 0) : [], StringComparer.Ordinal);
    }

    private void Save(string file, HashSet<string> names) => File.WriteAllLines(Path.Combine(Folder, file), names);

    /// <summary>Ruft einen Befehl auf, den ein Skript angelegt hat, so als hätte ihn jemand im Channel oder Statusfenster getippt.</summary>
    /// <returns>Ob die Skripte gerade laufen.</returns>
    public bool Run(string channel, string command, string arguments)
    {
        if (_run is null) return false;
        _context.Post(_ =>
        {
            if (_run?.Invoke(channel, command, arguments) == false) network.NoticeFromScripts(T("Den Befehl {0} kennt kein Skript.", command));
        }, null);
        return true;
    }

    private bool HasScripts => List().Any(s => s.Active);

    public Task RunAsync(CancellationToken ct)
    {
        var done = new TaskCompletionSource();
        new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(_context);
            _context.Run(SuperviseAsync(ct));
            done.SetResult();
        }) { IsBackground = true, Name = $"scripts {name}" }.Start();
        return done.Task;
    }

    /// <summary>Läuft im eigenen Thread, so wie der Kern im Client im UI-Thread.</summary>
    private async Task SuperviseAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                _reload = false;
                if (network.IsOnline && HasScripts) await ConnectAsync(ct);
                await Task.Delay(TimeSpan.FromSeconds(1), ct);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) when (ex is IOException or SocketException or UnauthorizedAccessException)
            {
                Log.Write($"{name}: {ex.Message}");
                try { await Task.Delay(TimeSpan.FromSeconds(30), ct); }
                catch (OperationCanceledException) { }
            }
        }
    }

    /// <summary>Hält die Skripte am Netz, bis die Verbindung dorthin endet oder neu geladen werden soll.</summary>
    private async Task ConnectAsync(CancellationToken ct)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var session = new IrcSession(new("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, false, network.Nick)
        {
            ServerPassword = secret,
            UseSasl = false,
        });
        using var manager = new ScriptManager(Folder, _context, () => session.ActiveConversation) { SharedFolder = shared };
        using var connected = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var serving = ServeAsync(listener, secret, connected.Token);
        var welcomed = false;
        session.LineAdded += (window, line) =>
        {
            // Alles vor der Begrüßung gehört zum Verbinden und sagt nichts über die Skripte.
            if (line.Kind == LineKind.Error || (line.Kind == LineKind.Info && welcomed)) Say(window, line.Text);
        };
        manager.Changed += () => _errors = manager.Files().Where(f => manager.ErrorOf(f) is not null).ToDictionary(f => f, f => manager.ErrorOf(f)!);
        manager.Attach(session);
        lock (_files) manager.Load([.. List().Where(s => !s.Active).Select(s => s.Name)]);
        var running = session.RunAsync();
        _run = (channel, command, arguments) =>
        {
            var window = session.Conversations.FirstOrDefault(c => c.Kind == ConversationKind.Channel && session.Features.Same(c.Name, channel)) ?? session.Status;
            if (session.Script.FindAlias(command) is { } alias) _ = session.RunScriptAsync(window, alias, "", arguments);
            else return session.ExternalCommand?.Invoke(window, command, arguments) == true;
            return true;
        };
        try
        {
            while (!_reload && network.IsOnline && !running.IsCompleted && !ct.IsCancellationRequested)
            {
                welcomed |= session.State == SessionState.Connected;
                await Task.Delay(200, ct);
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            _run = null;
            await session.QuitAsync();
            connected.Cancel();
            listener.Stop();
            await Task.WhenAll(running, serving);
        }
    }

    private void Say(Conversation window, string text)
    {
        var where = window.Kind == ConversationKind.Status ? "" : $" {window.Name}";
        Log.Write($"{name}{where}: {text}");
        network.NoticeFromScripts($"[scripts{where}] {text}");
    }

    private async Task ServeAsync(TcpListener listener, string secret, CancellationToken ct)
    {
        try
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            listener.Stop();
            await using var stream = client.GetStream();
            await new ClientConnection(stream, IPAddress.Loopback, "", server, (network, secret)).RunAsync(ct);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
    }

    /// <summary>Arbeitet alles nacheinander in einem Thread ab.</summary>
    private sealed class PumpContext : SynchronizationContext
    {
        private readonly BlockingCollection<(SendOrPostCallback Callback, object? State)> _queue = [];

        public override void Post(SendOrPostCallback d, object? state)
        {
            try { _queue.Add((d, state)); }
            catch (InvalidOperationException) { } // Der Bouncer endet gerade.
        }

        public void Run(Task until)
        {
            until.ContinueWith(_ => _queue.CompleteAdding(), TaskScheduler.Default);
            foreach (var (callback, state) in _queue.GetConsumingEnumerable())
            {
                try { callback(state); }
                catch (Exception ex) { Log.Write($"{Thread.CurrentThread.Name}: {ex.Message}"); }
            }
            until.GetAwaiter().GetResult();
        }
    }
}
