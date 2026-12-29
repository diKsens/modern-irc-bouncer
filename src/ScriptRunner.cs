using System.Collections.Concurrent;
using System.Collections.Specialized;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using IrcClient.Core;
using IrcClient.Scripting;

namespace IrcClient.Bouncer;

/// <summary>
/// Die Skripte eines Netzes aus "scripts/nutzer/netz/", in denselben Sprachen wie im Client.
/// Sie sehen das Netz wie ein Gerät: Eine eigene Sitzung des gemeinsamen Kerns meldet sich nur innerhalb des Prozesses an.
/// </summary>
public sealed class ScriptRunner(BouncerServer server, Network network, string folder, string name)
{
    private readonly PumpContext _context = new();
    private volatile bool _reload;
    private volatile Func<string, string, string, bool>? _run;
    private volatile IReadOnlyDictionary<string, string> _errors = new Dictionary<string, string>();
    private readonly object _files = new();

    /// <summary>Namen der angehaltenen Skripte, einer je Zeile. Keine Skriptsprache, wird also nie geladen.</summary>
    private const string DisabledFile = ".disabled";
    public const int MaxScriptLength = 100_000;
    private const int MaxScripts = 100;

    public string Folder { get; } = folder;

    /// <summary>Lädt die Skripte neu, auch neu hinzugekommene Dateien.</summary>
    public void Reload() => _reload = true;

    /// <summary>Je Skript eine Zeile mit dem letzten Fehler, für "/msg *bouncer scripts".</summary>
    public IReadOnlyList<string> Status => [.. List().Select(s => !s.Active ? $"{s.Name} ({T("angehalten")})" : s.Error is { } error ? $"{s.Name}: {error}" : s.Name)];

    /// <summary>Alle Skripte des Ordners, ob sie laufen sollen und ihr letzter Fehler.</summary>
    public IReadOnlyList<(string Name, bool Active, string? Error)> List()
    {
        lock (_files)
        {
            var disabled = Disabled();
            var errors = _errors;
            return [.. Names().Select(n => (n, !disabled.Contains(n), disabled.Contains(n) ? null : errors.GetValueOrDefault(n)))];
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

    /// <summary>Legt das Skript an oder ersetzt es. Ein neues bleibt angehalten, bis man es startet, ein laufendes wird neu geladen.</summary>
    /// <returns>Ob es neu ist.</returns>
    public bool Write(string name, string text)
    {
        CheckName(name);
        if (text.Length > MaxScriptLength) throw TooLong();
        lock (_files)
        {
            Directory.CreateDirectory(Folder);
            var path = Path.Combine(Folder, name);
            var isNew = !File.Exists(path);
            if (isNew)
            {
                if (Names().Count >= MaxScripts) throw new InvalidDataException(T("Mehr als {0} Skripte je Netz gehen nicht.", MaxScripts));
                var disabled = Disabled();
                disabled.Add(name);
                SaveDisabled(disabled);
            }
            var next = Path.Combine(Folder, ".neu");
            File.WriteAllText(next, text);
            File.Move(next, path, overwrite: true);
            if (!isNew && !Disabled().Contains(name)) Reload();
            return isNew;
        }
    }

    public void Delete(string name)
    {
        lock (_files)
        {
            File.Delete(Existing(name));
            var disabled = Disabled();
            if (disabled.Remove(name)) SaveDisabled(disabled);
            Reload();
        }
    }

    /// <summary>Startet oder hält ein Skript an. Das gilt auch nach einem Neustart des Bouncers.</summary>
    public void SetActive(string name, bool active)
    {
        lock (_files)
        {
            Existing(name);
            var disabled = Disabled();
            if (active ? disabled.Remove(name) : disabled.Add(name))
            {
                SaveDisabled(disabled);
                Reload();
            }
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
        var path = Path.Combine(Folder, name);
        return File.Exists(path) ? path : throw new InvalidDataException(T("Dieses Skript gibt es nicht."));
    }

    private static InvalidDataException TooLong() => new(T("Das Skript ist zu groß (höchstens {0} Zeichen).", MaxScriptLength));

    private List<string> Names() => Directory.Exists(Folder)
        ? [.. Directory.EnumerateFiles(Folder).Select(f => Path.GetFileName(f)!).Where(f => f[0] != '.' && ScriptManager.LanguageOf(f) is not null).Order(StringComparer.OrdinalIgnoreCase)]
        : [];

    private HashSet<string> Disabled()
    {
        var path = Path.Combine(Folder, DisabledFile);
        return new(File.Exists(path) ? File.ReadAllLines(path).Where(l => l.Length > 0) : [], StringComparer.Ordinal);
    }

    private void SaveDisabled(HashSet<string> names) => File.WriteAllLines(Path.Combine(Folder, DisabledFile), names);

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
        using var manager = new ScriptManager(Folder, _context, () => session.ActiveConversation);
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
        lock (_files) manager.Load(Disabled());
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
