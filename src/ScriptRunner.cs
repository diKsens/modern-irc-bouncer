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
    private volatile IReadOnlyList<string> _status = [];

    public string Folder { get; } = folder;

    /// <summary>Lädt die Skripte neu, auch neu hinzugekommene Dateien.</summary>
    public void Reload() => _reload = true;

    /// <summary>Je Skript eine Zeile mit dem letzten Fehler, für "/msg *bouncer scripts".</summary>
    public IReadOnlyList<string> Status => _status;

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

    private bool HasScripts => Directory.Exists(Folder) && Directory.EnumerateFiles(Folder).Any(f => ScriptManager.LanguageOf(f) is not null);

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
                else if (!HasScripts) _status = [];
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
        manager.Changed += () => _status = manager.Files().Select(f => manager.ErrorOf(f) is { } error ? $"{f}: {error}" : f).ToList();
        manager.Attach(session);
        manager.Load([]);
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
