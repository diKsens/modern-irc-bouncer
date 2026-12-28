using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IrcClient.Bouncer;

/// <param name="Sender">nick!nutzer@host des Absenders.</param>
public sealed record StoredFile(string Id, string Sender, string Name, long Size, DateTimeOffset Received);

/// <summary>
/// Dateien, die der Bouncer angenommen hat, während kein Gerät da war, und wer das darf.
/// Je Netz ein Ordner; die Daten liegen unter zufälligen Namen, der echte Name steht nur in der Liste daneben.
/// </summary>
public sealed class FileInbox
{
    private const int MaxAllowed = 200;
    private static readonly TimeSpan KeptFor = TimeSpan.FromDays(14);

    private readonly object _gate = new();
    private readonly string _folder;

    public FileInbox(string folder) => _folder = folder;

    // ---- Wer darf ----

    public List<string> Allowed()
    {
        lock (_gate) return Read<List<string>>("allowed.json") ?? [];
    }

    /// <param name="entry">Ein Nick, eine Maske "nick!nutzer@host" mit * und ?, oder "account:name".</param>
    public bool Allow(string entry, bool add)
    {
        lock (_gate)
        {
            var allowed = Allowed();
            allowed.RemoveAll(e => e.Equals(entry, StringComparison.OrdinalIgnoreCase));
            if (add)
            {
                if (allowed.Count >= MaxAllowed || entry.Length is 0 or > 200) return false;
                allowed.Add(entry);
            }
            Write("allowed.json", allowed);
            return true;
        }
    }

    public bool Accepts(string sender, string account) => Allowed().Any(entry =>
        entry.StartsWith("account:", StringComparison.OrdinalIgnoreCase) ? account.Length > 0 && entry[8..].Equals(account, StringComparison.OrdinalIgnoreCase)
        : entry.Contains('!') ? Regex.IsMatch(sender, "^" + Regex.Escape(entry).Replace("\\*", ".*").Replace("\\?", ".") + "$", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)
        : entry.Equals(sender.Split('!')[0], StringComparison.OrdinalIgnoreCase));

    // ---- Dateien ----

    public string PathOf(string id) => Path.Combine(_folder, id + ".dat");

    public List<StoredFile> Files()
    {
        lock (_gate)
        {
            var files = Read<List<StoredFile>>("files.json") ?? [];
            var old = files.Where(f => DateTimeOffset.UtcNow - f.Received > KeptFor || !File.Exists(PathOf(f.Id))).ToList();
            if (old.Count == 0) return files;
            foreach (var file in old) File.Delete(PathOf(file.Id));
            files.RemoveAll(old.Contains);
            Write("files.json", files);
            return files;
        }
    }

    public void Remove(string id)
    {
        lock (_gate)
        {
            var files = Files();
            if (files.RemoveAll(f => f.Id == id) == 0) return;
            File.Delete(PathOf(id));
            Write("files.json", files);
        }
    }

    public static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));

    /// <summary>Nimmt eine Datei nach dem DCC-Verfahren entgegen: Rohdaten, bestätigt wird die Gesamtzahl mit 4 Bytes.</summary>
    public async Task ReceiveAsync(Stream peer, string sender, string name, long size, CancellationToken ct)
    {
        Directory.CreateDirectory(_folder);
        var id = NewId();
        var path = PathOf(id);
        var done = false;
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            await using (var file = new FileStream(path, options))
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var buffer = new byte[64 * 1024];
                var acknowledgement = new byte[4];
                for (long received = 0; received < size;)
                {
                    idle.CancelAfter(TimeSpan.FromMinutes(2));
                    var read = await peer.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, size - received)), idle.Token);
                    if (read == 0) throw new IOException("incomplete");
                    await file.WriteAsync(buffer.AsMemory(0, read), ct);
                    received += read;
                    BinaryPrimitives.WriteUInt32BigEndian(acknowledgement, (uint)received);
                    await peer.WriteAsync(acknowledgement, idle.Token);
                }
            }
            lock (_gate)
            {
                var files = Files();
                files.Add(new(id, sender, name, size, DateTimeOffset.UtcNow));
                Write("files.json", files);
            }
            done = true;
        }
        finally
        {
            if (!done) File.Delete(path);
        }
    }

    private T? Read<T>(string name) where T : class
    {
        var path = Path.Combine(_folder, name);
        try { return File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path)) : null; }
        catch (JsonException) { return null; }
    }

    private void Write<T>(string name, T value)
    {
        Directory.CreateDirectory(_folder);
        var path = Path.Combine(_folder, name);
        File.WriteAllText(path + ".new", JsonSerializer.Serialize(value));
        File.Move(path + ".new", path, overwrite: true);
    }

    /// <summary>
    /// Gibt eine gespeicherte Datei als Gegenseite eines Relais aus und löscht sie, wenn der Client alles bestätigt hat.
    /// </summary>
    public Stream Open(StoredFile file, long from)
    {
        var content = new FileStream(PathOf(file.Id), FileMode.Open, FileAccess.Read);
        content.Position = from;
        return new Delivery(content, (uint)file.Size, () => Remove(file.Id));
    }

    private sealed class Delivery(FileStream content, uint size, Action delivered) : Stream
    {
        private readonly byte[] _last = new byte[4];
        private long _count;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => content.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => content.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => Note(buffer.AsSpan(offset, count));

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Note(buffer.Span);
            return ValueTask.CompletedTask;
        }

        // Die Bestätigungen kommen in Stücken beliebiger Länge, es zählen die letzten vollen 4 Bytes.
        private void Note(ReadOnlySpan<byte> data)
        {
            foreach (var value in data) _last[_count++ % 4] = value;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && content.CanRead)
            {
                content.Dispose();
                if (_count >= 4 && _count % 4 == 0 && BinaryPrimitives.ReadUInt32BigEndian(_last) == size) delivered();
            }
            base.Dispose(disposing);
        }
    }
}
