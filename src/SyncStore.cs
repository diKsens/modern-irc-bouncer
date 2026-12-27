using System.Buffers.Binary;
using System.Text.Json;

namespace IrcClient.Bouncer;

/// <param name="Base">Die Version, auf der die Änderung des Geräts aufbaut, 0 für keine.</param>
/// <param name="Data">Der neue Inhalt, null, wenn das Gerät nichts geändert hat.</param>
public sealed record SyncItem(long Base, byte[]? Data);

/// <param name="Data">Null, wenn das Gerät den Inhalt schon hat.</param>
public sealed record SyncedItem(long Version, byte[]? Data);

/// <summary>
/// Die abgeglichenen Einstellungen eines Nutzers. Jeder Eintrag hat eine Version: Eine Änderung gilt nur, wenn sie auf
/// der aktuellen aufbaut, sonst gewinnt, was schon hier liegt. Uhren spielen dabei keine Rolle.
/// </summary>
public sealed class SyncStore(string path)
{
    public const int MaxBytes = 8 * 1024 * 1024;
    private const int MaxItems = 500, MaxName = 200;

    private sealed record Entry(long Version, byte[] Data);

    private readonly object _gate = new();

    public Dictionary<string, SyncedItem> Exchange(Dictionary<string, SyncItem> items)
    {
        lock (_gate)
        {
            var stored = Load();
            var known = new Dictionary<string, long>();
            var changed = false;
            foreach (var (name, item) in items)
            {
                if (item is null) continue;
                known[name] = item.Base;
                if (item.Data is null || name.Length is 0 or > MaxName) continue;
                var current = stored.GetValueOrDefault(name);
                if (current is not null && current.Data.AsSpan().SequenceEqual(item.Data))
                {
                    known[name] = current.Version;
                    continue;
                }
                if (current is null ? stored.Count >= MaxItems : current.Version != item.Base) continue;
                var total = stored.Where(e => e.Key != name).Sum(e => (long)e.Value.Data.Length);
                if (total + item.Data.Length > MaxBytes) continue;
                stored[name] = new(known[name] = (current?.Version ?? 0) + 1, item.Data);
                changed = true;
            }
            if (changed) Save(stored);
            return stored.ToDictionary(e => e.Key, e => new SyncedItem(e.Value.Version,
                known.TryGetValue(e.Key, out var version) && version == e.Value.Version ? null : e.Value.Data));
        }
    }

    private Dictionary<string, Entry> Load()
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllBytes(path)) ?? [] : []; }
        catch (JsonException) { return []; }
    }

    private void Save(Dictionary<string, Entry> entries)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var file = new FileStream(path + ".new", options)) JsonSerializer.Serialize(file, entries);
        File.Move(path + ".new", path, overwrite: true);
    }

    /// <summary>Die Gegenseite eines Relais: nimmt die Anfrage (Länge, dann JSON) und gibt die Antwort in derselben Form.</summary>
    public Stream Open() => new Conversation(this);

    private sealed class Conversation(SyncStore store) : Stream
    {
        // Als JSON mit Base64 wird der Inhalt etwa um ein Drittel größer.
        private const int MaxRequest = 2 * MaxBytes;
        private readonly MemoryStream _request = new();
        private readonly TaskCompletionSource<MemoryStream> _answer = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Take(buffer.AsSpan(offset, count));

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            (await _answer.Task.WaitAsync(cancellationToken)).Read(buffer.Span);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Take(buffer.Span);
            return ValueTask.CompletedTask;
        }

        private void Take(ReadOnlySpan<byte> data)
        {
            if (_answer.Task.IsCompleted) return;
            _request.Write(data);
            if (_request.Length < 4) return;
            var length = BinaryPrimitives.ReadInt32BigEndian(_request.GetBuffer());
            if (length is < 0 or > MaxRequest)
            {
                _answer.TrySetException(new IOException("request too large"));
                return;
            }
            if (_request.Length - 4 < length) return;
            try
            {
                var items = JsonSerializer.Deserialize<Dictionary<string, SyncItem>>(_request.GetBuffer().AsSpan(4, length)) ?? [];
                var body = JsonSerializer.SerializeToUtf8Bytes(store.Exchange(items));
                var answer = new byte[body.Length + 4];
                BinaryPrimitives.WriteInt32BigEndian(answer, body.Length);
                body.CopyTo(answer, 4);
                _answer.TrySetResult(new MemoryStream(answer));
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                _answer.TrySetException(new IOException(ex.Message));
            }
        }
    }
}
