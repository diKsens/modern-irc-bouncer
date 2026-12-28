using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

namespace IrcClient.Bouncer;

public sealed record Message(long Id, long Time, string Target, string Nick, string Kind, string Text, string Host, string Upstream)
{
    /// <summary>Die Kennung des Netzes, sonst eine eigene.</summary>
    public string MessageId => Upstream.Length > 0 ? Upstream : "b" + Id;
}

/// <summary>
/// Die Nachrichten eines Netzes in einer SQLite-Datei: zum Nachliefern und zum Suchen.
/// Was nicht ins Archiv soll (ausgeschaltet oder ausgenommen), liegt nur zum Nachliefern kurz darin.
/// Alle Aufrufe kommen nacheinander, dafür sorgt das <see cref="Network"/>.
/// </summary>
public sealed partial class Archive : IDisposable
{
    private const long Day = 24 * 60 * 60 * 1000L;
    private const int ShortStay = 2;
    private const string Columns = "id, time, target, nick, kind, plain, host, msgid";

    private readonly SqliteConnection _db;
    private long _pruned;

    // Formatcodes von mIRC und Terminals, sie würden die Suche zerschneiden.
    [GeneratedRegex("\u0003(\\d{1,2}(,\\d{1,2})?)?|\u0004([0-9a-fA-F]{6}(,[0-9a-fA-F]{6})?)?|[\u0002\u000f\u0011\u0016\u001d\u001e\u001f]")]
    private static partial Regex Formatting();

    public Archive(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        _db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        _db.Open();
        // Sonst könnten auch andere Konten auf dem Rechner mitlesen.
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        _db.CreateFunction("has", (string text, string word) => text.Contains(word, StringComparison.CurrentCultureIgnoreCase), isDeterministic: true);
        Execute("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, target TEXT NOT NULL,
                key TEXT NOT NULL, nick TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL, plain TEXT NOT NULL, keep INTEGER NOT NULL, host TEXT NOT NULL, msgid TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS messages_key ON messages(key, time, id);
            CREATE INDEX IF NOT EXISTS messages_chat ON messages(key, id);
            CREATE INDEX IF NOT EXISTS messages_time ON messages(time);
            CREATE INDEX IF NOT EXISTS messages_msgid ON messages(msgid);
            CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS marks(key TEXT PRIMARY KEY, target TEXT NOT NULL, time INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS reactions(key TEXT NOT NULL, msgid TEXT NOT NULL, nick TEXT NOT NULL, emoji TEXT NOT NULL, time INTEGER NOT NULL,
                PRIMARY KEY(key, msgid, nick, emoji));
            CREATE TABLE IF NOT EXISTS seen(device TEXT PRIMARY KEY, id INTEGER NOT NULL);
            CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(plain, content='messages', content_rowid='id', tokenize='trigram');
            CREATE TRIGGER IF NOT EXISTS messages_added AFTER INSERT ON messages
                BEGIN INSERT INTO search(rowid, plain) VALUES (new.id, new.plain); END;
            CREATE TRIGGER IF NOT EXISTS messages_removed AFTER DELETE ON messages
                BEGIN INSERT INTO search(search, rowid, plain) VALUES ('delete', old.id, old.plain); END;
            """);
    }

    public void Dispose() => _db.Dispose();

    // ---- Einstellungen ----

    public string Setting(string name, string otherwise = "") => Scalar("SELECT value FROM settings WHERE name = $0", name) as string ?? otherwise;

    public void Set(string name, string value) => Execute("INSERT OR REPLACE INTO settings VALUES ($0, $1)", name, value);

    public HashSet<string> Excluded() => [.. Setting("excluded").Split(' ', StringSplitOptions.RemoveEmptyEntries)];

    public void Prune()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        Execute("DELETE FROM messages WHERE keep = 0 AND time < $0", now - ShortStay * Day);
        if (int.TryParse(Setting("days", "0"), out var days) && days > 0) Execute("DELETE FROM messages WHERE time < $0", now - days * Day);
        // Ohne ihre Nachricht sind Reaktionen wertlos.
        Execute("""
            DELETE FROM reactions WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.msgid = reactions.msgid AND m.key = reactions.key)
                AND NOT EXISTS (SELECT 1 FROM messages m WHERE reactions.msgid = 'b' || m.id AND m.id = CAST(substr(reactions.msgid, 2) AS INTEGER) AND m.key = reactions.key)
            """);
        _pruned = now;
    }

    // ---- Schreiben ----

    /// <returns>Die Nummer der Nachricht.</returns>
    public long Add(string target, string nick, string host, string kind, string text, long? time, string msgid)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var key = target.ToLowerInvariant();
        var keep = Setting("off").Length == 0 && !Excluded().Contains(key);
        Execute("INSERT INTO messages(time, target, key, nick, kind, text, plain, keep, host, msgid) VALUES ($0, $1, $2, $3, $4, $5, $6, $7, $8, $9)",
            time ?? now, target, key, nick, kind, text, Formatting().Replace(text, ""), keep ? 1 : 0, host, msgid);
        var id = Scalar("SELECT last_insert_rowid()") is long row ? row : 0;
        if (now - _pruned > Day) Prune();
        return id;
    }

    public void Remove(string target, string msgid)
    {
        if (Find(target, msgid) is var (_, id)) Execute("DELETE FROM messages WHERE id = $0", id);
        // Auch wenn die Nachricht nur kurz zum Nachliefern liegt.
        Execute("DELETE FROM messages WHERE key = $0 AND msgid = $1", target.ToLowerInvariant(), msgid);
        Execute("DELETE FROM reactions WHERE key = $0 AND msgid = $1", target.ToLowerInvariant(), msgid);
    }

    // ---- Reaktionen ----

    private const int MaxReactions = 100;

    /// <summary>Merkt oder vergisst eine Reaktion, aber nur zu Nachrichten, die im Verlauf stehen.</summary>
    public void React(string target, string msgid, string nick, string emoji, bool on)
    {
        var key = target.ToLowerInvariant();
        if (!on) Execute("DELETE FROM reactions WHERE key = $0 AND msgid = $1 AND nick = $2 AND emoji = $3", key, msgid, nick, emoji);
        else if (Find(target, msgid) is not null && Scalar("SELECT count(*) FROM reactions WHERE key = $0 AND msgid = $1", key, msgid) is long count && count < MaxReactions)
            Execute("INSERT OR IGNORE INTO reactions VALUES ($0, $1, $2, $3, $4)", key, msgid, nick, emoji, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public List<(string Nick, string Emoji)> Reactions(string target, string msgid)
    {
        using var command = Command("SELECT nick, emoji FROM reactions WHERE key = $0 AND msgid = $1 ORDER BY time", target.ToLowerInvariant(), msgid);
        using var reader = command.ExecuteReader();
        var found = new List<(string, string)>();
        while (reader.Read()) found.Add((reader.GetString(0), reader.GetString(1)));
        return found;
    }

    public long? MarkOf(string target) => Scalar("SELECT time FROM marks WHERE key = $0", target.ToLowerInvariant()) as long?;

    // ---- Für chathistory ----

    public (long Time, long Id)? Find(string target, string msgid)
    {
        var own = msgid.Length > 1 && msgid[0] == 'b' && long.TryParse(msgid.AsSpan(1), out var number) ? number : -1;
        using var command = Command("SELECT time, id FROM messages WHERE keep = 1 AND key = $0 AND (msgid = $1 OR (msgid = '' AND id = $2))", target.ToLowerInvariant(), msgid, own);
        using var reader = command.ExecuteReader();
        return reader.Read() ? (reader.GetInt64(0), reader.GetInt64(1)) : null;
    }

    /// <summary>Nachrichten zwischen zwei Stellen, beide ausgenommen, mit dem Originaltext.</summary>
    public List<Message> Range(string target, (long Time, long Id)? low, (long Time, long Id)? high, int limit, bool newestFirst)
    {
        var order = newestFirst ? "DESC" : "ASC";
        return Read($"SELECT id, time, target, nick, kind, text, host, msgid FROM messages WHERE keep = 1 AND kind <> 'topic' AND key = $0 AND (time, id) > ($1, $2) AND (time, id) < ($3, $4) ORDER BY time {order}, id {order} LIMIT $5",
            target.ToLowerInvariant(), low?.Time ?? long.MinValue, low?.Id ?? 0, high?.Time ?? long.MaxValue, high?.Id ?? long.MaxValue, limit);
    }

    /// <summary>
    /// Alle Gespräche, je eine Zeile "key". Springt im Index von Gespräch zu Gespräch, statt jede Nachricht zu lesen.
    /// </summary>
    private const string Chats = """
        WITH RECURSIVE chats(key) AS (SELECT min(key) FROM messages
            UNION ALL SELECT (SELECT min(key) FROM messages WHERE key > chats.key) FROM chats WHERE key IS NOT NULL)
        """;

    /// <summary>Gespräche, deren letzte Nachricht in diesem Zeitraum liegt.</summary>
    public List<(string Target, long Time)> Targets(long from, long to, int limit)
    {
        using var command = Command($"""
            {Chats}
            SELECT m.target, m.time FROM chats JOIN messages m ON m.id =
                (SELECT id FROM messages WHERE key = chats.key AND keep = 1 AND kind <> 'topic' ORDER BY time DESC, id DESC LIMIT 1)
            WHERE m.time > $0 AND m.time < $1 ORDER BY m.time DESC LIMIT $2
            """, from, to, limit);
        using var reader = command.ExecuteReader();
        var targets = new List<(string, long)>();
        while (reader.Read()) targets.Add((reader.GetString(0), reader.GetInt64(1)));
        targets.Reverse();
        return targets;
    }

    // ---- Lesestand und Nachliefern ----

    public void Mark(string target, long time) => Execute("INSERT OR REPLACE INTO marks VALUES ($0, $1, $2)", target.ToLowerInvariant(), target, time);

    public List<(string Target, long Time)> Marks()
    {
        using var command = Command("SELECT target, time FROM marks ORDER BY time DESC LIMIT 500");
        using var reader = command.ExecuteReader();
        var marks = new List<(string, long)>();
        while (reader.Read()) marks.Add((reader.GetString(0), reader.GetInt64(1)));
        return marks;
    }

    public long LastId => Scalar("SELECT coalesce(max(id), 0) FROM messages") is long id ? id : 0;

    /// <returns>Bis wohin das Gerät schon alles hat, null bei einem neuen.</returns>
    public long? Seen(string device) => Scalar("SELECT id FROM seen WHERE device = $0", device) as long?;

    public void SetSeen(string device, long id) => Execute("INSERT OR REPLACE INTO seen VALUES ($0, $1)", device, id);

    /// <summary>Was nach <paramref name="after"/> kam, je Gespräch höchstens die neuesten <paramref name="perChat"/>, älteste zuerst. Mit dem Originaltext.</summary>
    public List<Message> Since(long after, int perChat) => Read($"""
        {Chats}
        SELECT m.id, m.time, m.target, m.nick, m.kind, m.text, m.host, m.msgid FROM chats JOIN messages m ON m.id IN
            (SELECT id FROM messages WHERE key = chats.key AND id > $0 ORDER BY id DESC LIMIT $1)
        ORDER BY m.id
        """, after, perChat);

    public Message? TopicSince(string target, long after) =>
        Read("SELECT id, time, target, nick, kind, text, host, msgid FROM messages WHERE kind = 'topic' AND key = $0 AND id > $1 ORDER BY id DESC LIMIT 1", target.ToLowerInvariant(), after).FirstOrDefault();

    // ---- Suchen ----

    /// <summary>Die neuesten Nachrichten, die alle Wörter enthalten.</summary>
    public List<Message> Search(IReadOnlyList<string> words, string target, int limit)
    {
        var where = new List<string> { "keep = 1", "kind <> 'topic'" };
        var values = new List<object>();
        // Die Dreiergruppen finden auch Wortteile, kürzere Wörter brauchen den langen Weg.
        var indexed = words.Where(w => w.Length >= 3).ToList();
        if (indexed.Count > 0)
        {
            where.Add($"id IN (SELECT rowid FROM search WHERE search MATCH ${values.Count})");
            values.Add(string.Join(' ', indexed.Select(w => $"\"{w.Replace("\"", "\"\"")}\"")));
        }
        foreach (var word in words.Except(indexed))
        {
            where.Add($"has(plain, ${values.Count})");
            values.Add(word);
        }
        if (target.Length > 0)
        {
            where.Add($"key = ${values.Count}");
            values.Add(target.ToLowerInvariant());
        }
        values.Add(limit);
        return Read($"SELECT {Columns} FROM messages WHERE {string.Join(" AND ", where)} ORDER BY time DESC, id DESC LIMIT ${values.Count - 1}", [.. values]);
    }

    /// <summary>Eine Nachricht mit den Zeilen davor und danach im selben Gespräch.</summary>
    public List<Message> Around(long id, int span)
    {
        using var command = Command("SELECT key, time FROM messages WHERE id = $0 AND keep = 1", id);
        using var reader = command.ExecuteReader();
        if (!reader.Read()) return [];
        var (key, time) = (reader.GetString(0), reader.GetInt64(1));
        var before = Before(key, time, id, span);
        before.Reverse();
        return [.. before, .. Read($"SELECT {Columns} FROM messages WHERE keep = 1 AND kind <> 'topic' AND key = $0 AND (time, id) >= ($1, $2) ORDER BY time, id LIMIT $3", key, time, id, span + 1)];
    }

    /// <summary>Die neuesten Nachrichten eines Gesprächs, die vor der genannten liegen.</summary>
    public List<Message> Before(string target, long time, long id, int limit) =>
        Read($"SELECT {Columns} FROM messages WHERE keep = 1 AND kind <> 'topic' AND key = $0 AND (time, id) < ($1, $2) ORDER BY time DESC, id DESC LIMIT $3", target.ToLowerInvariant(), time, id, limit);

    public (long Count, long? Oldest) Status() =>
        (Scalar("SELECT count(*) FROM messages WHERE keep = 1 AND kind <> 'topic'") is long count ? count : 0, Scalar("SELECT min(time) FROM messages WHERE keep = 1") as long?);

    // ---- SQLite ----

    private SqliteCommand Command(string sql, params object[] values)
    {
        var command = _db.CreateCommand();
        command.CommandText = sql;
        for (var i = 0; i < values.Length; i++) command.Parameters.AddWithValue($"${i}", values[i]);
        return command;
    }

    private void Execute(string sql, params object[] values)
    {
        using var command = Command(sql, values);
        command.ExecuteNonQuery();
    }

    private object? Scalar(string sql, params object[] values)
    {
        using var command = Command(sql, values);
        return command.ExecuteScalar() is var result && result is DBNull ? null : result;
    }

    private List<Message> Read(string sql, params object[] values)
    {
        using var command = Command(sql, values);
        using var reader = command.ExecuteReader();
        var rows = new List<Message>();
        while (reader.Read()) rows.Add(new(reader.GetInt64(0), reader.GetInt64(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5), reader.GetString(6), reader.GetString(7)));
        return rows;
    }
}
