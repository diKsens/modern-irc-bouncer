using System.Formats.Tar;
using System.IO.Compression;
using Microsoft.Data.Sqlite;

namespace IrcClient.Bouncer;

/// <summary>Sichert den Datenordner als .tar.gz und spielt ihn zurück.</summary>
public static class Backup
{
    private const string Backups = "backups";
    private const string Staging = ".restore";
    private const string Previous = "before-restore-";

    private static bool Skipped(string relative)
    {
        var top = relative.Split('/')[0];
        return top is Backups or Staging || top.StartsWith(Previous, StringComparison.Ordinal) || relative == "control.sock"
            || relative.EndsWith(".neu", StringComparison.Ordinal) || relative.EndsWith("-wal", StringComparison.Ordinal) || relative.EndsWith("-shm", StringComparison.Ordinal);
    }

    /// <returns>Die Sicherung. Darin stehen Passwörter und Schlüssel, deshalb darf nur der Besitzer sie lesen.</returns>
    public static string Create(string dataFolder, string? file)
    {
        file = Path.GetFullPath(file ?? Path.Combine(dataFolder, Backups, $"bouncer-{DateTime.Now:yyyyMMdd-HHmmss}.tar.gz"));
        if (File.Exists(file)) throw new InvalidDataException(T("{0} gibt es schon.", file));
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var temporary = Directory.CreateTempSubdirectory("bnc-backup").FullName;
        var complete = false;
        try
        {
            using var output = new FileStream(file, options);
            using var gzip = new GZipStream(output, CompressionLevel.Optimal);
            using var tar = new TarWriter(gzip, TarEntryFormat.Pax);
            foreach (var path in Directory.EnumerateFiles(dataFolder, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                var relative = Path.GetRelativePath(dataFolder, path).Replace('\\', '/');
                if (Skipped(relative) || Path.GetFullPath(path) == file) continue;
                if (!relative.EndsWith(".db", StringComparison.Ordinal)) tar.WriteEntry(path, relative);
                else
                {
                    // Das Archiv kann gerade beschrieben werden, SQLite gibt davon einen stimmigen Stand heraus.
                    var copy = Path.Combine(temporary, "copy.db");
                    File.Delete(copy);
                    using (var source = new SqliteConnection($"Data Source={path};Pooling=False"))
                    using (var target = new SqliteConnection($"Data Source={copy};Pooling=False"))
                    {
                        source.Open();
                        target.Open();
                        source.BackupDatabase(target);
                    }
                    tar.WriteEntry(copy, relative);
                }
            }
            complete = true;
        }
        finally
        {
            Directory.Delete(temporary, true);
            if (!complete) File.Delete(file); // Eine halbe Sicherung sähe aus wie eine ganze.
        }
        return file;
    }

    /// <summary>Spielt eine Sicherung zurück. Der Bouncer darf dabei nicht laufen.</summary>
    /// <returns>Wohin der bisherige Stand verschoben wurde.</returns>
    public static string Restore(string configPath, string file)
    {
        var dataFolder = Path.GetDirectoryName(Path.GetFullPath(configPath))!;
        if (Control.Ask(dataFolder, new() { ["op"] = "status" }) is not null)
            throw new InvalidDataException(T("Erst den Bouncer anhalten, dann zurückspielen."));
        var staging = Path.Combine(dataFolder, Staging);
        if (Directory.Exists(staging)) Directory.Delete(staging, true);
        Directory.CreateDirectory(staging);
        try
        {
            using (var input = File.OpenRead(file))
            using (var gzip = new GZipStream(input, CompressionMode.Decompress))
            using (var tar = new TarReader(gzip))
                while (tar.GetNextEntry() is { } entry)
                {
                    // Nur gewöhnliche Dateien unterhalb des Ordners, keine Verweise und keine Pfade nach außen.
                    var target = Path.GetFullPath(Path.Combine(staging, entry.Name));
                    if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || !target.StartsWith(staging + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                        throw new InvalidDataException(T("Das ist keine Sicherung des Bouncers."));
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    entry.ExtractToFile(target, overwrite: false);
                }
            var config = Path.Combine(staging, Path.GetFileName(configPath));
            if (!File.Exists(config)) throw new InvalidDataException(T("Das ist keine Sicherung des Bouncers."));
            BouncerConfig.Parse(File.ReadAllText(config));

            var previous = Path.Combine(dataFolder, $"{Previous}{DateTime.Now:yyyyMMdd-HHmmss}");
            Directory.CreateDirectory(previous);
            foreach (var path in Directory.EnumerateFileSystemEntries(dataFolder).ToList())
            {
                var name = Path.GetFileName(path);
                if (name is Backups or Staging || name.StartsWith(Previous, StringComparison.Ordinal)) continue;
                Move(path, Path.Combine(previous, name));
            }
            foreach (var path in Directory.EnumerateFileSystemEntries(staging).ToList()) Move(path, Path.Combine(dataFolder, Path.GetFileName(path)));
            return previous;
        }
        catch (Exception ex) when (ex is EndOfStreamException or FormatException) { throw new InvalidDataException(T("Das ist keine Sicherung des Bouncers.")); }
        finally { Directory.Delete(staging, true); }

        static void Move(string from, string to)
        {
            if (Directory.Exists(from)) Directory.Move(from, to);
            else File.Move(from, to);
        }
    }
}
