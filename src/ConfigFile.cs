namespace IrcClient.Bouncer;

/// <summary>Die Konfiguration ändern die Kommandozeile und der laufende Bouncer. Wer schreibt, hält solange die Sperre.</summary>
internal static class ConfigFile
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    /// <summary>Vor dem Lesen nehmen und erst nach dem Schreiben loslassen, sonst ginge eine gleichzeitige Änderung verloren.</summary>
    public static IDisposable Lock(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var deadline = DateTime.UtcNow + Patience;
        while (true)
        {
            try { return new FileStream(path + ".lock", options); }
            catch (IOException) when (DateTime.UtcNow < deadline) { Thread.Sleep(50); }
        }
    }

    /// <summary>Erst daneben schreiben, dann umbenennen. So liest niemand eine halbe Datei. Die alte bleibt als .bak.</summary>
    public static void Write(string path, string text)
    {
        File.Copy(path, path + ".bak", overwrite: true);
        // Ein Verweis bleibt ein Verweis, geschrieben wird sein Ziel.
        var target = File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
        var next = target + ".neu";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        // Rechte wie vorher, in der Datei stehen Passwörter.
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = File.GetUnixFileMode(target);
        using (var writer = new StreamWriter(next, options)) writer.Write(text);
        File.Move(next, target, overwrite: true);
    }
}
