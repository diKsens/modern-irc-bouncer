using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using IrcClient.Bouncer;

Strings.Use(System.Globalization.CultureInfo.CurrentUICulture);
IrcClient.Core.Texts.Use(""); // Fehlermeldungen des gemeinsamen Kerns

if (args is ["hash"])
{
    var password = ReadPassword();
    if (password.Length < 8)
    {
        Console.Error.WriteLine(T("Das Passwort braucht mindestens 8 Zeichen."));
        return 1;
    }
    Console.WriteLine(Passwords.Hash(password));
    return 0;
}

if (args is ["fingerprint", var file])
{
    try
    {
        using var certificate = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(File.ReadAllText(file));
        Console.WriteLine(certificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256));
        return 0;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
    {
        Console.Error.WriteLine($"{file}: {ex.Message}");
        return 1;
    }
}

if (args is ["pair", var configFile, var user])
{
    try
    {
        var full = Path.GetFullPath(configFile);
        var config = BouncerConfig.Parse(File.ReadAllText(full));
        if (config.Users.FirstOrDefault(u => u.Name.Equals(user, StringComparison.OrdinalIgnoreCase)) is not { } found || !config.UsesTls)
        {
            Console.Error.WriteLine(T("Den Nutzer gibt es nicht, oder TLS fehlt."));
            return 1;
        }
        Console.WriteLine(new DeviceStore(Path.GetDirectoryName(full)!).CreateCode(found.Name));
        return 0;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
    {
        Console.Error.WriteLine($"{configFile}: {ex.Message}");
        return 1;
    }
}

if (args is ["adduser", var userConfig, var newUser, .. var first] && first.Length is 0 or 3)
{
    return Manage(userConfig, () =>
    {
        var password = "";
        if (!Admin.HasUser(userConfig, newUser))
        {
            if (!Console.IsInputRedirected) Console.Error.WriteLine(T("Leer lassen, wenn sich der Nutzer nur mit Zertifikat anmelden soll."));
            password = ReadPassword();
            if (password.Length is > 0 and < 8) throw new InvalidDataException(T("Das Passwort braucht mindestens 8 Zeichen."));
        }
        var isNew = Admin.AddUser(userConfig, newUser, first.ElementAtOrDefault(0), first.ElementAtOrDefault(1) ?? "", first.ElementAtOrDefault(2) ?? "", password);
        Console.WriteLine(isNew ? T("Nutzer {0} angelegt.", newUser) : T("Netz {0} bei {1} ergänzt.", first[0], newUser));
        if (first.Length == 0) Console.WriteLine(T("Jetzt den Client koppeln (pair) und dort das erste Netz anlegen."));
        Console.WriteLine(T("Die alte Datei liegt als {0}.bak. Der laufende Bouncer übernimmt die Änderung nach wenigen Sekunden.", Path.GetFileName(userConfig)));
    });
}

if (args is ["cert", var certConfig, var certUser, .. var rest] && rest.Length <= 1)
{
    return Manage(certConfig, () =>
    {
        var (device, pem, fingerprint) = Admin.CreateCertificate(certConfig, certUser, rest.FirstOrDefault());
        Console.WriteLine(T("Zertifikat für {0}: {1}", certUser, pem));
        Console.WriteLine(T("Gerät {0}, Fingerabdruck {1}. Es gilt sofort.", device, fingerprint));
        Console.WriteLine(T("Die Datei enthält den geheimen Schlüssel: im Client importieren, dann hier löschen."));
    });
}

if (args is ["trust", var trustConfig, var trustUser, var shown, .. var label] && label.Length <= 1)
{
    return Manage(trustConfig, () =>
    {
        var (device, fingerprint) = Admin.Trust(trustConfig, trustUser, shown, label.FirstOrDefault());
        Console.WriteLine(T("Gerät {0}, Fingerabdruck {1}. Es gilt sofort.", device, fingerprint));
    });
}

if (args is ["scripts", var scriptConfig, var scriptUser, "on" or "off"])
{
    return Manage(scriptConfig, () =>
    {
        Admin.AllowScripts(scriptConfig, scriptUser, args[3] == "on");
        Console.WriteLine(args[3] == "on"
            ? T("{0} darf jetzt Skripte verwalten. Sie laufen mit den Rechten des Bouncers und können alle seine Daten lesen.", scriptUser)
            : T("{0} darf keine Skripte mehr verwalten. Vorhandene Skripte laufen weiter.", scriptUser));
    });
}

if (args.Length > 1 || args is [['-', ..]])
{
    Console.WriteLine($"""
        modern-irc-bouncer [bouncer.json]
          adduser bouncer.json user [network server[:port] nick] {T("Nutzer anlegen oder ein Netz ergänzen")}
          cert bouncer.json user [file.pem]                      {T("Client-Zertifikat erzeugen und hinterlegen")}
          trust bouncer.json user fingerprint|file.pem [name]    {T("Vorhandenes Zertifikat hinterlegen")}
          pair bouncer.json user                                 {T("Code zum Koppeln")}
          scripts bouncer.json user on|off                       {T("Skripte aus dem Client verwalten erlauben")}
          hash                                                   {T("Passwort-Hash")}
          fingerprint certificate.pem
        """);

    return 1;
}

var path = Path.GetFullPath(args.Length > 0 ? args[0] : "bouncer.json");
BouncerServer server;
try
{
    server = new BouncerServer(BouncerConfig.Parse(File.ReadAllText(path)), Path.GetDirectoryName(path)!);
    server.ConfigPath = path;
    server.Start();
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException
    or System.Net.Sockets.SocketException or System.Security.Cryptography.CryptographicException)
{
    Console.Error.WriteLine($"{path}: {ex.Message}");
    return 1;
}

using var stop = new CancellationTokenSource();
void Stop(PosixSignalContext context)
{
    context.Cancel = true;
    stop.Cancel();
}
using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
await server.RunAsync(stop.Token);
return 0;

static int Manage(string config, Action action)
{
    try
    {
        action();
        return 0;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or InvalidOperationException
        or System.Security.Cryptography.CryptographicException)
    {
        Console.Error.WriteLine($"{config}: {ex.Message}");
        return 1;
    }
}

static string ReadPassword()
{
    if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
    Console.Error.Write(T("Passwort: "));
    var password = new StringBuilder();
    while (Console.ReadKey(intercept: true) is var key && key.Key != ConsoleKey.Enter)
    {
        if (key.Key == ConsoleKey.Backspace) password.Length = Math.Max(0, password.Length - 1);
        else if (!char.IsControl(key.KeyChar)) password.Append(key.KeyChar);
    }
    Console.Error.WriteLine();
    return password.ToString();
}
