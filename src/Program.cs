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

if (args.Length > 1 || args is [['-', ..]])
{
    Console.WriteLine(T("Aufruf: modern-irc-bouncer [bouncer.json], modern-irc-bouncer hash, fingerprint zertifikat.pem oder pair bouncer.json nutzer"));
    return 1;
}

var path = Path.GetFullPath(args.Length > 0 ? args[0] : "bouncer.json");
BouncerServer server;
try
{
    server = new BouncerServer(BouncerConfig.Parse(File.ReadAllText(path)), Path.GetDirectoryName(path)!);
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
