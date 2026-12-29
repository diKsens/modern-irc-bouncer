using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using IrcClient.Bouncer;

Strings.Use(System.Globalization.CultureInfo.CurrentUICulture);
IrcClient.Core.Texts.Use(""); // Fehlermeldungen des gemeinsamen Kerns

if (new Cli(Console.Out, Console.Error, ReadPassword, Confirm).Run(args) is { } result) return result;

var path = Path.GetFullPath(args.Length > 0 ? args[0] : Cli.DefaultConfig);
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

static bool Confirm(string question)
{
    // Ohne Terminal gibt es niemanden zu fragen, dafür ist --yes da.
    if (Console.IsInputRedirected) return false;
    Console.Error.Write(question);
    return Console.ReadLine()?.Trim().ToLowerInvariant() is "j" or "ja" or "y" or "yes";
}

static string ReadPassword(string prompt)
{
    if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
    Console.Error.Write(prompt);
    var password = new StringBuilder();
    while (Console.ReadKey(intercept: true) is var key && key.Key != ConsoleKey.Enter)
    {
        if (key.Key == ConsoleKey.Backspace) password.Length = Math.Max(0, password.Length - 1);
        else if (!char.IsControl(key.KeyChar)) password.Append(key.KeyChar);
    }
    Console.Error.WriteLine();
    return password.ToString();
}
