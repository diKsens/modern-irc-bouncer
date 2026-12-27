namespace IrcClient.Bouncer;

/// <summary>Befehle an den Bouncer selbst, aus jedem Client: /msg *bouncer help</summary>
public static class Commands
{
    public const string Target = "*bouncer";

    public static IEnumerable<string> Run(BouncerServer server, string user, string fingerprint, string text)
    {
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (words.FirstOrDefault()?.ToLowerInvariant())
        {
            case "pair":
                if (!server.UsesTls) return [T("Koppeln geht nur mit TLS.")];
                return [T("Code zum Koppeln eines Geräts: {0} (einmal und 10 Minuten lang gültig)", server.Devices.CreateCode(user))];
            case "devices":
                var devices = server.Devices.List(user);
                if (devices.Count == 0) return [T("Es ist kein Gerät gekoppelt.")];
                return devices.Select(d => T("{0}, gekoppelt am {1}", d.Name, d.Added.ToString("yyyy-MM-dd")) + (d.Fingerprint == fingerprint ? T(" (dieses Gerät)") : ""));
            case "revoke" when words.Length == 2:
                if (server.Devices.Revoke(user, words[1]) is not { } gone) return [T("Ein Gerät mit diesem Namen gibt es nicht.")];
                server.Disconnect(gone.Fingerprint);
                return [T("{0} ist gesperrt und getrennt.", gone.Name)];
            default:
                return ["pair: " + T("neues Gerät koppeln"), "devices: " + T("gekoppelte Geräte"), "revoke <name>: " + T("Gerät sperren")];
        }
    }
}
