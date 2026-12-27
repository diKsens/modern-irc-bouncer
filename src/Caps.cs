using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>Die IRCv3-Fähigkeiten: was der Bouncer beim Netz anfordert und was er den Geräten anbietet.</summary>
internal static class Caps
{
    public const string Redaction = "draft/message-redaction";

    /// <summary>Vom Netz. echo-message bringt die Kennung eigener Nachrichten, ohne die man sie nicht zurückziehen oder darauf reagieren kann.</summary>
    public static readonly string[] Upstream =
    [
        "message-tags", "server-time", "account-notify", "account-tag", "away-notify", "extended-join", "multi-prefix",
        "userhost-in-names", "chghost", "setname", "invite-notify", "standard-replies", "cap-notify", "echo-message", Redaction,
    ];

    /// <summary>
    /// Für die Geräte. Was das Netz nicht kann, bleibt einfach aus. Zurückziehen wird erst nach der Anmeldung angeboten,
    /// wenn feststeht, dass das Netz es kann, sonst stünde ein Knopf da, der nichts tut.
    /// </summary>
    public static readonly string[] Offered =
    [
        .. Upstream.Where(c => c != Redaction), "sasl", "batch", "draft/chathistory", "draft/read-marker",
    ];

    /// <summary>Mehr brauchen die Skripte nicht, und Verlauf zum Nachladen sollen sie nicht bekommen.</summary>
    public static readonly string[] Scripts = ["server-time", "multi-prefix"];

    /// <summary>Behält von den Tags einer Zeile die, die das Gerät angefordert hat. Werte bleiben, wie sie sind.</summary>
    public static List<string> Tags(string section, ClientConnection client)
    {
        var tags = new List<string>();
        foreach (var tag in section.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var name = tag.Split('=', 2)[0];
            var wanted = name switch
            {
                "time" or "batch" or "label" => false, // Die Zeit setzt Send, die anderen gelten nur auf der Strecke zum Netz.
                "account" => client.Has("account-tag"),
                _ => client.Has("message-tags"),
            };
            if (wanted) tags.Add(tag);
        }
        return tags;
    }

    /// <summary>Passt eine Zeile des Netzes an das an, was das Gerät versteht. Null, wenn es sie nicht bekommt.</summary>
    public static string? Adapt(IrcMessage m, string line, ClientConnection client, ServerFeatures features, string nick)
    {
        switch (m.Command)
        {
            case "JOIN" when m.Parameters.Count > 1 && !client.Has("extended-join"): return $":{m.Prefix} JOIN {m[0]}";
            case "REDACT" when !client.Has(Redaction):
            case "ACCOUNT" when !client.Has("account-notify"):
            case "AWAY" when !client.Has("away-notify"):
            case "CHGHOST" when !client.Has("chghost"):
            case "SETNAME" when !client.Has("setname"):
            case "TAGMSG" when !client.Has("message-tags"):
            case "INVITE" when !client.Has("invite-notify") && !features.Same(m[0], nick):
                return null;
            case "353" when !client.Has("multi-prefix") || !client.Has("userhost-in-names"):
                var names = m.Last.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(entry =>
                {
                    var name = entry.TrimStart([.. features.PrefixSymbols]);
                    var ranks = entry[..^name.Length];
                    if (!client.Has("multi-prefix") && ranks.Length > 1) ranks = ranks[..1];
                    if (!client.Has("userhost-in-names")) name = name.Split('!')[0];
                    return ranks + name;
                });
                return $":{m.Prefix} 353 {m[0]} {m[1]} {m[2]} :{string.Join(' ', names)}";
            default: return line;
        }
    }
}
