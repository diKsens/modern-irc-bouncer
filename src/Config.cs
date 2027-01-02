using System.Net;
using System.Text.Json;
using IrcClient.Core;

namespace IrcClient.Bouncer;

public sealed class ListenConfig
{
    /// <summary>"*" für alle Adressen.</summary>
    public string Address { get; set; } = "*";
    public int Port { get; set; } = 6697;
    /// <summary>Zertifikatskette und Schlüssel als PEM, z. B. von Let's Encrypt.</summary>
    public string Certificate { get; set; } = "";
    public string Key { get; set; } = "";
}

public sealed class IdentConfig
{
    public string Address { get; set; } = "*";
    /// <summary>Üblich ist 113, die Netze fragen nur dort. -1 schaltet den Dienst ab (0 wählt in Tests einen freien Port).</summary>
    public int Port { get; set; } = -1;
}

public sealed class DccConfig
{
    /// <summary>Öffentliche IP-Adresse des Bouncers. Leer schaltet das Relais ab.</summary>
    public string Address { get; set; } = "";
    /// <summary>Ports für die Gegenseiten, in der Firewall freigeben.</summary>
    public int FirstPort { get; set; } = 50000;
    public int LastPort { get; set; } = 50009;
    /// <summary>Größte Datei in MB, 0 ohne Grenze.</summary>
    public int MaxSizeMb { get; set; }
    /// <summary>So viel darf je Netz im Eingang liegen (angenommen, während kein Gerät da war).</summary>
    public int InboxMb { get; set; } = 1024;
}

public sealed class ServerAddress
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 6697;
    public bool Tls { get; set; } = true;
}

public sealed class NetworkConfig
{
    public string Name { get; set; } = "";
    /// <summary>Aus heißt getrennt: Der Bouncer verbindet dieses Netz nicht, Geräte erreichen Archiv und Einstellungen weiter.</summary>
    public bool Enabled { get; set; } = true;
    public string Host { get; set; } = "";
    public int Port { get; set; } = 6697;
    public bool Tls { get; set; } = true;
    /// <summary>Weitere Adressen desselben Netzes, falls die erste nicht erreichbar ist.</summary>
    public List<ServerAddress> Fallbacks { get; set; } = [];
    public string Nick { get; set; } = "";
    public string RealName { get; set; } = "";
    public string ServerPassword { get; set; } = "";
    /// <summary>Konto für SASL, leer für den Nick.</summary>
    public string Account { get; set; } = "";
    public string AccountPassword { get; set; } = "";
    public List<string> Channels { get; set; } = [];
    /// <summary>Rohe IRC-Zeilen nach dem Anmelden, z. B. für NickServ ohne SASL.</summary>
    public List<string> Perform { get; set; } = [];
    /// <summary>
    /// Anmeldung bei Diensten wie NickServ oder Q und weitere Regeln nach dem Verbinden, im selben Format wie im Client.
    /// $passwort ist <see cref="AccountPassword"/>, $konto ist <see cref="Account"/> oder der Nick.
    /// </summary>
    public List<ConnectRule> Rules { get; set; } = [];
    /// <summary>Channels, in denen der Bouncer sich Operator geben lässt.</summary>
    public List<string> AutoOp { get; set; } = [];
    /// <summary>Wen er dafür fragt, z. B. ChanServ oder Q@CServe.quakenet.org.</summary>
    public string OpService { get; set; } = "ChanServ";
    /// <summary>Was er dort sendet, mit $chan und $me.</summary>
    public string OpText { get; set; } = "OP $chan";
    /// <summary>Abwesenheitstext, solange kein Gerät da ist. Ohne Angabe ein Standardtext, leer schaltet das ab.</summary>
    public string? Away { get; set; }
    /// <summary>Den eigenen Nick zurückholen, sobald er frei ist.</summary>
    public bool KeepNick { get; set; } = true;
    /// <summary>Nur zu Adressen im Internet verbinden. Setzt der Bouncer selbst, wenn ein eingeschränkter Nutzer die Server wählt.</summary>
    public bool PublicOnly { get; set; }
    /// <summary>Channels, die der Bouncer schützt, solange kein Gerät da ist und er dort Operator ist.</summary>
    public List<GuardConfig> Guards { get; set; } = [];
}

public sealed class GuardConfig
{
    public string Channel { get; set; } = "";
    /// <summary>So viele Zeilen in <see cref="Seconds"/> führen zum Kick, 0 schaltet das ab.</summary>
    public int Lines { get; set; } = 6;
    public int Seconds { get; set; } = 5;
    /// <summary>Zusätzlich so lange bannen, 0 ohne Bann.</summary>
    public int BanMinutes { get; set; }
    /// <summary>So viele Beitritte in <see cref="JoinSeconds"/> machen den Channel kurz nur für Eingeladene, 0 schaltet das ab.</summary>
    public int Joins { get; set; }
    public int JoinSeconds { get; set; } = 10;
    public int LockMinutes { get; set; } = 5;
}

public sealed class UserConfig
{
    public string Name { get; set; } = "";
    /// <summary>Leer, wenn sich der Nutzer nur mit Zertifikat anmelden darf.</summary>
    public string PasswordHash { get; set; } = "";
    /// <summary>SHA-256-Fingerabdrücke der Client-Zertifikate.</summary>
    public List<string> Certificates { get; set; } = [];
    /// <summary>
    /// Nur ein Admin legt Netze an und lädt Skripte hoch, liest, ändert und löscht sie. Alle anderen wählen aus den Netzen
    /// der Admins und starten vorhandene Skripte. Skripte laufen mit den Rechten des Bouncers, deshalb ist das nur auf dem
    /// Server einstellbar.
    /// </summary>
    public bool Admin { get; set; }
    /// <summary>Früherer Name dafür. Wer Skripte verwalten durfte, ist weiterhin Admin.</summary>
    public bool ManageScripts { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsAdmin => Admin || ManageScripts;
    public List<NetworkConfig> Networks { get; set; } = [];
}

public sealed class BouncerConfig
{
    public ListenConfig Listen { get; set; } = new();
    public DccConfig Dcc { get; set; } = new();
    public IdentConfig Ident { get; set; } = new();
    /// <summary>Ob Geräte Vorschauen durch den Bouncer laden dürfen.</summary>
    public bool Previews { get; set; } = true;
    public List<UserConfig> Users { get; set; } = [];

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow, // Tippfehler sollen auffallen.
    };

    public static BouncerConfig Parse(string json)
    {
        var config = JsonSerializer.Deserialize<BouncerConfig>(json, Options) ?? throw new InvalidDataException(T("Die Konfiguration ist leer."));
        using (var document = JsonDocument.Parse(json, new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }))
            NoNulls(document.RootElement, "");
        config.Check();
        return config;
    }

    /// <summary>Ein null in einer Liste oder statt eines Werts ließe den Bouncer später abstürzen. Nur "away" darf leer bleiben.</summary>
    private static void NoNulls(JsonElement element, string name)
    {
        if (element.ValueKind == JsonValueKind.Null && !name.Equals("away", StringComparison.OrdinalIgnoreCase)) throw Wrong(T("{0} darf nicht leer (null) sein.", name));
        if (element.ValueKind == JsonValueKind.Object)
            foreach (var property in element.EnumerateObject()) NoNulls(property.Value, property.Name);
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray())
                if (item.ValueKind == JsonValueKind.Null) throw Wrong(T("{0} darf nicht leer (null) sein.", name));
                else NoNulls(item, name);
    }

    public bool UsesTls => Listen.Certificate.Length > 0;

    /// <summary>"*" heißt IPv6 und IPv4, auf Servern ganz ohne IPv6 nur IPv4.</summary>
    public static IPAddress Everywhere => System.Net.Sockets.Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any;

    public IPAddress ListenAddress => Listen.Address == "*" ? Everywhere : IPAddress.Parse(Listen.Address);

    private void Check()
    {
        if (Listen.Address != "*" && !IPAddress.TryParse(Listen.Address, out _)) throw Wrong(T("listen.address ist keine IP-Adresse."));
        if (Listen.Certificate.Length > 0 != Listen.Key.Length > 0) throw Wrong(T("Zum Zertifikat gehört ein Schlüssel: listen.certificate und listen.key."));
        if (Ident.Port is < -1 or > 65535 || (Ident.Address != "*" && !IPAddress.TryParse(Ident.Address, out _))) throw Wrong(T("ident.address oder ident.port ist ungültig."));
        // Ohne TLS ginge das Passwort offen durchs Netz.
        if (!UsesTls && !IPAddress.IsLoopback(ListenAddress)) throw Wrong(T("Ohne Zertifikat lauscht der Bouncer nur auf 127.0.0.1 oder ::1."));
        if (Dcc.Address.Length > 0 && (!IPAddress.TryParse(Dcc.Address, out _) || !UsesTls || Dcc.FirstPort < 1024 || Dcc.LastPort > 65535 || Dcc.LastPort < Dcc.FirstPort))
            throw Wrong(T("dcc braucht eine IP-Adresse, TLS und einen Portbereich ab 1024."));
        if (Users.Count == 0) throw Wrong(T("Es ist kein Nutzer angelegt."));
        Unique(Users.Select(u => u.Name));
        foreach (var user in Users)
        {
            // Ohne beides geht nur das Koppeln, und das braucht TLS.
            if (user.PasswordHash.Length == 0 && user.Certificates.Count == 0 && !UsesTls) throw Wrong(T("{0}: passwordHash fehlt. Ohne Passwort geht es nur mit TLS, per Koppeln oder certificates.", user.Name));
            if (user.PasswordHash.Length > 0 && !Passwords.IsHash(user.PasswordHash)) throw Wrong(T("{0}: passwordHash ist ungültig. Erzeugen mit: modern-irc-bouncer hash", user.Name));
            if (user.Certificates.Count > 0 && !UsesTls) throw Wrong(T("{0}: Zertifikate gehen nur mit TLS.", user.Name));
            if (user.Certificates.Any(c => Fingerprint(c).Length != 64 || !Fingerprint(c).All(char.IsAsciiHexDigit)))
                throw Wrong(T("{0}: certificates erwartet SHA-256-Fingerabdrücke mit 64 Hex-Zeichen.", user.Name));
            Unique(user.Networks.Select(n => n.Name));
            foreach (var network in user.Networks)
            {
                if (network.Host.Length == 0 || network.Nick.Length == 0 || network.Port is < 1 or > 65535)
                    throw Wrong(T("{0}/{1}: host, port und nick müssen gesetzt sein.", user.Name, network.Name));
                if (network.Nick.AsSpan().IndexOfAny(" :\r\n\0") >= 0 || network.Channels.Any(c => c.AsSpan().IndexOfAny(" ,\r\n\0\a") >= 0))
                    throw Wrong(T("{0}/{1}: Nick oder Channel enthält unerlaubte Zeichen.", user.Name, network.Name));
                if (network.Fallbacks.Any(f => f.Host.Length == 0 || f.Port is < 1 or > 65535))
                    throw Wrong(T("{0}/{1}: Ein Ersatzserver braucht host und port.", user.Name, network.Name));
                foreach (var rule in network.Rules)
                {
                    if (rule.Check() is { } error) throw Wrong($"{user.Name}/{network.Name}, {rule.Name}: {error}");
                    // Andere Befehle kennt nur ein Client, dafür gibt es Skripte.
                    if (rule.Target.Length == 0 && Network.RawLine(rule.Text) is null)
                        throw Wrong(T("{0}/{1}: Eine Regel braucht einen Empfänger oder beginnt mit /raw.", user.Name, network.Name));
                }
                if (network.AutoOp.Count > 0 && (network.OpService.Length == 0 || network.OpService.AsSpan().IndexOfAny(" ,#\r\n\0") >= 0
                        || network.OpText.AsSpan().IndexOfAny("\r\n\0") >= 0 || network.AutoOp.Any(a => a.AsSpan().IndexOfAny(" ,\r\n\0\a") >= 0)))
                    throw Wrong(T("{0}/{1}: autoOp, opService oder opText enthält unerlaubte Zeichen.", user.Name, network.Name));
            }
        }
    }

    /// <summary>Fingerabdrücke werden mit oder ohne Doppelpunkte und in jeder Schreibweise angenommen.</summary>
    public static string Fingerprint(string text) => text.Replace(":", "").Replace(" ", "").ToUpperInvariant();

    /// <summary>Namen stehen in der Anmeldung als "nutzer/netz:passwort", daher ohne diese Zeichen.</summary>
    private static void Unique(IEnumerable<string> names)
    {
        // Nutzer und Netze heißen auch die Ordner ihrer Daten, verglichen wird deshalb genau wie dort.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in names)
            if (name.Length is 0 or > 64 || name.EndsWith('.') || name.AsSpan().IndexOfAny("/\\:@ *?\"<>|") >= 0 || name.Any(char.IsControl) || !seen.Add(name.ToLowerInvariant()))
                throw Wrong(T("Der Name \"{0}\" geht nicht: leer, doppelt, länger als 64 Zeichen, mit Punkt am Ende oder mit / : @ Rückstrich * ? < > | oder Leerzeichen.", name));
    }

    private static InvalidDataException Wrong(string message) => new(message);
}
