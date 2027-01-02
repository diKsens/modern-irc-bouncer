using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>
/// Ein Nutzer ohne Netz kann sich anmelden, um sein erstes anzulegen, im Fenster des Clients oder per *bouncer.
/// Mehr geht in dieser Verbindung nicht. Sobald es ein Netz gibt, wird sie getrennt und landet beim nächsten Verbinden dort.
/// </summary>
public sealed partial class ClientConnection
{
    private bool _setup;

    public bool IsSetup => _setup;

    private void Welcome(string nick)
    {
        Send($":{Network.ServerName} 001 {nick} :{T("Willkommen beim Bouncer")}");
        Send($":{Network.ServerName} 376 {nick} :End of /MOTD command.");
        Notice(nick, server.IsAdmin(_account)
            ? T("Noch kein Netz eingerichtet. Lege eines unter „Bouncer verwalten“ an oder mit /msg *bouncer addnetwork <name> <host> [[+]port] [nick].")
            : T("Noch kein Netz eingerichtet. Wähle eines unter „Bouncer verwalten“ oder mit /msg *bouncer available und addnetwork <name>."));
    }

    private void OnSetupLine(IrcMessage m)
    {
        var nick = _nick.Length > 0 ? _nick : _account;
        if (m.Command == "PRIVMSG" && m[0].Equals(Bouncer.Network.Module, StringComparison.OrdinalIgnoreCase))
        {
            if (m[1].StartsWith("ADMIN ", StringComparison.Ordinal)) server.Admin(this, null, nick, m[1]);
            else if (m[1].Split(' ') is ["HELLO", var level])
            {
                if (level == "2") Module("ADMIN ON 1");
                Module("HELLO 1");
                UsesModule = true;
            }
        }
        else if (m.Command == "PRIVMSG" && m[0].Equals(Commands.Target, StringComparison.OrdinalIgnoreCase))
        {
            foreach (var answer in server.Manage(this, null, nick, m[1]) ?? Commands.RunWithoutNetwork(server, _account, fingerprint, m[1]))
                Send($":{Commands.Target}!bouncer@{Network.ServerName} NOTICE {nick} :{answer}");
        }
        else if (m.Command == "CAP") OnCapability(m, nick);
        else if (m.Command is "PRIVMSG" or "NOTICE" or "JOIN") Notice(nick, T("Noch kein Netz eingerichtet, nichts gesendet."));

        void Module(string text) => Send($":{Bouncer.Network.Module}!modernirc@{Network.ServerName} PRIVMSG {nick} :{text}");
    }
}
