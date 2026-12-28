using IrcClient.Core;

namespace IrcClient.Bouncer;

/// <summary>Eigene Nachrichten, die das Netz mit echo-message zurückschickt, und zurückgezogene Nachrichten.</summary>
public sealed partial class Network
{
    private const int MaxExpected = 200;

    private sealed record Expected(ClientConnection Client, string Target, string Command, string Text);

    private readonly List<Expected> _expected = [];

    private void Expect(ClientConnection client, string target, IrcMessage m)
    {
        _expected.Add(new(client, target, m.Command, m.Command == "TAGMSG" ? "" : m[1]));
        if (_expected.Count > MaxExpected) _expected.RemoveAt(0);
    }

    /// <summary>
    /// Ordnet das Echo dem Gerät zu, speichert es und gibt es weiter. Echos auf Zeilen des Bouncers selbst, etwa die Anmeldung
    /// bei Diensten samt Passwort, erwartet niemand, sie fallen weg. Läuft unter <see cref="_gate"/>.
    /// </summary>
    private void OnEcho(IrcMessage m, string line)
    {
        var target = m[0];
        var text = m.Command == "TAGMSG" ? "" : m[1];
        bool Fits(Expected e) => e.Command == m.Command && _features.Same(e.Target, target);
        var index = _expected.FindIndex(e => Fits(e) && e.Text == text);
        // Manche Netze kürzen oder filtern den Text. Bei Diensten wird nicht geraten.
        if (index < 0 && !IsSecretPartner(target)) index = _expected.FindIndex(Fits);
        if (index < 0) return;
        var from = _expected[index].Client;
        _expected.RemoveAt(index);

        var (tags, body) = SplitTags(line);
        var stored = m.Command == "TAGMSG" ? "" : Store(target, Nick, m.Command, text, time: m.Time?.ToUnixTimeMilliseconds(), msgid: TagValue(tags, "msgid"));
        if (stored.Length > 0 && !tags.Contains("msgid=")) tags = $"{tags};msgid={stored}";
        if (m.Command == "TAGMSG") NoteReaction(target, Nick, tags);
        Deliver(m, body, tags, from.Has("echo-message") ? null : from);
    }

    /// <summary>"REDACT ziel msgid": Was zurückgezogen wurde, soll auch nicht im Archiv bleiben.</summary>
    private void Retract(IrcMessage m)
    {
        var target = _features.IsChannel(m[0]) || IsMe(m.Nick) ? m[0] : m.Nick ?? m[0];
        Try(archive => archive.Remove(target, m[1]));
    }

    private void OfferRedaction(ClientConnection client)
    {
        if (client.TakesNewCaps && !client.IsScript && !client.Has(Caps.Redaction)) client.Send($":{ServerName} CAP {Nick} NEW :{Caps.Redaction}");
    }
}
