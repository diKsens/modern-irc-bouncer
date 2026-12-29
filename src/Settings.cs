using System.Text.Json;
using System.Text.Json.Nodes;

namespace IrcClient.Bouncer;

/// <summary>Was die Verwaltung an einem Netz im laufenden Betrieb liest und ändert.</summary>
public sealed partial class Network
{
    public void Update(NetworkConfig next)
    {
        lock (_gate)
        {
            var old = _config;
            if (JsonSerializer.Serialize(old) == JsonSerializer.Serialize(next)) return;
            static string Connection(NetworkConfig c) => JsonSerializer.Serialize(new { c.Host, c.Port, c.Tls, c.Fallbacks, c.ServerPassword, c.Account, c.AccountPassword, c.RealName });
            _config = next;
            if (next.Enabled != old.Enabled)
            {
                if (!next.Enabled) Notice(T("{0} wurde auf dem Server getrennt.", next.Name));
                Reconnect();
            }

            foreach (var channel in next.Channels.Except(old.Channels)) Join(channel, "");
            foreach (var channel in old.Channels.Except(next.Channels)) Part(channel);
            if (next.Nick != old.Nick)
            {
                _desiredNick = next.Nick;
                if (_registered) Post($"NICK {next.Nick}");
            }
            if (next.Away != old.Away && _autoAway)
            {
                _autoAway = false;
                _awayReplies++;
                Post("AWAY");
            }
            UpdateAway();

            if (Connection(old) != Connection(next)) Reconnect();
            else
                foreach (var room in _rooms.Values.ToList()) RequestOp(room.Name);
        }
    }

    public void Join(string channel, string key)
    {
        lock (_gate)
        {
            if (key.Length > 0) _keys[_features.Fold(channel)] = key;
            Remember(channel, join: true);
            if (_registered) Post(key.Length > 0 ? $"JOIN {channel} {key}" : $"JOIN {channel}");
        }
    }

    public void Part(string channel)
    {
        lock (_gate)
        {
            Remember(channel, join: false);
            if (_registered) Post($"PART {channel}");
        }
    }

    /// <summary>Der Stand für "status" auf der Kommandozeile.</summary>
    public JsonObject State()
    {
        lock (_gate)
            return new()
            {
                ["name"] = _config.Name, ["enabled"] = _config.Enabled, ["online"] = _registered, ["nick"] = Nick,
                ["server"] = _registered ? $"{_server.Host}:{_server.Port}" : $"{_config.Host}:{_config.Port}",
                ["channels"] = _rooms.Count, ["devices"] = _clients.Count(c => !c.IsScript),
                ["lastError"] = LastError is { } error ? error.Text : null,
                ["lastErrorTime"] = LastError is { } when ? when.Time.ToString("O") : null,
            };
    }

    /// <summary>Der Stand für das Fenster im Client. Ohne Passwörter und Schlüssel.</summary>
    public JsonObject Describe()
    {
        lock (_gate)
        {
            var channels = _wanted.Keys.Concat(_rooms.Values.Select(r => r.Name)).DistinctBy(_features.Fold).Order(StringComparer.OrdinalIgnoreCase);
            return new()
            {
                ["name"] = _config.Name, ["enabled"] = _config.Enabled, ["host"] = _config.Host, ["port"] = _config.Port, ["tls"] = _config.Tls,
                ["fallbacks"] = new JsonArray([.. _config.Fallbacks.Select(f => (JsonNode)new JsonObject { ["host"] = f.Host, ["port"] = f.Port, ["tls"] = f.Tls })]),
                ["nick"] = Nick, ["realName"] = _config.RealName, ["account"] = _config.Account,
                ["hasAccountPassword"] = _config.AccountPassword.Length > 0, ["hasServerPassword"] = _config.ServerPassword.Length > 0,
                ["channels"] = new JsonArray([.. channels.Select(c => (JsonNode)new JsonObject
                {
                    ["name"] = c, ["joined"] = Find(c) is not null,
                    ["hasKey"] = _wanted.Any(w => _features.Same(w.Key, c) && w.Value.Length > 0),
                })]),
                ["autoOp"] = new JsonArray([.. _config.AutoOp.Select(c => (JsonNode)JsonValue.Create(c))]),
                ["opService"] = _config.OpService, ["opText"] = _config.OpText, ["away"] = _config.Away, ["keepNick"] = _config.KeepNick,
                ["commands"] = _config.Perform.Count + _config.Rules.Count, ["online"] = _registered, ["server"] = _server.Host.Length > 0 ? $"{_server.Host}:{_server.Port}" : "",
                ["accept"] = new JsonArray([.. Inbox.Allowed().Select(a => (JsonNode)JsonValue.Create(a))]),
                ["scripts"] = new JsonArray([.. (Scripts?.Status ?? []).Select(s => (JsonNode)JsonValue.Create(s))]),
                ["files"] = new JsonArray([.. Inbox.Files().Select(f => (JsonNode)new JsonObject
                    { ["name"] = f.Name, ["sender"] = f.Sender, ["size"] = f.Size, ["received"] = f.Received.ToString("O") })]),
            };
        }
    }
}
