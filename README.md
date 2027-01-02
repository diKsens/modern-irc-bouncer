# modern-irc-bouncer

[Deutsch](README.de.md)

A bouncer for [Modern IRC Client](https://github.com/diKsens/modern-irc-client) that also works with other IRC clients. It stays connected to your networks while your devices come and go.

**Early state**, not yet in daily use.

## What works

- Several users and networks, TLS, SASL or your own commands after connecting, automatic reconnect
- Several devices at once, each sees channels, topics, user lists and what the others write
- Login with password, client certificate, or both
- `server-time` for clients that ask for it
- Delivers what each device missed
- Archive with search and shared read state (with Modern IRC Client)
- DCC relay for files and chat when you are behind CGNAT (with Modern IRC Client)
- While no device is connected: away message, your nick is reclaimed, channel flood protection, and files from allowed nicks are accepted
- IRCv3 towards the network and your devices, including `draft/chathistory` and `draft/read-marker`
- Blocks an address for 10 minutes after 5 failed logins

## Set up

On a Linux server:

```sh
git clone --recurse-submodules https://github.com/diKsens/modern-irc-bouncer.git
cd modern-irc-bouncer
./setup.sh
```

`setup.sh` asks for what it needs, installs Docker if it is missing (after asking), gets a certificate from Let's Encrypt, creates the first user, starts the bouncer and shows the pairing code for your client. Let's Encrypt needs a host name pointing to the server and port 80 reachable from outside; if a web server already uses port 80, pass `--webroot <folder>`. To use your own certificate files instead: `./setup.sh --cert fullchain.pem --key privkey.pem`. `./setup.sh --help` lists all options. It never overwrites an existing setup.

### Update

```sh
./update.sh
```

It builds the new version while the old one keeps running, stops the bouncer briefly, backs up the data to `data/backups/` and starts the new version. If building or starting fails, it goes back to the previous version and its data; what arrived in between is kept in `data/before-restore-…`. The last five of these backups are kept, they contain passwords and keys. `./update.sh --rebuild` builds again without a new version, e.g. for .NET security updates.

Do not edit `compose.yml` itself, or an update may stop because of your change. Put your own settings in `compose.override.yml`, which Compose reads as well:

```yaml
services:
  bouncer:
    ports:
      - "113:113"
```

### By hand

```sh
mkdir data && cp bouncer.example.json data/bouncer.json
docker compose build
docker compose run --rm -it bouncer hash     # put the result into passwordHash
sudo chown -R 1654 data && sudo chmod 700 data
docker compose up -d
```

Without Docker (.NET 10): `dotnet run --project src -- data/bouncer.json`.

The bouncer needs a certificate your devices trust, e.g. from Let's Encrypt. After a renewal it reloads the files. Without a certificate it only listens on 127.0.0.1.

Network passwords are stored in plain text in `bouncer.json`, because the bouncer has to send them. Protect the file.

## Log in

Add one server entry per network in your client, pointing at the bouncer, with TLS. Server password: `user/network:password` (as with ZNC). SASL PLAIN with `user/network` as the account works too.

## Pair a device

`docker compose exec bouncer bouncer pair anna` prints a code that works once, for 10 minutes. In Modern IRC Client choose "Networks" > "Pair with a bouncer" and enter address, port and code. The client creates its certificate and adds one entry per network. No password is needed.

From a connected client: `/msg *bouncer pair` (new code), `devices` (list), `revoke <name>` (lock out a lost device).

## Users and certificates on the server

```
docker compose run --rm bouncer adduser /data/bouncer.json anna libera irc.libera.chat anna
docker compose run --rm bouncer cert /data/bouncer.json anna
```

`adduser` creates the user (or adds another network) and asks for a password, which may stay empty. It rewrites `bouncer.json`; the old file with its comments is kept as `bouncer.json.bak`. A running bouncer picks up the change within a few seconds.

Without a network, `adduser /data/bouncer.json anna` only creates the user. Pair the client (`pair /data/bouncer.json anna` gives the code) or log in as `anna`, then add the first network under “Manage bouncer” or with `/msg *bouncer addnetwork`. With a password instead of pairing, use SASL with the account `anna`.

`cert` creates `data/client-certs/anna.pem` with certificate and key and registers it right away. Copy the file to your computer and import it in Modern IRC Client in the connection dialog with “Import certificate”, with `anna/libera` as account and SASL on. Then delete the file on the server. Register an existing certificate with `trust /data/bouncer.json anna <fingerprint>`; revoke any of them with `/msg *bouncer revoke <name>`.

## Command line administration

Inside the container the command line is called `bouncer`, no configuration path needed:

```sh
docker compose exec bouncer bouncer status    # networks, connected devices, last errors
docker compose exec bouncer bouncer help      # all commands
```

| Area | Commands |
|---|---|
| Overview | `status` |
| Users | `users`, `adduser`, `deluser`, `passwd`, `pair`, `devices`, `revoke`, `cert`, `trust`, `admin <user> on\|off` |
| Networks | `networks`, `addnetwork`, `delnetwork`, `connect`, `disconnect`, `reconnect` |
| Scripts | `scripts <user>/<network> [list\|start <file>\|stop <file>\|reload]` |
| Maintenance | `check`, `backup`, `restore`, `hash`, `fingerprint`, `version` |

- `status`, `reconnect` and the script commands ask the running bouncer (socket `data/control.sock`). Everything else changes the files and also works while it is stopped.
- `disconnect` keeps a network disconnected, across restarts too, until `connect`.
- `deluser` deletes no messages: archive, scripts and settings move to `data/removed/`. Remembered channels and their keys are forgotten.
- `backup` writes to `data/backups/`. It contains the bouncer's own files only (configuration, users, scripts, settings, devices, and the certificate if it lies in `data/`), including passwords and keys. Restore only while the bouncer is stopped: `docker compose stop bouncer`, then `docker compose run --rm bouncer restore /data/backups/<file>`, then `docker compose up -d`. The previous state stays in `data/before-restore-…`.
- `--json` prints the answer for your own scripts.
- Without Docker: `modern-irc-bouncer status data/bouncer.json`, or set `MODERNIRC_CONFIG`.

## Admin and other users

The admin manages the bouncer. The first user created with `adduser` is one, more are made on the server:

```sh
docker compose exec bouncer bouncer admin <user> on
```

| | Admin | Other users |
|---|---|---|
| Networks | adds new ones and sets servers and fallback servers | choose from the admins' networks, with their own nick, password and channels |
| Scripts | uploads, edits and deletes them | start and stop them, each for themselves |

Every network an admin has set up can be chosen, including ones on the admin's own network. When the admin changes its server address, that also applies to everyone who chose the network, and their saved passwords are deleted. If the admin removes or renames a network, the others keep theirs.

**When updating:** whoever could manage scripts before is an admin. If nobody could, set the admin once with the command above. Existing networks and scripts keep running.

## Client certificate by hand

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=my-laptop -keyout client.key -out client.pem
openssl x509 -in client.pem -noout -fingerprint -sha256
```

Put the fingerprint into `certificates` of your user. Then `user/network` without a password is enough (server password or SASL EXTERNAL). Remove `passwordHash` to allow certificates only.

## Archive

Messages are stored per network in SQLite under `data/users/<user>/<network>/`. Whoever runs the server can read them. CTCP (including encrypted messages) and messages to or from services such as NickServ are not stored. With the same password on several devices, name each one so the bouncer knows what it missed: `user/network@phone:password`. Paired devices are told apart by their certificate.

`/msg *modernirc status`, `keep 90` (days, `0` forever), `exclude #channel`, `include #channel`, `off`, `on`. Excluded messages are kept for 2 days, only to deliver them to your devices.

## Services and operator status

The bouncer logs in by itself: with SASL (`account`, `accountPassword`) or, where a network has no SASL, with the same rules as in the client, listed under `rules`. With `autoOp` it asks for operator status in the listed channels, even without a connected device, and again if someone removes it (at most three times in ten minutes).

| Service | `opService` | `opText` |
| --- | --- | --- |
| ChanServ (default) | `ChanServ` | `OP $chan` |
| Q (QuakeNet) | `Q@CServe.quakenet.org` | `OP $chan` |
| X (Undernet) | `X@channels.undernet.org` | `OP $chan $me` |

The service has to grant you that right for the channel. `accountPassword` is stored in plain text in `bouncer.json`, so only the bouncer should be able to read the file. In Modern IRC Client, leave “After connecting” empty for the bouncer entry, otherwise every device logs in as well.

## Managing without a restart

The bouncer picks up changes to `bouncer.json`, including those made by `adduser`, within a few seconds. Only the affected networks reconnect. `listen`, `dcc`, `ident` and `previews` apply after a restart; a broken file changes nothing.

Modern IRC Client can also manage networks, channels, auto-op, away, fallback servers (`fallbacks`), devices and scripts. Each user only sees their own networks, and the bouncer never hands out passwords. When the server address changes they have to be entered again. Doing this rewrites `bouncer.json` (without comments, the previous version is kept as `.bak`). Only the [admin](#admin-and-other-users) adds new networks and sets servers.

The same works from any IRC client with `/msg *bouncer`, much like ZNC. The commands apply to the network you are connected to.

| Command | Effect |
|---|---|
| `help`, `networks`, `status` | All commands, all networks, state of this one |
| `available`, `addnetwork <name> [nick]` | Show the available networks and add one of them |
| `addnetwork <name> <host> [[+]port] [nick]` | New network, admin only; `+` means TLS, without a port 6697 with TLS |
| `delnetwork <name>`, `rename <name>` | Remove or rename |
| `setserver`, `addserver`, `delserver` | Server and fallback servers, same port syntax, admin only |
| `join #channel [key]`, `part #channel`, `reconnect` | Channels and connection |
| `autoop add\|remove #channel` | Get operator status |
| `unset password\|serverpassword\|account\|realname` | Delete a saved value |
| `away <text>\|off\|default` | Away while no device is connected |
| `set nick\|realname\|account\|password\|serverpassword\|opservice\|optext\|keepnick <value>` | Settings of this network |

What you type, including a password, may stay in your client's window and logs. The window in Modern IRC Client avoids that.

## Ident

Without ident a network shows the user name with a tilde (`~anna`). With `"ident": { "port": 113 }` in `bouncer.json`, the port mapping `113:113` in `compose.override.yml` and TCP port 113 open in the firewall, the bouncer answers the network's query. It names the user only for its own connections and only to the server at the other end; everyone else gets no answer. Outside Docker, port 113 needs the right to open low ports.

## Scripts

Scripts in `data/scripts/<user>/<network>/` (lower-case names) run inside the bouncer, even when all your devices are off. They use the same languages and the same `irc` object as [Modern IRC Client](https://github.com/diKsens/modern-irc-client/blob/main/docs/en/SCRIPTING.md): `.py`, `.js` and `.mrc`.

| Type in your client | Effect |
| --- | --- |
| `/msg *bouncer scripts` | Loaded scripts and errors |
| `/msg *bouncer scripts reload` | Reload after changes |
| `/msg *bouncer scripts start\|stop file` | Start or stop one script, remembered across restarts |
| `/msg *bouncer run #channel command text` | Run a command a script has added |

Scripts do not react to what your own devices write and do not answer CTCP. Put each script in one place only, the bouncer or the client, or both will answer. **Scripts run with the bouncer's rights**: Python can read files and start programs there. Only add scripts you trust.

### Managing scripts from the client

Modern IRC Client lists the scripts under “Manage bouncer”, tab “Scripts”. Everyone can start, stop and reload them there for themselves. Only the [admin](#admin-and-other-users) can upload, edit and delete them, because scripts run with the bouncer's rights: whoever can upload one can read `bouncer.json`, every user's messages and anything else the bouncer can.

Uploaded scripts live in `data/shared-scripts/` and are offered to all users. They stay stopped until started.

You can also copy files in yourself: into `data/shared-scripts/` for everyone, into `data/scripts/<user>/<network>/` for one network only (these run right away). So that the client can change them, the folders must belong to the container user (`sudo chown -R 1654 data`).

## DCC relay

Set `dcc.address` in `bouncer.json` to the server's public IP and open the ports. Modern IRC Client then sends and receives through the bouncer on its own: your device connects to the bouncer with a one-time key over TLS, the other side connects with ordinary DCC (unencrypted) and only sees the bouncer's address. Nothing is stored. The bouncer never connects to private addresses, and runs at most 4 transfers per user.

## Files while you are away

`/msg *bouncer accept add <nick>` (or `nick!user@host`, `account:name`) lets the bouncer accept files from that sender while no device is connected. It needs `dcc.address`. Modern IRC Client offers them to you on the next connect; they are deleted once received, or after 14 days. A plain nick can be taken by someone else, so prefer a mask or account.

## Link previews

With TLS configured, Modern IRC Client loads link previews through the bouncer, so websites see the server's address instead of yours. Encryption stays between your device and the website. Only ports 80 and 443 and public addresses are reachable. Set `"previews": false` in `bouncer.json` to turn it off.

## Settings sync

With TLS configured, Modern IRC Client can sync themes, chat folders, bookmarks, shortcuts and the preview whitelist through the bouncer (off by default, switch it on in the client). A change wins if it was made on top of the current version, otherwise the bouncer's copy wins and the client backs up its own first. Deleting a theme is not synced.

## License

GPL-3.0. The connection code comes from the client, included as a submodule in `client/`.
