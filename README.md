# modern-irc-bouncer

[Deutsch](README.de.md)

A bouncer for [Modern IRC Client](https://github.com/diKsens/modern-irc-client) that also works with other IRC clients. It stays connected to your networks while your devices come and go.

**Early state.** It connects and lets you log in. It does **not yet** keep messages you missed. Archive with search, shared read state and a DCC relay are next.

## What works

- Several users and networks, TLS, SASL or your own commands after connecting, automatic reconnect
- Several devices at once, each sees channels, topics, user lists and what the others write
- Login with password, client certificate, or both
- `server-time` for clients that ask for it
- Blocks an address for 10 minutes after 5 failed logins

## Set up

```sh
git clone --recurse-submodules <this repository>
cd modern-irc-bouncer
mkdir data && cp bouncer.example.json data/bouncer.json
docker compose build
docker compose run --rm -it bouncer hash     # paste the result into passwordHash
sudo chown -R 1654 data && sudo chmod 700 data
docker compose up -d
```

Without Docker (.NET 10): `dotnet run --project src -- data/bouncer.json`.

The bouncer needs a certificate your devices trust, for example from Let's Encrypt. It reloads the files when they are renewed. Without a certificate it only listens on 127.0.0.1.

Upstream passwords are stored in `bouncer.json` as plain text, because the bouncer has to send them. Protect the file.

## Log in

Add one server entry per network in your client, pointing at the bouncer, with TLS. Server password: `user/network:password` (as with ZNC). SASL PLAIN with `user/network` as the account works too.

## Pair a device

`docker compose exec bouncer dotnet /app/modern-irc-bouncer.dll pair /data/bouncer.json anna` prints a code that works once, for 10 minutes. In Modern IRC Client choose "Networks" > "Pair with a bouncer" and enter address, port and code. The client creates its certificate and adds one entry per network. No password is needed.

From a connected client: `/msg *bouncer pair` (new code), `devices` (list), `revoke <name>` (lock out a lost device).

## Client certificate by hand

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=my-laptop -keyout client.key -out client.pem
openssl x509 -in client.pem -noout -fingerprint -sha256
```

Put the fingerprint into `certificates` of your user. Then `user/network` without a password is enough (server password or SASL EXTERNAL). Remove `passwordHash` to allow certificates only.

## License

GPL-3.0. The connection code comes from the client, included as a submodule in `client/`.
