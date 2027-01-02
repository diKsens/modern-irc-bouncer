# modern-irc-bouncer

[English](README.md)

Ein Bouncer für [Modern IRC Client](https://github.com/diKsens/modern-irc-client), der auch mit anderen IRC-Clients geht. Er bleibt mit deinen Netzen verbunden, während deine Geräte kommen und gehen.

**Früher Stand**, noch nicht im Alltag erprobt.

## Was geht

- Mehrere Nutzer und Netze, TLS, SASL oder eigene Befehle nach dem Verbinden, automatisches Wiederverbinden
- Mehrere Geräte gleichzeitig, jedes sieht Channels, Topics, Nutzerlisten und was die anderen schreiben
- Anmeldung mit Passwort, Client-Zertifikat oder beidem
- `server-time` für Clients, die es anfordern
- Liefert jedem Gerät nach, was es verpasst hat
- Archiv mit Suche und gemeinsamer Lesestand (mit Modern IRC Client)
- DCC-Relais für Dateien und Chat hinter CGNAT (mit Modern IRC Client)
- Solange kein Gerät da ist: abwesend melden, Nick zurückholen, Channel vor Fluten schützen und Dateien von erlaubten Nicks annehmen
- IRCv3 zum Netz und zu den Geräten, auch `draft/chathistory` und `draft/read-marker`
- Nach 5 falschen Anmeldungen ist eine Adresse 10 Minuten gesperrt

## Einrichten

Auf einem Linux-Server:

```sh
git clone --recurse-submodules https://github.com/diKsens/modern-irc-bouncer.git
cd modern-irc-bouncer
./setup.sh
```

`setup.sh` fragt, was es braucht, installiert Docker, falls es fehlt (nach Rückfrage), holt ein Zertifikat von Let's Encrypt, legt den ersten Nutzer an, startet den Bouncer und zeigt den Kopplungscode für deinen Client. Für Let's Encrypt muss ein Name auf den Server zeigen und Port 80 von außen erreichbar sein; läuft dort schon ein Webserver, gib `--webroot <ordner>` an. Mit eigenen Zertifikatsdateien: `./setup.sh --cert fullchain.pem --key privkey.pem`. Alle Optionen: `./setup.sh --help`. Eine vorhandene Einrichtung überschreibt es nie.

### Aktualisieren

```sh
./update.sh
```

Es baut die neue Version, während die alte weiterläuft, hält den Bouncer kurz an, sichert die Daten nach `data/backups/` und startet die neue. Scheitert das Bauen oder der Start, geht es zurück zur vorigen Version samt ihren Daten; was dazwischen ankam, liegt in `data/before-restore-…`. Die letzten fünf dieser Sicherungen bleiben, darin stehen Passwörter und Schlüssel. `./update.sh --rebuild` baut auch ohne neue Version neu, z. B. für Sicherheitsupdates von .NET.

Ändere nicht `compose.yml` selbst, sonst kann ein Update daran hängen bleiben. Eigene Einstellungen gehören in `compose.override.yml`, die Compose mitliest:

```yaml
services:
  bouncer:
    ports:
      - "113:113"
```

### Von Hand

```sh
mkdir data && cp bouncer.example.json data/bouncer.json
docker compose build
docker compose run --rm -it bouncer hash     # Ergebnis bei passwordHash eintragen
sudo chown -R 1654 data && sudo chmod 700 data
docker compose up -d
```

Ohne Docker (.NET 10): `dotnet run --project src -- data/bouncer.json`.

Der Bouncer braucht ein Zertifikat, dem deine Geräte vertrauen, z. B. von Let's Encrypt. Nach einer Verlängerung lädt er die Dateien neu. Ohne Zertifikat lauscht er nur auf 127.0.0.1.

Die Passwörter für die Netze stehen im Klartext in `bouncer.json`, weil der Bouncer sie senden muss. Schütze die Datei.

## Anmelden

Im Client pro Netz einen Servereintrag mit der Adresse des Bouncers und TLS anlegen. Serverpasswort: `nutzer/netz:passwort` (wie bei ZNC). SASL PLAIN mit `nutzer/netz` als Konto geht auch.

## Gerät koppeln

`docker compose exec bouncer bouncer pair anna` gibt einen Code aus, der einmal und 10 Minuten lang gilt. Im Modern IRC Client unter „Netze“ > „Mit Bouncer koppeln“ Adresse, Port und Code eingeben. Der Client erzeugt sein Zertifikat und legt pro Netz einen Eintrag an. Ein Passwort braucht es nicht.

Aus einem verbundenen Client: `/msg *bouncer pair` (neuer Code), `devices` (Liste), `revoke <name>` (verlorenes Gerät sperren).

## Nutzer und Zertifikate auf dem Server

```
docker compose run --rm bouncer adduser /data/bouncer.json anna libera irc.libera.chat anna
docker compose run --rm bouncer cert /data/bouncer.json anna
```

`adduser` legt den Nutzer an (oder gibt ihm ein weiteres Netz) und fragt nach einem Passwort, das leer bleiben darf. `bouncer.json` wird dabei neu geschrieben, die alte Datei mit ihren Kommentaren bleibt als `bouncer.json.bak`. Der laufende Bouncer übernimmt die Änderung nach wenigen Sekunden.

Ohne Netz legt `adduser /data/bouncer.json anna` nur den Nutzer an. Kopple den Client (den Code gibt `pair /data/bouncer.json anna`) oder melde dich als `anna` an und lege das erste Netz unter „Bouncer verwalten“ oder mit `/msg *bouncer addnetwork` an. Mit Passwort statt Koppeln: SASL mit dem Benutzerkonto `anna`.

`cert` erzeugt `data/client-certs/anna.pem` mit Zertifikat und Schlüssel und hinterlegt es sofort. Kopiere die Datei auf deinen Rechner und importiere sie in Modern IRC Client im Verbindungsdialog mit „Zertifikat importieren“, dazu als Benutzerkonto `anna/libera` und SASL an. Lösche die Datei danach auf dem Server. Ein vorhandenes Zertifikat trägst du mit `trust /data/bouncer.json anna <Fingerabdruck>` ein, gesperrt wird jedes mit `/msg *bouncer revoke <name>`.

## Verwalten auf der Kommandozeile

Im Container heißt die Kommandozeile `bouncer`, die Konfiguration muss man dort nicht angeben:

```sh
docker compose exec bouncer bouncer status    # Netze, verbundene Geräte, letzte Fehler
docker compose exec bouncer bouncer help      # alle Befehle
```

| Bereich | Befehle |
|---|---|
| Überblick | `status` |
| Nutzer | `users`, `adduser`, `deluser`, `passwd`, `pair`, `devices`, `revoke`, `cert`, `trust`, `admin <nutzer> on\|off` |
| Netze | `networks`, `addnetwork`, `delnetwork`, `connect`, `disconnect`, `reconnect` |
| Skripte | `scripts <nutzer>/<netz> [list\|start <datei>\|stop <datei>\|reload]` |
| Wartung | `check`, `backup`, `restore`, `hash`, `fingerprint`, `version` |

- `status`, `reconnect` und die Skriptbefehle fragen den laufenden Bouncer (Socket `data/control.sock`). Alles andere ändert die Dateien, das geht auch, wenn er steht.
- `disconnect` hält ein Netz getrennt, auch über Neustarts, bis `connect` kommt.
- `deluser` löscht keine Nachrichten: Archiv, Skripte und Einstellungen wandern nach `data/removed/`.
- `backup` schreibt nach `data/backups/`. Darin stehen Passwörter und Schlüssel. Zurückspielen nur bei angehaltenem Bouncer: `docker compose stop bouncer`, dann `docker compose run --rm bouncer restore /data/backups/<datei>`, dann `docker compose up -d`. Der bisherige Stand bleibt unter `data/before-restore-…`.
- `--json` gibt die Antwort für eigene Skripte aus.
- Die Ausgabe ist englisch. Für Deutsch in `compose.override.yml` beim Dienst `environment: { LANG: de_DE.UTF-8 }` eintragen.
- Ohne Docker: `modern-irc-bouncer status data/bouncer.json`, oder die Variable `MODERNIRC_CONFIG` setzen.

## Admin und andere Nutzer

Der Admin ist, wer den Bouncer verwaltet. Der erste mit `adduser` angelegte Nutzer ist es, weitere macht man auf dem Server dazu:

```sh
docker compose exec bouncer bouncer admin <nutzer> on
```

| | Admin | Andere Nutzer |
|---|---|---|
| Netze | legt neue an, legt Server und Ersatzserver fest | wählen aus den Netzen der Admins, mit eigenem Nick, Passwort und Channels |
| Skripte | lädt sie hoch, bearbeitet und löscht sie | starten und halten sie an, jeder für sich |

Zur Auswahl stehen alle Netze, die ein Admin eingerichtet hat, auch solche in seinem eigenen Netzwerk. Ändert er dort die Serveradresse, gilt das auch für alle, die das Netz gewählt haben; ihre gespeicherten Passwörter werden dabei gelöscht. Entfernt oder benennt er ein Netz um, behalten die anderen ihres.

**Beim Aktualisieren:** Wer vorher Skripte verwalten durfte, ist Admin. War das niemand, setze den Admin einmal mit dem Befehl oben. Vorhandene Netze und Skripte laufen unverändert weiter.

## Client-Zertifikat von Hand

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=mein-laptop -keyout client.key -out client.pem
openssl x509 -in client.pem -noout -fingerprint -sha256
```

Den Fingerabdruck beim Nutzer unter `certificates` eintragen. Dann reicht `nutzer/netz` ohne Passwort (Serverpasswort oder SASL EXTERNAL). Ohne `passwordHash` geht nur noch das Zertifikat.

## Archiv

Nachrichten liegen je Netz in SQLite unter `data/users/<nutzer>/<netz>/`. Wer den Server verwaltet, kann sie lesen. CTCP (auch verschlüsselte Nachrichten) und Nachrichten an oder von Diensten wie NickServ werden nicht gespeichert. Nutzen mehrere Geräte dasselbe Passwort, gib jedem einen Namen, damit der Bouncer weiß, was es verpasst hat: `nutzer/netz@handy:passwort`. Gekoppelte Geräte erkennt er am Zertifikat.

`/msg *modernirc status`, `keep 90` (Tage, `0` alles), `exclude #channel`, `include #channel`, `off`, `on`. Ausgenommene Nachrichten bleiben 2 Tage, nur um sie deinen Geräten nachzuliefern.

## Dienste und Operator

Der Bouncer meldet sich selbst an: per SASL (`account`, `accountPassword`) oder, wo das Netz kein SASL kann, mit denselben Regeln wie im Client unter `rules`. Mit `autoOp` lässt er sich in den genannten Channels Operator geben, auch ohne verbundenes Gerät und erneut, wenn ihm jemand den Rang nimmt (höchstens dreimal in zehn Minuten).

| Dienst | `opService` | `opText` |
| --- | --- | --- |
| ChanServ (Voreinstellung) | `ChanServ` | `OP $chan` |
| Q (QuakeNet) | `Q@CServe.quakenet.org` | `OP $chan` |
| X (Undernet) | `X@channels.undernet.org` | `OP $chan $me` |

Du brauchst dafür beim Dienst die Berechtigung für den Channel. `accountPassword` steht im Klartext in `bouncer.json`, die Datei sollte nur der Bouncer lesen können. Leere in Modern IRC Client beim Bouncer-Eintrag „Nach dem Verbinden“, sonst meldet sich auch jedes Gerät an.

## Verwalten ohne Neustart

Änderungen an `bouncer.json`, auch durch `adduser`, übernimmt der Bouncer nach wenigen Sekunden. Nur betroffene Netze verbinden neu. `listen`, `dcc`, `ident` und `previews` gelten erst nach einem Neustart, eine fehlerhafte Datei ändert nichts.

Modern IRC Client kann Netze, Channels, Auto-OP, Away, Ersatzserver (`fallbacks`), Geräte und Skripte auch aus dem Client verwalten. Jeder Nutzer sieht nur seine eigenen Netze, Passwörter gibt der Bouncer nie heraus. Ändert sich die Serveradresse, müssen sie neu eingegeben werden. Dabei schreibt der Bouncer `bouncer.json` neu (ohne Kommentare, die vorige Fassung bleibt als `.bak`). Neue Netze und Server legt nur der [Admin](#admin-und-andere-nutzer) fest.

Dasselbe geht aus jedem IRC-Client mit `/msg *bouncer`, ähnlich wie bei ZNC. Die Befehle gelten für das Netz, mit dem du gerade verbunden bist.

| Befehl | Wirkung |
|---|---|
| `help`, `networks`, `status` | Alle Befehle, alle Netze, Stand dieses Netzes |
| `available`, `addnetwork <name> [nick]` | Netze zur Auswahl zeigen und eines davon anlegen |
| `addnetwork <name> <host> [[+]port] [nick]` | Neues Netz, nur Admin; `+` steht für TLS, ohne Port 6697 mit TLS |
| `delnetwork <name>`, `rename <name>` | Entfernen oder umbenennen |
| `setserver`, `addserver`, `delserver` | Server und Ersatzserver, Port wie oben, nur Admin |
| `join #channel [schlüssel]`, `part #channel`, `reconnect` | Channels und Verbindung |
| `autoop add\|remove #channel` | Operator holen lassen |
| `unset password\|serverpassword\|account\|realname` | Gespeichertes löschen |
| `away <text>\|off\|default` | Abwesenheit, solange kein Gerät da ist |
| `set nick\|realname\|account\|password\|serverpassword\|opservice\|optext\|keepnick <wert>` | Einstellungen dieses Netzes |

Was du tippst, auch ein Passwort, kann im Fenster und in den Logs deines Clients stehen bleiben. Beim Fenster in Modern IRC Client passiert das nicht.

## Ident

Ohne Ident zeigt ein Netz den Nutzernamen mit Tilde (`~anna`). Mit `"ident": { "port": 113 }` in `bouncer.json`, der Portfreigabe `113:113` in `compose.override.yml` und offenem TCP-Port 113 in der Firewall beantwortet der Bouncer die Rückfrage des Netzes. Er nennt den Namen nur für seine eigenen Verbindungen und nur dem Server am anderen Ende, allen anderen antwortet er nicht. Außerhalb von Docker braucht Port 113 das Recht, niedrige Ports zu öffnen.

## Skripte

Skripte in `data/scripts/<nutzer>/<netz>/` (Namen klein geschrieben) laufen im Bouncer, auch wenn alle Geräte aus sind. Es sind dieselben Sprachen und dasselbe `irc`-Objekt wie in [Modern IRC Client](https://github.com/diKsens/modern-irc-client/blob/main/docs/SKRIPTE.md): `.py`, `.js` und `.mrc`.

| Eingabe im Client | Wirkung |
| --- | --- |
| `/msg *bouncer scripts` | Geladene Skripte und Fehler |
| `/msg *bouncer scripts reload` | Nach Änderungen neu laden |
| `/msg *bouncer scripts start\|stop datei` | Ein Skript starten oder anhalten, bleibt auch nach einem Neustart |
| `/msg *bouncer run #channel befehl text` | Einen Befehl aufrufen, den ein Skript angelegt hat |

Die Skripte reagieren nicht auf das, was deine eigenen Geräte schreiben, und beantworten kein CTCP. Lege jedes Skript nur an eine Stelle, in den Bouncer oder in den Client, sonst antworten beide. **Skripte laufen mit den Rechten des Bouncers**, Python kann dort Dateien lesen und Programme starten. Lege nur Skripte ab, denen du vertraust.

### Skripte vom Client aus verwalten

Modern IRC Client zeigt die Skripte unter „Bouncer verwalten“, Reiter „Skripte“. Jeder kann sie dort für sich starten, anhalten und neu laden. Hochladen, Bearbeiten und Löschen kann nur der [Admin](#admin-und-andere-nutzer), denn Skripte laufen mit den Rechten des Bouncers: Wer eines hochladen kann, kann `bouncer.json`, die Nachrichten aller Nutzer und alles lesen, was der Bouncer lesen kann.

Hochgeladene Skripte liegen in `data/shared-scripts/` und stehen allen Nutzern zur Wahl. Sie bleiben angehalten, bis man sie startet.

Du kannst Dateien auch selbst ablegen: in `data/shared-scripts/` für alle, in `data/scripts/<nutzer>/<netz>/` nur für ein Netz (diese laufen sofort). Damit der Client sie ändern kann, müssen die Ordner dem Nutzer des Containers gehören (`sudo chown -R 1654 data`).

## DCC-Relais

Trag in `bouncer.json` bei `dcc.address` die öffentliche IP des Servers ein und gib die Ports frei. Modern IRC Client sendet und empfängt dann von selbst über den Bouncer: Dein Gerät verbindet sich mit einem Einmal-Schlüssel per TLS zum Bouncer, die Gegenseite mit gewöhnlichem DCC (unverschlüsselt) und sieht nur die Adresse des Bouncers. Gespeichert wird nichts. Der Bouncer verbindet sich nie zu privaten Adressen, je Nutzer laufen höchstens 4 Übertragungen.

## Dateien, während du weg bist

Mit `/msg *bouncer accept add <nick>` (oder `nick!nutzer@host`, `account:name`) nimmt der Bouncer Dateien dieses Absenders an, solange kein Gerät verbunden ist. Dafür braucht er `dcc.address`. Modern IRC Client bietet sie dir beim nächsten Verbinden an; nach dem Empfang oder nach 14 Tagen werden sie gelöscht. Einen bloßen Nick kann auch jemand anders tragen, besser ist eine Maske oder ein Konto.

## Vorschau

Mit TLS lädt Modern IRC Client Vorschauen über den Bouncer: Webseiten sehen dann die Adresse des Servers statt deiner. Die Verschlüsselung läuft weiter zwischen deinem Gerät und der Webseite. Erreichbar sind nur die Ports 80 und 443 und öffentliche Adressen. Mit `"previews": false` in `bouncer.json` ist das aus.

## Einstellungen abgleichen

Mit TLS gleicht Modern IRC Client Themes, Channel-Ordner, Lesezeichen, Tastenkürzel und die Whitelist über den Bouncer ab (im Client einschalten, ab Werk aus). Eine Änderung gilt, wenn sie auf dem aktuellen Stand aufbaut, sonst gewinnt der Stand des Bouncers und der Client sichert vorher seinen. Das Löschen eines Themes wird nicht abgeglichen.

## Lizenz

GPL-3.0. Der Verbindungscode stammt aus dem Client und liegt als Submodul in `client/`.
