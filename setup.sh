#!/usr/bin/env bash
# Richtet den Bouncer auf einem Linux-Server ein. / Sets up the bouncer on a Linux server.
set -euo pipefail

usage() {
    say "Aufruf: ./setup.sh [Optionen]
Ohne Optionen wird alles Nötige gefragt.

  --domain NAME        Adresse des Servers, für ein Zertifikat von Let's Encrypt
  --email ADRESSE      für Let's Encrypt
  --webroot ORDNER     wenn schon ein Webserver auf Port 80 läuft
  --cert DATEI         eigenes Zertifikat (Kette, PEM) statt Let's Encrypt
  --key DATEI          Schlüssel dazu
  --user NAME          erster Nutzer
  --network HOST       erstes IRC-Netz gleich anlegen, z. B. irc.libera.chat
  --nick NICK          Nick in diesem Netz (sonst der Nutzername)
  --dcc IP             öffentliche IP für das DCC-Relais
  --yes                nichts fragen, allem zustimmen (auch den Bedingungen von Let's Encrypt)" \
        "Usage: ./setup.sh [options]
Without options it asks for everything it needs.

  --domain NAME        the server's address, for a Let's Encrypt certificate
  --email ADDRESS      for Let's Encrypt
  --webroot FOLDER     if a web server already uses port 80
  --cert FILE          your own certificate (chain, PEM) instead of Let's Encrypt
  --key FILE           its key
  --user NAME          first user
  --network HOST       add the first IRC network right away, e.g. irc.libera.chat
  --nick NICK          nick on that network (default: the user name)
  --dcc IP             public IP for the DCC relay
  --yes                ask nothing, agree to everything (including the Let's Encrypt terms)"
}

install_docker() {
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        say "Docker ist da." "Docker is installed."
        return
    fi
    confirm "Docker fehlt. Mit dem offiziellen Skript von get.docker.com installieren?" \
        "Docker is missing. Install it with the official script from get.docker.com?" ||
        die "Bitte Docker mit Compose installieren und setup.sh erneut starten." "Please install Docker with Compose and run setup.sh again."
    command -v curl >/dev/null 2>&1 || die "curl fehlt." "curl is missing."
    local script
    script=$(mktemp)
    curl -fsSL https://get.docker.com -o "$script"
    as_root sh "$script"
    rm -f "$script"
    docker compose version >/dev/null 2>&1 || die "Docker Compose fehlt nach der Installation." "Docker Compose is missing after the installation."
}

install_certbot() {
    command -v certbot >/dev/null 2>&1 && return
    confirm "certbot (für Let's Encrypt) installieren?" "Install certbot (for Let's Encrypt)?" ||
        die "Ohne certbot: Zertifikat mit --cert und --key angeben." "Without certbot: pass a certificate with --cert and --key."
    if command -v apt-get >/dev/null 2>&1; then
        as_root apt-get update
        as_root apt-get install -y certbot
    elif command -v dnf >/dev/null 2>&1; then
        as_root dnf install -y certbot
        as_root systemctl enable --now certbot-renew.timer || true
    else
        die "Bitte certbot selbst installieren und setup.sh erneut starten." "Please install certbot yourself and run setup.sh again."
    fi
}

# Holt das Zertifikat und sorgt dafür, dass Verlängerungen beim Bouncer ankommen.
letsencrypt() {
    local data="$PWD/data" live="/etc/letsencrypt/live/$domain" hook
    case "$data" in *\'*) die "Der Ordnerpfad darf kein ' enthalten." "The folder path must not contain '." ;; esac
    install_certbot

    local args=(certonly -d "$domain" --cert-name "$domain" --keep-until-expiring --non-interactive --agree-tos)
    if [ -n "$email" ]; then args+=(-m "$email"); else args+=(--register-unsafely-without-email); fi
    if [ -n "$webroot" ]; then args+=(--webroot -w "$webroot"); else
        args+=(--standalone)
        if command -v ufw >/dev/null 2>&1 && [[ "$(as_root env LC_ALL=C ufw status)" == *"Status: active"* ]] &&
            confirm "Port 80 in der Firewall (ufw) für Let's Encrypt freigeben?" "Open port 80 in the firewall (ufw) for Let's Encrypt?"; then
            as_root ufw allow 80/tcp
        fi
    fi
    confirm "Zertifikat für $domain holen? Damit stimmst du den Bedingungen von Let's Encrypt zu." \
        "Get a certificate for $domain? This agrees to the Let's Encrypt terms of service." ||
        die "Abgebrochen." "Cancelled."
    as_root certbot "${args[@]}" || die "Let's Encrypt hat kein Zertifikat ausgestellt. Zeigt $domain auf diesen Server, und ist Port 80 von außen erreichbar?" \
        "Let's Encrypt did not issue a certificate. Does $domain point to this server, and is port 80 reachable from outside?"

    hook="/etc/letsencrypt/renewal-hooks/deploy/modern-irc-bouncer-$domain.sh"
    as_root mkdir -p "$(dirname "$hook")"
    as_root tee "$hook" >/dev/null <<HOOK
#!/bin/sh
# Von modern-irc-bouncer/setup.sh: gibt das verlängerte Zertifikat an den Bouncer weiter.
[ "\$RENEWED_LINEAGE" = '$live' ] || exit 0
install -o $BOUNCER_UID -g $BOUNCER_UID -m 600 '$live/privkey.pem' '$data/privkey.pem'
install -o $BOUNCER_UID -g $BOUNCER_UID -m 600 '$live/fullchain.pem' '$data/fullchain.pem'
HOOK
    as_root chmod 755 "$hook"
    cert="$live/fullchain.pem"
    key="$live/privkey.pem"
}

# Entfernt eine halb angelegte Konfiguration, damit ein neuer Versuch möglich ist.
cleanup() {
    [ "$created" = 1 ] && [ "$finished_config" = 0 ] && as_root rm -f data/bouncer.json data/bouncer.json.bak data/bouncer.json.lock
    return 0
}

main() {
    cd "$(dirname "$(readlink -f "$0")")"
    # shellcheck source=tools/lib.sh
    . tools/lib.sh

    local domain="" email="" webroot="" cert="" key="" user="" network="" nick="" dcc="" password_wanted=0
    ASSUME_YES=0
    created=0
    finished_config=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --yes) ASSUME_YES=1 ;;
            -h | --help) usage; return 0 ;;
            --domain | --email | --webroot | --cert | --key | --user | --network | --nick | --dcc)
                [ $# -ge 2 ] || die "Zu $1 fehlt der Wert." "$1 needs a value."
                local -n option="${1#--}"
                # shellcheck disable=SC2034
                option="$2"
                unset -n option
                shift
                ;;
            *) usage >&2; return 1 ;;
        esac
        shift
    done

    [ "$(uname -s)" = Linux ] || die "setup.sh ist für Linux-Server gedacht." "setup.sh is meant for Linux servers."
    if [ -e data/bouncer.json ] || as_root test -e data/bouncer.json; then
        die "Hier ist schon ein Bouncer eingerichtet (data/bouncer.json). Aktualisieren: ./update.sh. Neues Gerät: docker compose exec bouncer bouncer pair <nutzer>" \
            "A bouncer is already set up here (data/bouncer.json). Update: ./update.sh. New device: docker compose exec bouncer bouncer pair <user>"
    fi

    step "Docker" "Docker"
    install_docker

    step "Quelltext" "Source code"
    if [ ! -f client/IrcClient.Core/IrcClient.Core.csproj ]; then
        repo_git submodule update --init
    fi

    step "Angaben" "Questions"
    if [ -z "$cert$key" ]; then
        ask domain "Adresse dieses Servers (z. B. bnc.example.org, leer für eigene Zertifikatsdateien):" \
            "This server's address (e.g. bnc.example.org, empty to use your own certificate files):"
        if [ -z "$domain" ]; then
            ask cert "Zertifikatsdatei (fullchain.pem):" "Certificate file (fullchain.pem):"
            ask key "Schlüsseldatei (privkey.pem):" "Key file (privkey.pem):"
        else
            ask email "E-Mail für Let's Encrypt (leer ohne):" "E-mail for Let's Encrypt (empty for none):"
        fi
    fi
    if [ -n "$domain" ]; then
        [[ "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "Das ist keine Adresse: $domain" "Not a host name: $domain"
    fi
    if [ -n "$cert$key" ]; then
        # Wirklich lesen: "test -r" irrt unter Ubuntu 26.04 als root bei fremden Dateien.
        as_root head -c 1 "$cert" >/dev/null 2>&1 || die "Zertifikat nicht lesbar: $cert" "Cannot read the certificate: $cert"
        as_root head -c 1 "$key" >/dev/null 2>&1 || die "Schlüssel nicht lesbar: $key" "Cannot read the key: $key"
    elif [ -z "$domain" ]; then
        die "Es braucht --domain oder --cert und --key." "Pass --domain, or --cert and --key."
    fi

    ask user "Name des ersten Nutzers:" "Name of the first user:"
    [[ "$user" =~ ^[A-Za-z0-9_-]([A-Za-z0-9_.-]{0,62}[A-Za-z0-9_-])?$ ]] ||
        die "Der Name braucht Buchstaben, Ziffern, _ . oder - (ohne Leerzeichen)." "Use letters, digits, _ . or - for the name (no spaces)."
    ask network "Erstes IRC-Netz (z. B. irc.libera.chat, leer: später im Client):" "First IRC network (e.g. irc.libera.chat, empty: later in the client):"
    local label=""
    if [ -n "$network" ]; then
        [[ "$network" =~ ^[][A-Za-z0-9.:-]+$ ]] || die "Das ist keine Adresse: $network" "Not a host name: $network"
        ask nick "Nick dort (leer: $user):" "Nick there (empty: $user):"
        nick="${nick:-$user}"
        # irc.libera.chat -> libera
        label=$(awk -F'[.:]' '{ print ($1 == "irc" && NF > 2) ? $2 : $1 }' <<<"$network")
        label="${label:-irc}"
    fi
    ask dcc "Öffentliche IP für das DCC-Relais (leer: aus):" "Public IP for the DCC relay (empty: off):"
    if [ -n "$dcc" ]; then
        [[ "$dcc" =~ ^[0-9A-Fa-f.:]+$ ]] || die "Das ist keine IP-Adresse: $dcc" "Not an IP address: $dcc"
    fi
    if interactive && [ "$ASSUME_YES" = 0 ] &&
        confirm "Zusätzlich ein Passwort vergeben (für andere IRC-Clients)?" "Also set a password (for other IRC clients)?"; then
        password_wanted=1
    fi

    if [ -n "$domain" ] && [ -z "$cert$key" ]; then
        step "Zertifikat" "Certificate"
        letsencrypt
    fi

    step "Bouncer bauen (dauert beim ersten Mal ein paar Minuten)" "Building the bouncer (takes a few minutes the first time)"
    compose build

    step "Konfiguration und Nutzer" "Configuration and user"
    trap cleanup EXIT
    as_root mkdir -p data
    as_root install -m 600 "$cert" data/fullchain.pem
    as_root install -m 600 "$key" data/privkey.pem
    local relay=""
    [ -n "$dcc" ] && relay="
  \"dcc\": { \"address\": \"$dcc\", \"firstPort\": 50000, \"lastPort\": 50009 },"
    created=1
    printf '{\n  "listen": { "port": 6697, "certificate": "/data/fullchain.pem", "key": "/data/privkey.pem" },%s\n  "users": []\n}\n' "$relay" |
        as_root tee data/bouncer.json >/dev/null
    as_root chmod 600 data/bouncer.json
    as_root chown -R "$BOUNCER_UID:$BOUNCER_UID" data
    as_root chmod 700 data

    local add=(adduser /data/bouncer.json "$user")
    [ -n "$network" ] && add+=("$label" "$network" "$nick")
    # Ohne Eingabe bleibt das Passwort leer, angemeldet wird per Kopplung.
    compose run --rm -T --no-deps bouncer "${add[@]}" </dev/null >/dev/null
    finished_config=1
    say "Nutzer $user angelegt." "User $user created."
    if [ "$password_wanted" = 1 ]; then
        compose run --rm --no-deps "${cli_env[@]}" bouncer passwd /data/bouncer.json "$user" ||
            warn "Kein Passwort gesetzt, später: docker compose exec bouncer bouncer passwd $user" \
                "No password set, later: docker compose exec bouncer bouncer passwd $user"
    fi

    step "Start" "Start"
    compose up -d
    if ! healthy; then
        compose logs --tail 30 bouncer >&2 || true
        die "Der Bouncer läuft nicht. Die Meldungen oben sagen, warum. Nach dem Beheben:
  docker compose up -d
  docker compose exec bouncer bouncer pair $user" "The bouncer is not running. The messages above say why. After fixing it:
  docker compose up -d
  docker compose exec bouncer bouncer pair $user"
    fi
    mark_deployed

    local address_de="${domain:-die Adresse dieses Servers}" address_en="${domain:-the address of this server}"
    local code
    code=$(compose exec -T bouncer bouncer pair "$user")
    step "Fertig" "Done"
    say "Kopplungscode: $code  (gilt einmal, 10 Minuten)
Im Modern IRC Client: Netze > Mit Bouncer koppeln
  Adresse: $address_de
  Port:    6697

Neuer Code:    docker compose exec bouncer bouncer pair $user
Aktualisieren: ./update.sh
Die Ports 6697 (und 50000-50009 für DCC) müssen von außen erreichbar sein." \
        "Pairing code: $code  (works once, for 10 minutes)
In Modern IRC Client: Networks > Pair with bouncer
  Address: $address_en
  Port:    6697

New code: docker compose exec bouncer bouncer pair $user
Update:   ./update.sh
Ports 6697 (and 50000-50009 for DCC) must be reachable from outside."
    if [ -z "$domain" ]; then
        say "Eigenes Zertifikat: Nach einer Verlängerung die neuen Dateien nach data/fullchain.pem und data/privkey.pem kopieren (Besitzer $BOUNCER_UID)." \
            "Own certificate: after renewing it, copy the new files to data/fullchain.pem and data/privkey.pem (owner $BOUNCER_UID)."
    fi
}

main "$@"
exit
