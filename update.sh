#!/usr/bin/env bash
# Aktualisiert den Bouncer: bauen, sichern, starten, und bei Fehlern zurück zum alten Stand.
# Updates the bouncer: build, back up, start, and go back to the old version if that fails.
set -euo pipefail

usage() {
    say "Aufruf: ./update.sh [--rebuild] [--yes]
  --rebuild   auch ohne neue Version neu bauen (z. B. für Sicherheitsupdates von .NET)
  --yes       nichts fragen" \
        "Usage: ./update.sh [--rebuild] [--yes]
  --rebuild   build again even without a new version (e.g. for .NET security updates)
  --yes       ask nothing"
}

# Führt die Kommandozeile eines bestimmten Images auf den Daten des Containers aus, auch wenn er steht.
with_image() {
    local image="$1"
    shift
    docker_cmd run --rm --network none --volumes-from "$(container)" --entrypoint dotnet "$image" /app/modern-irc-bouncer.dll "$@"
}

# Zurück auf den Stand des Quelltexts von vorher. Eigene Änderungen, etwa an compose.yml, bleiben.
reset_source() {
    repo_git reset --quiet --keep "$before"
    repo_git submodule update --quiet --init
}

# Läuft bei jedem Abbruch, nachdem der Quelltext geändert wurde.
rollback() {
    local status=$?
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    [ "$phase" = "done" ] && exit "$status"
    echo >&2
    warn "Das Update ist fehlgeschlagen, zurück zum vorigen Stand." "The update failed, going back to the previous version."
    if [ "$phase" = started ]; then
        compose logs --tail 30 bouncer >&2
        compose stop bouncer
    fi
    reset_source
    [ -n "$old_image" ] && docker_cmd tag "$old_image" "$image_name"
    # Die neue Version kann die Daten schon umgebaut haben.
    if [ "$phase" = started ] && [ -n "$backup" ]; then
        with_image "$backup_image" restore /data/bouncer.json "/data/backups/$backup" ||
            warn "Die Daten ließen sich nicht zurückspielen. Die Sicherung liegt in data/backups/$backup." \
                "Could not restore the data. The backup is data/backups/$backup."
    fi
    if [ "$phase" != built ] && [ -n "$old_image" ]; then
        compose up -d --no-build --force-recreate
        if healthy; then
            warn "Der vorige Stand läuft wieder." "The previous version is running again."
        else
            compose logs --tail 30 bouncer >&2
            warn "Auch der vorige Stand startet nicht. Sicherung: data/backups/$backup" \
                "The previous version does not start either. Backup: data/backups/$backup"
        fi
    fi
    exit 1
}

main() {
    cd "$(dirname "$(readlink -f "$0")")"
    # shellcheck source=tools/lib.sh
    . tools/lib.sh

    local rebuild=0
    ASSUME_YES=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --rebuild) rebuild=1 ;;
            --yes) ASSUME_YES=1 ;;
            -h | --help) usage; return 0 ;;
            *) usage >&2; return 1 ;;
        esac
        shift
    done

    { [ -e data/bouncer.json ] || as_root test -e data/bouncer.json; } ||
        die "Hier ist noch kein Bouncer eingerichtet: ./setup.sh" "No bouncer is set up here yet: ./setup.sh"

    # Zwei Updates gleichzeitig kämen sich in die Quere.
    exec 9<.
    flock -n 9 || die "Es läuft schon ein Update." "An update is already running."

    step "Neue Version suchen" "Looking for a new version"
    repo_git fetch --quiet || die "Konnte nichts abrufen (git fetch)." "Could not fetch (git fetch)."
    local head upstream
    # Ohne "local": rollback liest diese Werte, wenn das Skript abbricht.
    head=$(repo_git rev-parse HEAD)
    upstream=$(repo_git rev-parse '@{upstream}' 2>/dev/null) ||
        die "Dieser Zweig folgt keinem entfernten Zweig, z. B. erst: git checkout main" "This branch tracks no remote branch, e.g. first: git checkout main"
    # Was läuft, steht in .deployed. So zählt auch ein git pull von Hand. Fehlt die Datei, wird neu gebaut.
    before=$head
    local known=0
    if [ -s .deployed ] && repo_git cat-file -e "$(cat .deployed)^{commit}" 2>/dev/null; then before=$(cat .deployed) known=1; fi
    if [ "$rebuild" = 0 ] && [ "$known" = 1 ] && [ "$before" = "$head" ] && repo_git merge-base --is-ancestor "$upstream" "$head"; then
        say "Schon aktuell." "Already up to date."
        return 0
    fi
    repo_git --no-pager log --oneline --first-parent "$before..$upstream" | head -n 15
    interactive && [ "$ASSUME_YES" = 0 ] && { confirm "Jetzt aktualisieren?" "Update now?" || return 0; }

    old_image=""
    image_name=""
    backup=""
    backup_image=""
    phase=built
    local id
    id=$(container)
    if [ -n "$id" ]; then
        old_image=$(docker_cmd inspect -f '{{.Image}}' "$id")
        image_name=$(docker_cmd inspect -f '{{.Config.Image}}' "$id")
        # Ohne eigenen Namen würde Docker das alte Image nach dem Update wegräumen können.
        docker_cmd tag "$old_image" "${image_name%%:*}:previous"
    fi

    # Scheitert schon das, ist noch nichts verändert.
    repo_git merge --quiet --ff-only "$upstream" ||
        die "Der Quelltext lässt sich nicht aktualisieren. Eigene Änderungen? Siehe: git status" "Cannot update the source. Local changes? See: git status"
    trap rollback EXIT
    trap 'exit 130' INT TERM HUP
    repo_git submodule update --quiet --init

    step "Bauen (der Bouncer läuft so lange weiter)" "Building (the bouncer keeps running meanwhile)"
    compose build --pull

    if [ -n "$old_image" ]; then
        step "Anhalten und sichern" "Stopping and backing up"
        phase=stopped
        compose stop bouncer
        local name
        name="before-update-$(date +%Y%m%d-%H%M%S).tar.gz"
        # Sehr alte Versionen können noch nicht sichern, dann übernimmt das die neue.
        backup_image=$old_image
        with_image "$old_image" version >/dev/null 2>&1 || backup_image=$(docker_cmd inspect -f '{{.Id}}' "${image_name}")
        with_image "$backup_image" backup /data/bouncer.json "/data/backups/$name"
        backup=$name
    fi

    step "Neue Version starten" "Starting the new version"
    phase=started
    compose up -d --no-build
    healthy || exit 1

    phase="done"
    mark_deployed
    # Die letzten fünf Sicherungen von Updates bleiben.
    as_root sh -c 'ls -1 data/backups/before-update-*.tar.gz 2>/dev/null | head -n -5 | xargs -r rm -f --'
    step "Fertig" "Done"
    compose exec -T "${cli_env[@]}" bouncer bouncer status
    if [ -n "$backup" ]; then
        say "Sicherung des vorigen Stands: data/backups/$backup" "Backup from before the update: data/backups/$backup"
    fi
}

main "$@"
exit
