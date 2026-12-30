# shellcheck shell=bash disable=SC2034
# Gemeinsames für setup.sh und update.sh / shared by setup.sh and update.sh.

# Nutzer des Containers, ihm gehören die Daten. / The container's user, it owns the data.
BOUNCER_UID=1654

case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in
    de*) GERMAN=1 ;;
    *) GERMAN=0 ;;
esac

# t "deutsch" "english"
t() { if [ "$GERMAN" = 1 ]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
say() { printf '%s\n' "$(t "$1" "$2")"; }
step() { printf '\n== %s\n' "$(t "$1" "$2")"; }
warn() { printf '%s\n' "$(t "$1" "$2")" >&2; }
die() { warn "$1" "$2"; exit 1; }

interactive() { [ -t 0 ]; }

# confirm "deutsch" "english": mit --yes immer ja, ohne Terminal sonst nein. / --yes always agrees.
confirm() {
    [ "${ASSUME_YES:-0}" = 1 ] && return 0
    interactive || return 1
    local answer
    read -r -p "$(t "$1" "$2") $(t '[j/N]' '[y/N]') " answer
    case "$answer" in [jJyY] | ja | Ja | yes | Yes) return 0 ;; *) return 1 ;; esac
}

# ask VARIABLE "deutsch" "english": fragt nur, wenn die Variable leer ist. / only asks if still empty.
ask() {
    local -n target="$1"
    [ -n "$target" ] && return 0
    interactive && [ "${ASSUME_YES:-0}" != 1 ] || return 0
    read -r -p "$(t "$2" "$3") " target
}

# Root-Rechte nur dort, wo sie nötig sind. / Root only where it is needed.
as_root() {
    if [ "$(id -u)" = 0 ]; then "$@"
    elif command -v sudo >/dev/null 2>&1; then sudo "$@"
    else die "Dafür braucht es root oder sudo: $*" "This needs root or sudo: $*"
    fi
}

docker_cmd() {
    if [ -z "${DOCKER_AS_ROOT:-}" ]; then
        if docker info >/dev/null 2>&1; then DOCKER_AS_ROOT=0; else DOCKER_AS_ROOT=1; fi
    fi
    if [ "$DOCKER_AS_ROOT" = 0 ]; then docker "$@"; else as_root docker "$@"; fi
}

compose() { docker_cmd compose "$@"; }

# Git läuft als Besitzer des Ordners, auch wenn das Skript mit sudo gestartet wurde.
# Git runs as the folder's owner, even if the script was started with sudo.
repo_git() {
    local owner
    owner=$(stat -c %U .)
    if [ "$(id -u)" = 0 ] && [ "$owner" != root ] && [ "$owner" != UNKNOWN ]; then sudo -H -u "$owner" git "$@"; else git "$@"; fi
}

# Damit auch die Kommandozeile im Container deutsch antwortet. / So the CLI in the container speaks German too.
cli_env=()
[ "$GERMAN" = 1 ] && cli_env=(-e LANG=de_DE.UTF-8)

container() { compose ps -aq bouncer 2>/dev/null | head -n 1; }

# Läuft der Bouncer, antwortet er, und startet er nicht immer wieder neu?
# Is the bouncer running, does it answer, and is it not restarting over and over?
healthy() {
    local tries="${HEALTH_TRIES:-30}" id first second
    while [ "$tries" -gt 0 ]; do
        if compose exec -T bouncer bouncer status >/dev/null 2>&1; then
            id=$(container)
            first=$(docker_cmd inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$id")
            sleep "${HEALTH_SETTLE:-10}"
            second=$(docker_cmd inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$id")
            [ "$first" = "$second" ] && compose exec -T bouncer bouncer status >/dev/null 2>&1 && return 0
            # "return" immer mit Zahl: In einem trap gälte sonst der Stand von davor.
            return 1
        fi
        tries=$((tries - 1))
        sleep 2
    done
    return 1
}

# Der Stand, der gerade läuft. / The commit that is running.
mark_deployed() { repo_git rev-parse HEAD >.deployed 2>/dev/null || true; }
