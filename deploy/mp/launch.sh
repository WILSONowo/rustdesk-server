#!/bin/bash
# Container entry point and local health checks. Example: rdmp check-hbbs
set -euo pipefail
umask 077

valid_port() {
    [[ "$1" =~ ^[1-9][0-9]{3,4}$ ]] && (( $1 >= 1025 && $1 <= 65533 ))
}

read_public() {
    local key
    key=$(cat -- "$1")
    [[ "$key" =~ ^[a-zA-Z0-9+/]{43}=$ ]] || return 1
    printf '%s' "$key"
}

listening() {
    local protocol=$1 hex state=$3 table
    printf -v hex '%04X' "$2"
    for table in "/proc/net/$protocol" "/proc/net/${protocol}6"; do
        if [[ -r $table ]] && grep -Eq "[[:xdigit:]]+:$hex[[:space:]]+[[:xdigit:]]+:[[:xdigit:]]+[[:space:]]+$state[[:space:]]" "$table"; then
            return 0
        fi
    done
    return 1
}

case "${1:-}" in
    hbbs)
        cd /state
        valid_port "$MP_ID_PORT"
        # In the bundled deployment both listeners share the host network.
        if [[ -n "${MP_RELAY_PORT:-}" ]]; then
            valid_port "$MP_RELAY_PORT"
            for port in "$MP_RELAY_PORT" "$((MP_RELAY_PORT + 2))"; do
                if (( port == MP_ID_PORT - 1 || port == MP_ID_PORT || port == MP_ID_PORT + 2 )); then
                    echo 'Overlapping signaling and relay TCP ports' >&2
                    exit 1
                fi
            done
        fi
        : "${MP_RELAYS:?Missing relay host and port}"
        if [[ ! -s id_ed25519 && ( -e db_v2.sqlite3 || -e id_ed25519.pub || -e /public/id_ed25519.pub ) ]]; then
            echo 'Missing signing key in an existing deployment. Restore the state volume.' >&2
            exit 1
        fi
        exec hbbs -k _ -p "$MP_ID_PORT" -r "$MP_RELAYS"
        ;;
    check-hbbs)
        cd /state
        valid_port "$MP_ID_PORT"
        [[ -s id_ed25519 && -s db_v2.sqlite3 ]]
        listening tcp "$MP_ID_PORT" 0A
        listening udp "$MP_ID_PORT" 07
        listening tcp "$((MP_ID_PORT - 1))" 0A
        key=$(read_public id_ed25519.pub)
        # Only the public file crosses into the relay volume. Never copy the database.
        if [[ -e /public/id_ed25519.pub ]]; then
            [[ "$(read_public /public/id_ed25519.pub)" == "$key" ]] || exit 1
        else
            f=$(mktemp /public/.key.XXXXXXXX)
            trap 'rm -f -- "$f"' EXIT
            printf '%s' "$key" > "$f"
            mv -T -- "$f" /public/id_ed25519.pub
        fi
        ;;
    hbbr)
        cd /relay
        valid_port "$MP_RELAY_PORT"
        key=$(read_public /public/id_ed25519.pub)
        exec hbbr -k "$key" -p "$MP_RELAY_PORT"
        ;;
    check-hbbr)
        valid_port "$MP_RELAY_PORT"
        listening tcp "$MP_RELAY_PORT" 0A
        ;;
    *) echo 'Use hbbs, hbbr, check-hbbs or check-hbbr.' >&2; exit 2 ;;
esac
