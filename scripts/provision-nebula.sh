#!/usr/bin/env bash
# Generate two offline endpoint bundles. Never start the daemon or contact a peer.
set -euo pipefail
umask 077
export LC_ALL=C
unset CDPATH

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 4 ]] || fail "Usage: $0 interface new-output-directory a_inner/30 b_inner/30"
interface=$1
out=$2
[[ $interface =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$ ]] || fail "Invalid interface name"
case $interface in lo|all|default) fail "Reserved interface name" ;; esac
# Avoid the special 'cd -' destination and ambiguous output paths.
[[ -n $out && $out != - ]] || fail "Provide a new output directory"

private_host() {
    local re='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})/30$'
    [[ $1 =~ $re ]] || return 1
    local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
    (( b <= 255 && c <= 255 && d <= 255 )) || return 1
    (( a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) )) || return 1
    (( d % 4 == 1 || d % 4 == 2 )) || return 1
    printf '%d.%d.%d.%d/30\n' "$a" "$b" "$c" "$(( d & 252 ))"
}

network=$(private_host "$3") || fail "Use a private IPv4 /30 host for endpoint a"
other=$(private_host "$4") || fail "Use a private IPv4 /30 host for endpoint b"
[[ $network == "$other" && $3 != "$4" ]] || fail "Select both usable addresses of one /30"
(( EUID == 0 )) || fail "Run as root in a protected offline directory"
for tool in nebula-cert sha256sum date cat chmod cp mkdir rm rmdir stat; do
    command -v "$tool" >/dev/null || fail "Missing tool: $tool"
done

# Request v1 certificates on newer generators to remain compatible with 1.9.
help=$(nebula-cert ca -h 2>&1 || :)
version=()
if [[ $help == *-version* ]]; then version=(-version 1); fi

mkdir -m 0700 -- "$out" || fail "Choose a new output directory under a trusted parent"
cd -P -- "$out"
[[ $(stat -c '%u:%a' .) == 0:700 ]] || fail "Output directory must be root-owned and private"
cleanup() {
    rm -f -- ca.key ca.crt
    if [[ ${complete:-0} != 1 ]]; then
        rm -f -- {a,b}/{ca.crt,host.crt,host.key,binding}
        rmdir a b 2>/dev/null || :
    fi
}
complete=0
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0700 a b
renew_by=$(( $(date +%s) + 8759 * 3600 ))
nebula-cert ca "${version[@]}" -name "imonitor-$interface" -ips "$network" -duration 8880h
issue() {
    local dir=$1 local_cidr=$2 peer_cidr=$3 digest
    nebula-cert sign -name "imonitor-$interface-$dir" -ip "$local_cidr" -duration 8760h \
        -out-key "$dir/host.key" -out-crt "$dir/host.crt"
    nebula-cert verify -ca ca.crt -crt "$dir/host.crt"
    cp ca.crt "$dir/ca.crt"
    digest=$(cat "$dir"/{ca.crt,host.crt,host.key} | sha256sum)
    printf '%s %s %s\n%s\n%s\n' "$interface" "$local_cidr" "$peer_cidr" "${digest%% *}" "$renew_by" > "$dir/binding"
    chmod 0600 "$dir"/{ca.crt,host.crt,host.key,binding}
}
issue a "$3" "$4"
issue b "$4" "$3"
rm -f -- ca.key ca.crt
complete=1
printf 'Created separate Nebula bundles a and b. Rotate both before Unix time %s.\n' "$renew_by"
