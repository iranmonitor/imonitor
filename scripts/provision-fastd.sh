#!/usr/bin/env bash
# Generate a new symmetric pair offline. No listener, interface, or service is started.
set +x
set -euo pipefail
umask 077
unset CDPATH
export LC_ALL=C

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 4 ]] || fail "Usage: $0 interface new-output-dir a_inner_cidr b_inner_cidr"
(( EUID == 0 )) || fail "Run as root on a trusted provisioning host."
[[ $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$ && ! $1 =~ ^(lo|all|default)$ ]] || fail "Invalid interface name."
[[ -n $2 && $2 != - ]] || fail "Choose a new output directory."

inner_ip() {
    local ip=${1%/*} a b c d
    [[ $1 == */30 ]] || return 1
    [[ $ip =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    (( b < 256 && c < 256 && d < 256 && (d % 4 == 1 || d % 4 == 2) )) || return 1
    (( a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) )) || return 1
    printf '%d' "$(( (a << 24) | (b << 16) | (c << 8) | d ))"
}

a_ip=$(inner_ip "$3") && b_ip=$(inner_ip "$4") && (( (a_ip ^ b_ip) == 3 )) ||
    fail "Provide the two hosts in the same private IPv4 /30."

version=$(fastd --version) || fail "Install fastd v22 or newer."
[[ $version =~ ^fastd[[:space:]]+v?([0-9]+) ]] && (( BASH_REMATCH[1] >= 22 )) ||
    fail "Install fastd v22 or newer."

mkdir -m 0700 -- "$2" || fail "Could not create a new output directory. Existing files were left intact."
cd -- "$2"
cleanup() {
    rm -f -- a/secret.key a/peer.pub b/secret.key b/peer.pub
    rmdir -- a b 2>/dev/null || :
    rmdir -- "$PWD" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0700 a b

generate() {
    local secret public
    fastd --machine-readable --generate-key > "$1/secret.key" 2>/dev/null ||
        fail "fastd could not generate a secret key."
    read -r secret < "$1/secret.key"
    [[ $secret =~ ^[0-9a-fA-F]{64}$ && ! $secret =~ ^0+$ ]] || fail "Invalid fastd key output."
    # Only the public key crosses to the opposite bundle. Use the shell builtin
    # and stdin so the secret is never a process argument or environment value.
    builtin printf 'secret "%s";\n' "$secret" |
        fastd --machine-readable --show-key --config - > "$2/peer.pub" 2>/dev/null ||
        fail "Could not derive a fastd public key."
    read -r public < "$2/peer.pub"
    [[ $public =~ ^[0-9a-fA-F]{64}$ && ! $public =~ ^0+$ && $public != "$secret" ]] ||
        fail "Invalid fastd public key output."
}
generate a b
generate b a
[[ $(<a/peer.pub) != "$(<b/peer.pub)" ]] || fail "The two fastd identities must differ."
chmod 0600 a/secret.key a/peer.pub b/secret.key b/peer.pub
trap - EXIT HUP INT TERM
printf 'Provisioned fastd for %s. Send only a/ to %s and only b/ to %s over authenticated channels.\n' "$1" "$3" "$4"
