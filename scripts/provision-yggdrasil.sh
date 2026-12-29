#!/usr/bin/env bash
# Generate two isolated Yggdrasil identities. No daemon or network action.
set +x
set -euo pipefail
umask 077
export LC_ALL=C
unset CDPATH

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "Run as root in a private working directory."
[[ $# == 2 || $# == 4 ]] || die "Usage: $0 INTERFACE NEW_DIRECTORY [ignored-a-cidr ignored-b-cidr]"
iface=$1
dir=$2
[[ $iface =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$ ]] || die "Invalid interface name."
case $iface in lo|all|default|auto|none|dummy) die "Choose an explicit TUN name, such as ygg0.";; esac
[[ -n $dir && $dir != - ]] || die "Choose a new directory in a trusted location."
command -v yggdrasil >/dev/null || die "Install Yggdrasil 0.5.5 or later in the 0.5 series first."
mkdir -m 0700 -- "$dir" || die "Choose a new directory in a trusted location."
cd -P -- "$dir"
[[ $(stat -c '%u:%a' .) == 0:700 ]] || die "Output directory must be private and root-owned."
mkdir -m 0700 -- a b
cleanup() {
    # Only touch files created here, never walk an existing directory.
    rm -f -- a/node.key a/peer.pub b/node.key b/peer.pub a.ip b.ip
    rmdir -- a b 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

generate() (
    cd -- "$1"
    # The native CLI supplies fresh randomness and exports a PKCS#8 key.
    # Do not retain a second copy of the generated private configuration.
    yggdrasil -genconf -json | yggdrasil -useconf -exportkey > node.key
    [[ -s node.key ]] || die "Empty Yggdrasil identity."
    config='{"PrivateKeyPath":"node.key"}'
    pub=$(yggdrasil -useconf -publickey <<< "$config")
    ip=$(yggdrasil -useconf -address <<< "$config")
    [[ $pub =~ ^[0-9a-f]{64}$ ]] || die "Invalid Yggdrasil public key."
    [[ $ip =~ ^2[0-9a-f]{2}:[0-9a-f:]+$ ]] || die "Invalid Yggdrasil IPv6 address."
    printf '%s\n' "$pub" > "../$2/peer.pub"
    printf '%s\n' "$ip" > "../$1.ip"
)
generate a b
generate b a
chmod 0600 -- a/node.key a/peer.pub b/node.key b/peer.pub a.ip b.ip
a=$(<a.ip)
b=$(<b.ip)
[[ $a != "$b" ]] || die "Duplicate node addresses. Generate a fresh pair."
trap - EXIT HUP INT TERM
printf 'Interface %s. Install each endpoint directory separately.\n' "$iface"
printf 'a (lower outer IPv4)    local %s/7    peer %s\n' "$a" "$b"
printf 'b (higher outer IPv4)   local %s/7    peer %s\n' "$b" "$a"
