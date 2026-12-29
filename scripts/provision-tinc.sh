#!/usr/bin/env bash
# Generate independent Ed25519 identities on a trusted offline provisioning host.
set +x
set -euo pipefail
umask 077
export LC_ALL=C
unset NETNAME CDPATH

fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'Run as root so only root can read the bundles.'
[[ $# -eq 4 ]] || fail 'Usage: provision-tinc.sh INTERFACE NEW_OUTPUT_DIR A_INNER_CIDR B_INNER_CIDR'
iface=$1
out=$2
[[ $iface =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$ && ! $iface =~ ^(lo|all|default)$ ]] || fail 'Invalid tunnel interface name.'
[[ -n $out && $out != - ]] || fail 'Use a new named output directory.'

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

version=$(tinc --version) || fail 'Install the tinc 1.1 command line tools.'
if [[ $version == "tinc version UNKNOWN "* ]]; then
    # The signed Alpine v3.22/community x86_64 tinc-pre-1.1.18-r2 package
    # omits the version string. Only recognize its precise pair of binaries.
    for tool in tinc tincd; do
        expected=0e22255b88641b482e2be18a913970b806f412c51bddb88949e057ecf75f93b6
        if [[ $tool == tincd ]]; then expected=e6701beb742d9484d97b502caa86c043bc0aee0fe1391de68853200cf35bf3ac; fi
        actual=$(sha256sum -- "$(command -v "$tool")") || fail 'Cannot verify the tinc binary.'
        [[ ${actual%% *} == "$expected" ]] || fail 'Unknown tinc version. Install a versioned 1.1 build.'
    done
else
    [[ $version =~ version[[:space:]]1\.1(pre([0-9]+))?([.[:space:]+-]|$) ]] ||
        fail 'A patched tinc 1.1 build is required. The legacy 1.0 series is unsupported.'
    [[ -z ${BASH_REMATCH[2]:-} || ${BASH_REMATCH[2]} -ge 18 ]] || fail 'Use a patched tinc 1.1pre18 or later.'
fi

# The parent must be a trusted directory. Never delete a tree on failure.
mkdir -m 0700 -- "$out" || fail 'Use a new output directory in a trusted location.'
cd -P -- "$out"
[[ $(stat -c '%u:%a' .) == 0:700 ]] || fail 'The filesystem must support private root-only directories.'
cleanup() {
    local side
    for side in a b; do
        rm -f -- "$side/tinc.conf" "$side/ed25519_key.priv" "$side/hosts/$side" \
            "$side/role" "$side/own.pub" "$side/peer.pub"
        rmdir -- "$side/hosts" "$side" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

for side in a b; do
    mkdir -m 0700 "$side" "$side/hosts"
    printf 'Name = %s\n' "$side" > "$side/tinc.conf"
    tinc -c "$PWD/$side" generate-ed25519-keys </dev/null >/dev/null 2>&1 ||
        fail 'tinc could not generate an Ed25519 identity.'
    [[ -s $side/ed25519_key.priv ]] || fail 'Missing private identity.'
    pub=$(<"$side/hosts/$side")
    [[ $pub =~ ^Ed25519PublicKey[[:space:]]=[[:space:]]([A-Za-z0-9+/]{43})$ ]] ||
        fail 'Unexpected tinc public key format.'
    printf '%s\n' "${BASH_REMATCH[1]}" > "$side/own.pub"
    printf '%s\n' "$side" > "$side/role"
    rm -- "$side/tinc.conf" "$side/hosts/$side"
    rmdir -- "$side/hosts"
done
[[ $(<a/own.pub) != "$(<b/own.pub)" ]] || fail 'Identity generation returned duplicate keys.'
cp -- b/own.pub a/peer.pub
cp -- a/own.pub b/peer.pub
chmod 0600 -- {a,b}/{ed25519_key.priv,role,own.pub,peer.pub}
trap - EXIT HUP INT TERM
printf 'Created private tinc bundles for %s. Install a on the lower outer IPv4 (%s inside) and b on the higher (%s inside).\n' "$iface" "$3" "$4"
