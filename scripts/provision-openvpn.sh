#!/usr/bin/env bash
# Generate one offline mTLS pair, never install keys or modify a live tunnel.
set +x
set -euo pipefail
umask 077
unset CDPATH
export LC_ALL=C

fail() { printf '%s\n' "$1" >&2; exit 1; }
inner_ip() {
    local ip=${1%/*} a b c d
    [[ $1 == */30 ]] || return 1
    [[ $ip =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    (( b < 256 && c < 256 && d < 256 && (d % 4 == 1 || d % 4 == 2) )) || return 1
    (( a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) )) || return 1
    printf '%d' "$(( (a << 24) | (b << 16) | (c << 8) | d ))"
}

(( $# == 4 )) || fail "Usage: $0 INTERFACE NEW_DIRECTORY A_INNER_CIDR B_INNER_CIDR"
(( EUID == 0 )) || fail "Provision as root on an isolated, trusted Linux machine."
iface=$1
dest=$2
[[ -n $dest && $dest != - ]] || fail "Choose a new output directory."
[[ $iface =~ ^[A-Za-z0-9_][A-Za-z0-9_-]{0,14}$ && ! $iface =~ ^(tun|tap|null|lo|all|default)$ ]] ||
    fail "Use a named device, e.g. ovpn0."
a_ip=$(inner_ip "$3") && b_ip=$(inner_ip "$4") && (( (a_ip ^ b_ip) == 3 )) ||
    fail "Provide the two hosts in the same private IPv4 /30."
command -v openssl >/dev/null || fail "Install OpenSSL 1.1.1 or newer."
version=$(openvpn --version 2>/dev/null || :)
[[ $version =~ ^OpenVPN[[:space:]]+2\.([0-9]+) ]] && (( BASH_REMATCH[1] >= 6 )) ||
    fail "Install OpenVPN 2.6 or newer."

# Anchor cleanup to the new directory. Never overwrite an existing bundle.
mkdir -m 0700 -- "$dest"
cd -P -- "$dest"
cleanup() {
    local status=$?
    rm -f -- authority.key authority.crt openssl.cnf request.csr
    if (( status != 0 )); then
        rm -f -- {a,b}/{ca.crt,control.key,node.crt,node.key,peer.sha256,role}
        rmdir -- a b 2>/dev/null || :
        printf 'Provisioning failed. Use a new destination to retry.\n' >&2
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0700 a b
cat >openssl.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = iMonitor pair
[issuer]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
authorityKeyIdentifier = keyid
EOF

new_request() {
    openssl req -config openssl.cnf -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -sha256 -batch "$@"
}
issue() {
    local dir=$1 role=$2 other=$3
    new_request -keyout "$dir/node.key" -out request.csr -subj "/CN=imonitor-$role"
    openssl x509 -req -in request.csr -CA authority.crt -CAkey authority.key \
        -set_serial "0x$(openssl rand -hex 16)" -extfile openssl.cnf -extensions "$role" \
        -sha256 -days 365 -out "$dir/node.crt"
    openssl verify -purpose "ssl$role" -CAfile authority.crt "$dir/node.crt" >/dev/null
    openssl x509 -in "$dir/node.crt" -noout -fingerprint -sha256 | cut -d= -f2 > "$other/peer.sha256"
    grep -Eq '^([0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}$' "$other/peer.sha256" ||
        fail "Could not verify the SHA-256 fingerprint format."
    cp authority.crt "$dir/ca.crt"
    printf '%s\n' "$role" > "$dir/role"
}

new_request -x509 -extensions issuer -days 400 -keyout authority.key -out authority.crt
issue a server b
issue b client a
openvpn --genkey secret a/control.key
test -s a/control.key
cp a/control.key b/control.key
chmod 0600 {a,b}/{ca.crt,control.key,node.crt,node.key,peer.sha256,role}
printf 'OpenVPN %s ready. Give a (%s) to the lower outer IPv4 host and b (%s) to the other. Rotate before 365 days.\n' \
    "$iface" "$3" "$4"
