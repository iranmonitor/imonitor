#!/usr/bin/env bash
# Run on a disposable Linux VM only. Supply the trusted iranmonitor_node test
# binary built by cargo test --locked --bin iranmonitor_node --no-run.
set -euo pipefail
umask 077
export LC_ALL=C

if [[ ${IMONITOR_ACCEPT_DISPOSABLE:-} != 1 || $EUID != 0 || $# != 1 || ! -x ${1:-} ]]; then
    echo "Usage on a disposable guest: sudo env IMONITOR_ACCEPT_DISPOSABLE=1 bash $0 TEST_BINARY" >&2
    exit 64
fi
for tool in ip ping timeout awk python3 cut; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 64; }
done
binary=$(realpath "$1")
fixture=runner::tests::linux_kernel_fixture_runtime
tmp=$(mktemp -d /tmp/im-esp-test.XXXXXXXX)
a="im-esp-${tmp##*.}-a" b="im-esp-${tmp##*.}-b"
created=()
cleanup() {
    local ns
    for job in $(jobs -pr); do kill "$job" 2>/dev/null || true; done
    for ns in "${created[@]}"; do ip netns del "$ns" || true; done
    rm -f -- "$tmp/control-a.json" "$tmp/control-b.json" "$tmp/control" "$tmp/ready"
    rm -f -- "$tmp/a.json" "$tmp/b.json" "$tmp/observe.json" "$tmp/result"
    rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
for ns in "$a" "$b"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done
# Both ends are born in namespace A. No host address, link or route is touched.
ip -n "$a" link add underlay0 type veth peer name wire_b
ip -n "$a" link set wire_b netns "$b"
ip -n "$b" link set wire_b name underlay0
ip -n "$a" address add 192.0.2.1/30 dev underlay0
ip -n "$b" address add 192.0.2.2/30 dev underlay0
ip -n "$a" address add 192.0.2.5/30 dev underlay0
ip -n "$b" address add 192.0.2.6/30 dev underlay0
for ns in "$a" "$b"; do ip -n "$ns" link set underlay0 up; done

python3 - "$tmp" <<'PY'
import json, pathlib, secrets, sys
secret = secrets.token_hex(32)
control_secret = secrets.token_hex(32)
for side, local, peer in [('a', 1, 2), ('b', 2, 1)]:
    config = dict(id=f'accept-esp-{side}', protocol='esp', interface='imtest0',
                  auto_create_interface=True, source_interface='underlay0',
                  local_outer=f'192.0.2.{local}', outer_remote=f'192.0.2.{peer}',
                  inner_local_cidr=f'10.20.0.{local}/30', inner_probe=f'10.20.0.{peer}',
                  ip_version='ipv4', mtu=1400, tunnel_key=secret,
                  esp_key_derivation='hkdf_sha256', esp_cipher='aes_cbc_hmac_sha256')
    (pathlib.Path(sys.argv[1]) / f'{side}.json').write_text(json.dumps(config))
    control = dict(config, id=f'accept-control-{side}', interface='imtest1',
                   local_outer=f'192.0.2.{local+4}', outer_remote=f'192.0.2.{peer+4}',
                   inner_local_cidr=f'10.21.0.{local}/30', inner_probe=f'10.21.0.{peer}',
                   tunnel_key=control_secret)
    (pathlib.Path(sys.argv[1]) / f'control-{side}.json').write_text(json.dumps(control))
    if side == 'a':
        config['esp_watchdog'] = False
        (pathlib.Path(sys.argv[1]) / 'observe.json').write_text(json.dumps(config))
PY

# The fixture applies twice and verifies reuse. Once both peers exist, also
# exercise run_tunnel and its interface-bound ping. Never echo raw test logs.
apply() {
    local ns=$1 side=$2 probe=$3
    timeout -k 3 30 ip netns exec "$ns" env IMONITOR_KERNEL_CHECK_FILE="$tmp/$side.json" \
        IMONITOR_EXPECT_PEER="$probe" "$binary" --ignored --exact "$fixture" \
        >"$tmp/result" 2>&1 || return $?
    grep -q 'test result: ok. 1 passed' "$tmp/result"
}
trap 'echo "ESP acceptance failed at line $LINENO" >&2' ERR
expect_refusal() {
    local status=0
    apply "$a" "$1" 0 || status=$?
    [[ $status -eq 101 ]] # Rust assertion, not a timeout or execution error
    grep -q 'test result: FAILED. 0 passed; 1 failed' "$tmp/result"
}

echo "Provision and verify the protected path"
apply "$a" a 0
apply "$b" b 0
apply "$b" b 1
apply "$a" a 1
ip netns exec "$a" ping -n -I imtest0 -c 4 -i 0.1 -W 2 10.20.0.2 >/dev/null
if_id=$(ip -n "$a" -d link show dev imtest0 | awk '{for(i=1;i<NF;i++) if($i=="if_id") print $(i+1)}')
[[ $if_id =~ ^(0x[[:xdigit:]]+|[0-9]+)$ ]]

echo "Monitor an independent ESP tunnel throughout the fault sequence"
apply "$a" control-a 0
apply "$b" control-b 1
apply "$a" control-a 1
ip netns exec "$a" ping -n -I imtest1 -i 0.25 -W 2 10.21.0.2 >"$tmp/control" 2>&1 &
control_pid=$!

# Packet counters prove that an intact SA was not deleted and recreated. The
# namespace contains only the synthetic peer pair. Never dump XFRM key bytes.
state_field() {
    ip -n "$a" -s xfrm state list nokeys | awk -v src="$1" -v field="$2" '
        $1=="src" { matched=($2==src); spi="" }
        matched && $1=="proto" && $2=="esp" && $3=="spi" { spi=$4; sub(/\([0-9]+\)$/, "", spi) }
        matched && spi && $1 ~ /^[0-9]+\(bytes\),$/ && $2 ~ /^[0-9]+\(packets\)$/ {
            sub(/\(packets\)$/, "", $2)
            print (field=="spi" ? spi : $2)
            count++
        }
        END { if (count != 1) exit 1 }
    '
}
out=$(state_field 192.0.2.1 packets)
inbound=$(state_field 192.0.2.2 packets)
(( out >= 4 && inbound >= 4 ))
policy=(dir out src 10.20.0.1/32 dst 10.20.0.2/32 if_id "$if_id")
echo "Restore one missing outbound policy without resetting either SA"
ip -n "$a" xfrm policy delete "${policy[@]}"
apply "$a" a 1
ip -n "$a" xfrm policy get "${policy[@]}" >/dev/null
[[ $(state_field 192.0.2.1 packets) -gt $out ]]
[[ $(state_field 192.0.2.2 packets) -gt $inbound ]]

echo "Restore the inner host route and recover a down link"
ip -n "$a" -4 route del 10.20.0.2/32 dev imtest0
expect_refusal observe
[[ -z $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
apply "$a" a 1
[[ -n $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
ip -n "$a" link set imtest0 down
apply "$a" a 1

echo "Recover a lost inner address and configured MTU without replacing the interface"
index=$(ip -n "$a" -o link show imtest0 | cut -d: -f1)
ip -n "$a" address del 10.20.0.1/30 dev imtest0
ip -n "$a" link set imtest0 mtu 1300
apply "$a" a 1
[[ $(ip -n "$a" -o link show imtest0 | cut -d: -f1) == "$index" ]]
[[ $(state_field 192.0.2.1 packets) -gt $out ]]

echo "Keep local associations intact when the peer stops answering"
out=$(state_field 192.0.2.1 packets)
ip -n "$b" link set imtest0 down
apply "$a" a silent
[[ $(state_field 192.0.2.1 packets) -gt $out ]]
ip -n "$b" link set imtest0 up
apply "$b" b 1
apply "$a" a 1

echo "Refuse writes during host address loss, then recover after the host restores it"
ip -n "$a" -4 route del 10.20.0.2/32 dev imtest0
ip -n "$a" address del 192.0.2.1/30 dev underlay0
expect_refusal a
[[ -z $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
[[ -z $(ip -n "$a" -o -4 addr show dev underlay0 to 192.0.2.1/32) ]]
ip -n "$a" address add 192.0.2.1/30 dev underlay0
apply "$a" a 1

echo "Restore a missing CBC/HMAC inbound SA without resetting the outbound SA"
spi=$(state_field 192.0.2.2 spi)
out=$(state_field 192.0.2.1 packets)
ip -n "$a" xfrm state delete src 192.0.2.2 dst 192.0.2.1 proto esp spi "$spi"
apply "$a" a 1
[[ $(state_field 192.0.2.2 spi) == "$spi" ]]
[[ $(state_field 192.0.2.1 packets) -gt $out ]]
apply "$b" b 1

echo "Exchange TCP data over the recovered ESP tunnel and verify both counters"
out=$(state_field 192.0.2.1 packets)
inbound=$(state_field 192.0.2.2 packets)
timeout 15 ip netns exec "$b" python3 - "$tmp/ready" <<'PY' &
import pathlib, socket, sys
with socket.socket() as listener:
    listener.bind(('10.20.0.2', 29817))
    listener.listen(1)
    pathlib.Path(sys.argv[1]).touch()
    conn, addr = listener.accept()
    with conn:
        assert addr[0] == '10.20.0.1'
        assert conn.makefile('rb').read(8192) == b'A' * 8192
        conn.sendall(b'B' * 8192)
PY
server=$!
for i in {1..60}; do [[ -e "$tmp/ready" ]] && break; sleep 0.1; done
[[ -e "$tmp/ready" ]]
timeout 10 ip netns exec "$a" python3 - <<'PY'
import socket
with socket.create_connection(('10.20.0.2', 29817), timeout=6, source_address=('10.20.0.1', 0)) as conn:
    conn.sendall(b'A' * 8192)
    assert conn.makefile('rb').read(8192) == b'B' * 8192
PY
wait "$server"
[[ $(state_field 192.0.2.1 packets) -gt $out && $(state_field 192.0.2.2 packets) -gt $inbound ]]

echo "Refuse a conflicting interface and preserve its identity"
ip -n "$a" link delete imtest0
ip -n "$a" link add imtest0 type dummy
before=$(ip -n "$a" -o -d link show dev imtest0)
expect_refusal a
[[ $(ip -n "$a" -o -d link show dev imtest0) == "$before" ]]
kill -INT "$control_pid"
wait "$control_pid"
awk '/packets transmitted/ {print "Control tunnel packets sent", $1, "received", $4; ok=($1>=4 && $4==$1)} END {exit !ok}' "$tmp/control"
echo "PASS: ESP targeted recovery, SA continuity and conflict protection"
