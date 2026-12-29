#!/usr/bin/env bash
# Run on a disposable Linux VM only. Supply the trusted iranmonitor_node test
# binary built by cargo test --locked --bin iranmonitor_node --no-run.
set -Eeuo pipefail
umask 077
export LC_ALL=C

if [[ ${IMONITOR_ACCEPT_DISPOSABLE:-} != 1 || $EUID != 0 || $# != 1 || ! -x ${1:-} ]]; then
    echo "Usage on a disposable guest: sudo env IMONITOR_ACCEPT_DISPOSABLE=1 bash $0 TEST_BINARY" >&2
    exit 64
fi
for tool in ip ping timeout awk python3 cut grep wc; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 64; }
done
binary=$(realpath "$1")
speed_runs=${IMONITOR_ESP_SPEED_RUNS:-0}
[[ $speed_runs =~ ^[0-5]$ ]] || { echo "Set IMONITOR_ESP_SPEED_RUNS to 0 through 5" >&2; exit 64; }
profile=$(dirname "$(realpath "$0")")/../tests/fixtures/esp-underlay.interfaces
real_ip=$(command -v ip)
fixture=runner::tests::linux_kernel_fixture_runtime
tmp=$(mktemp -d /tmp/im-esp-test.XXXXXXXX)
a="im-esp-${tmp##*.}-a" b="im-esp-${tmp##*.}-b"
created=()
cleanup() {
    local ns
    for job in $(jobs -pr); do kill "$job" 2>/dev/null || true; done
    for ns in "${created[@]}"; do ip netns del "$ns" || true; done
    rm -f -- "$tmp/control-a.json" "$tmp/control-b.json" "$tmp/control" "$tmp/ready"
    rm -f -- "$tmp/shared-a.json" "$tmp/shared-b.json"
    rm -f -- "$tmp/speed-token" "$tmp/speed-client" "$tmp/speed-server"
    rm -f -- "$tmp/a.json" "$tmp/b.json" "$tmp/observe.json" "$tmp/result"
    rm -f -- "$tmp/unmanaged.json" "$tmp/ip" "$tmp/writes" "$tmp/hang"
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
# A separate default source remains usable if the configured address or
# preferred-source route disappears. No traffic can exit this veth pair.
ip -n "$a" address add 192.0.2.9/30 dev underlay0
ip -n "$b" address add 192.0.2.10/30 dev underlay0
ip -n "$b" address add 198.51.100.100/32 dev underlay0
ip -n "$b" address add 192.0.2.2/30 dev underlay0
ip -n "$a" address add 192.0.2.5/30 dev underlay0
ip -n "$b" address add 192.0.2.6/30 dev underlay0
for ns in "$a" "$b"; do ip -n "$ns" link set underlay0 up; done
ip -n "$a" route add default dev underlay0 src 192.0.2.9
ordinary() {
    ip netns exec "$a" ping -n -c 1 -W 2 198.51.100.100 >/dev/null
}
prefer_outer() {
    ip -n "$a" route get 192.0.2.2 | grep -F 'src 192.0.2.1 ' >/dev/null
}
# Run the guest's manager only in the synthetic namespace and give it a
# private run directory and empty hook directories. Exclude host services.
manager=0
if [[ -r $profile && -d /etc/network ]] && command -v busybox >/dev/null &&
   command -v unshare >/dev/null && busybox --list | grep -x ifup >/dev/null; then
    manager=1
    echo "Validate the persistent ifupdown profile on boot $(cat /proc/sys/kernel/random/boot_id)"
    sha256sum "$profile" | cut -d' ' -f1
else
    echo "SKIP BusyBox ifupdown profile reload (needs fixture, BusyBox ifup, unshare and /etc/network)"
fi
restore_underlay() {
    if ((manager)); then
        ip netns exec "$a" unshare -m sh -eu -c '
            mount --make-rprivate /
            mount -t tmpfs tmpfs /run
            mount -t tmpfs tmpfs /etc/network
            mkdir -p /run/network /etc/network/if-pre-up.d /etc/network/if-up.d \
                /etc/network/if-down.d /etc/network/if-post-down.d
            busybox ifup -n -f -i "$1" underlay0 >/dev/null 2>&1
            busybox ifup -f -i "$1" underlay0
        ' sh "$profile"
    else
        ip -n "$a" address replace 192.0.2.1/32 dev underlay0
        ip -n "$a" route replace 192.0.2.2/32 dev underlay0 src 192.0.2.1
    fi
    prefer_outer
    ordinary
}
restore_underlay
if ((manager)); then
    ip netns exec "$a" unshare -m sh -eu -c '
        mount --make-rprivate /
        mount -t tmpfs tmpfs /run
        mount -t tmpfs tmpfs /etc/network
        mkdir -p /run/network /etc/network/if-down.d /etc/network/if-post-down.d
        busybox ifdown -f -i "$1" underlay0
    ' sh "$profile"
    ordinary
    [[ -z $(ip -n "$a" -o -4 addr show dev underlay0 to 192.0.2.1/32) ]]
    restore_underlay
    echo "PASS BusyBox ifupdown reload and real source selection"
fi

python3 - "$tmp" <<'PY'
import json, pathlib, secrets, sys
secret = secrets.token_hex(32)
control_secret = secrets.token_hex(32)
shared_secret = secrets.token_hex(32)
(pathlib.Path(sys.argv[1]) / 'speed-token').write_text(secrets.token_hex(32))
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
    shared = dict(config, id=f'accept-shared-{side}', interface='imtest2',
                  inner_local_cidr=f'10.22.0.{local}/30', inner_probe=f'10.22.0.{peer}',
                  tunnel_key=shared_secret)
    (pathlib.Path(sys.argv[1]) / f'shared-{side}.json').write_text(json.dumps(shared))
    if side == 'a':
        (pathlib.Path(sys.argv[1]) / 'unmanaged.json').write_text(
            json.dumps(dict(config, auto_create_interface=False)))
        config['esp_watchdog'] = False
        (pathlib.Path(sys.argv[1]) / 'observe.json').write_text(json.dumps(config))
PY

# Observe write attempts independently of the Rust diagnostics. Never record
# arguments or stdin. Key material stays in the private ip batch pipe.
cat > "$tmp/ip" <<'SH'
#!/bin/sh
case " $* " in
    *" add "*|*" set "*|*" del "*|*" delete "*|*" change "*|*" replace "*|*" flush "*|*" -batch "*)
        echo 1 >> "$WRITES";;
esac
if [ "$FAULT" = hung ]; then
    echo $$ > "$HANG"
    exec sleep 30
fi
exec "$REAL_IP" "$@"
SH
chmod 0700 "$tmp/ip"
clock_cs() {
    local now unused
    read -r now unused </proc/uptime
    elapsed_cs=$((10#${now/./}))
}
# Successful setup checks twice. Count mutations across BOTH passes, then
# require zero on the second pass inside the Rust fixture too. A refusal
# exercises one complete monitor check. Elapsed times include process startup.
apply() {
    local ns=$1 side=$2 probe=$3 expected=${4:-} reason=${5:-} name=${6:-$2}
    local -a env_args=()
    local started actual status=0
    if [[ -n $expected ]]; then env_args+=("IMONITOR_EXPECT_ESP_REPAIRS=$expected"); fi
    if [[ -n $reason ]]; then env_args+=("IMONITOR_EXPECT_ESP_REFUSAL=$reason"); fi
    : > "$tmp/writes"
    clock_cs
    started=$elapsed_cs
    timeout -k 3 30 ip netns exec "$ns" env IMONITOR_KERNEL_CHECK_FILE="$tmp/$side.json" \
        IMONITOR_EXPECT_PEER="$probe" PATH="$tmp:$PATH" REAL_IP="$real_ip" WRITES="$tmp/writes" \
        FAULT="$reason" HANG="$tmp/hang" "${env_args[@]}" "$binary" --ignored --exact "$fixture" \
        >"$tmp/result" 2>&1 || status=$?
    clock_cs
    actual=$(wc -l < "$tmp/writes")
    echo "ESP trial=$name elapsed_ms=$(( (elapsed_cs-started)*10 )) ip_writes=$actual"
    if ((status)) || ! grep -q 'test result: ok. 1 passed' "$tmp/result"; then
        echo "ESP fixture failed ($name, exit $status)" >&2
        # Allow only the source location, never a panic message or details.
        grep -Eo 'src/[a-zA-Z0-9_/]+[.]rs:[0-9]+:[0-9]+' "$tmp/result" >&2 || true
        return 1
    fi
    if [[ -n $expected && $actual != "$expected" ]]; then
        echo "Expected $expected IP mutations including retries, got $actual" >&2
        return 1
    fi
}
trap 'echo "ESP acceptance failed at line $LINENO" >&2' ERR
expect_refusal() {
    apply "$a" "$1" 0 0 "$2" "$1-$2"
}

echo "Provision and verify the protected path"
apply "$a" a 0
apply "$b" b 0
apply "$b" b 1
apply "$a" a 1 0 "" clean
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
# namespace contains only synthetic peers. Never dump XFRM key bytes.
state_field() {
    local filter=${primary_out_spi:-}
    if [[ $1 == 192.0.2.2 ]]; then filter=${primary_in_spi:-}; fi
    ip -n "$a" -s xfrm state list nokeys | awk -v src="$1" -v field="$2" -v filter="$filter" '
        $1=="src" { matched=($2==src); spi="" }
        matched && $1=="proto" && $2=="esp" && $3=="spi" { spi=$4; sub(/\([0-9]+\)$/, "", spi) }
        matched && spi && (!filter || spi==filter) && $1 ~ /^[0-9]+\(bytes\),$/ && $2 ~ /^[0-9]+\(packets\)$/ {
            sub(/\(bytes\),$/, "", $1)
            sub(/\(packets\)$/, "", $2)
            print (field=="spi" ? spi : (field=="bytes" ? $1 : $2))
            count++
        }
        END { if (count != 1) exit 1 }
    '
}
primary_out_spi=$(state_field 192.0.2.1 spi)
primary_in_spi=$(state_field 192.0.2.2 spi)
out=$(state_field 192.0.2.1 packets)
inbound=$(state_field 192.0.2.2 packets)
(( out >= 4 && inbound >= 4 ))
policy=(dir out src 10.20.0.1/32 dst 10.20.0.2/32 if_id "$if_id")
echo "Restore one missing outbound policy without resetting either SA"
ip -n "$a" xfrm policy delete "${policy[@]}"
apply "$a" a 1 1 "" policy-repair
ip -n "$a" xfrm policy get "${policy[@]}" >/dev/null
[[ $(state_field 192.0.2.1 packets) -gt $out ]]
[[ $(state_field 192.0.2.2 packets) -gt $inbound ]]

echo "Restore the inner host route and recover a down link"
ip -n "$a" -4 route del 10.20.0.2/32 dev imtest0
expect_refusal observe observe
expect_refusal unmanaged unmanaged
expect_refusal a hung
[[ -s "$tmp/hang" ]]
for i in {1..30}; do [[ -e /proc/$(cat "$tmp/hang") ]] || break; sleep 0.1; done
[[ ! -e /proc/$(cat "$tmp/hang") ]]
[[ -z $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
apply "$a" a 1 1 "" route-repair
[[ -n $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
ip -n "$a" link set imtest0 down
# Linux may retire the non-kernel peer route on a link transition.
link_writes=1
[[ -n $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]] || link_writes=2
apply "$a" a 1 "$link_writes" "" link-repair

echo "Recover a lost inner address and configured MTU without replacing the interface"
index=$(ip -n "$a" -o link show imtest0 | cut -d: -f1)
ip -n "$a" address del 10.20.0.1/30 dev imtest0
ip -n "$a" link set imtest0 mtu 1300
# Removing the last IPv4 address can also remove the peer host route.
# Inspect drift before recovery so only actually missing objects count.
address_writes=2
peer_route=$(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0)
[[ -n $peer_route ]] || address_writes=3
apply "$a" a 1 "$address_writes" "" mtu-and-address-repair
[[ $(ip -n "$a" -o link show imtest0 | cut -d: -f1) == "$index" ]]
[[ $(state_field 192.0.2.1 packets) -gt $out ]]

echo "Keep local associations intact when the peer stops answering"
out=$(state_field 192.0.2.1 packets)
ip -n "$b" link set imtest0 down
apply "$a" a silent 0 "" silent-peer
[[ $(state_field 192.0.2.1 packets) -gt $out ]]
ip -n "$b" link set imtest0 up
apply "$b" b 1
apply "$a" a 1

echo "Add a second protected pair sharing both outer addresses"
apply "$a" shared-a 0
apply "$b" shared-b 1
apply "$a" shared-a 1 0 "" shared-healthy
shared_index=$(ip -n "$a" -o link show imtest2 | cut -d: -f1)

echo "Refuse writes during host address loss, then recover after the host restores it"
ip -n "$a" -4 route del 10.20.0.2/32 dev imtest0
ip -n "$a" address del 192.0.2.1/32 dev underlay0
ordinary
expect_refusal a outer-address
expect_refusal shared-a outer-address
[[ -z $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
[[ -z $(ip -n "$a" -o -4 addr show dev underlay0 to 192.0.2.1/32) ]]
restore_underlay
apply "$a" a 1 1 "" address-restored
apply "$a" shared-a 1 0 "" shared-address-restored

echo "Refuse writes if the peer route selects the wrong source despite successful bound lookup"
ip -n "$a" -4 route del 10.20.0.2/32 dev imtest0
ip -n "$a" -4 route del 192.0.2.2/32 dev underlay0
ordinary
ip -n "$a" -4 route get 192.0.2.2 | grep -F 'src 192.0.2.9 ' >/dev/null
ip -n "$a" -4 route get 192.0.2.2 from 192.0.2.1 | grep -F 'dev underlay0 ' >/dev/null
expect_refusal a outer-source
expect_refusal shared-a outer-source
[[ -z $(ip -n "$a" -4 route show exact 10.20.0.2/32 dev imtest0) ]]
restore_underlay
apply "$a" a 1 1 "" source-restored
apply "$a" shared-a 1 0 "" shared-source-restored
[[ $(ip -n "$a" -o link show imtest0 | cut -d: -f1) == "$index" ]]
[[ $(ip -n "$a" -o link show imtest2 | cut -d: -f1) == "$shared_index" ]]

echo "Restore a missing CBC/HMAC inbound SA without resetting the outbound SA"
spi=$(state_field 192.0.2.2 spi)
out=$(state_field 192.0.2.1 packets)
ip -n "$a" xfrm state delete src 192.0.2.2 dst 192.0.2.1 proto esp spi "$spi"
apply "$a" a 1 1 "" sa-repair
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
sent=$(( $(state_field 192.0.2.1 packets) - out ))
received=$(( $(state_field 192.0.2.2 packets) - inbound ))
((sent>0 && received>0))
echo "ESP TCP bytes_sent=8192 bytes_received=8192 esp_tx_packets_delta=$sent esp_rx_packets_delta=$received"

# Compare the same one-second, one-stream workload on the two native TCP
# versions. UDP is separately capped at 4 Mbps. Check kernel SA byte deltas
# after each pair so unrelated traffic cannot be mistaken for this test.
speed_trial() {
    echo 'Run native speed sessions and verify the directional ESP byte deltas'
    local speed_fixture=esp_speed::recovered_path
    local pass=$1 mode pid tx rx
    local -a cases=(tcp-v1 tcp-v2 udp-v2)
    if ((pass % 2 == 0)); then cases=(tcp-v2 tcp-v1 udp-v2); fi
    local -a args=("IMONITOR_TEST_TOKEN_FILE=$tmp/speed-token")
    ip -n "$a" route get 10.20.0.2 from 10.20.0.1 | grep -F 'dev imtest0 ' >/dev/null
    ip -n "$b" route get 10.20.0.1 from 10.20.0.2 | grep -F 'dev imtest0 ' >/dev/null
    timeout -k 2 42 ip netns exec "$b" env "${args[@]}" IMONITOR_ESP_SPEED_CASE=server \
        "$binary" --ignored --exact "$speed_fixture" --nocapture >"$tmp/speed-server" 2>&1 &
    pid=$!
    for i in {1..50}; do
        if grep -q 'ESP fixture listener ready' "$tmp/speed-server"; then break; fi
        sleep 0.1
    done
    grep -q 'ESP fixture listener ready' "$tmp/speed-server"
    for mode in "${cases[@]}"; do
        tx=$(state_field 192.0.2.1 bytes)
        rx=$(state_field 192.0.2.2 bytes)
        timeout -k 2 15 ip netns exec "$a" env "${args[@]}" IMONITOR_ESP_SPEED_CASE="$mode" \
            "$binary" --ignored --exact "$speed_fixture" --nocapture >"$tmp/speed-client" 2>&1 || {
            echo "ESP speed test failed ($mode)" >&2
            grep -Eo 'src/[a-zA-Z0-9_/]+[.]rs:[0-9]+:[0-9]+' "$tmp/speed-client" >&2 || true
            return 1
        }
        tx=$(( $(state_field 192.0.2.1 bytes) - tx ))
        rx=$(( $(state_field 192.0.2.2 bytes) - rx ))
        python3 - "$tmp/speed-client" "$pass" "$mode" "$tx" "$rx" <<'PY'
import json, math, sys
path, run, mode, tx, rx = sys.argv[1:]
with open(path) as log:
    rows = [json.loads(s.split(" ", 1)[1]) for s in log if s.startswith("ESP_RESULT ")]
if len(rows) != 2:
    raise SystemExit("Missing native speed results")
for row, direction, counter in zip(rows, ("upload", "download"), (int(tx), int(rx))):
    if row["direction"] != direction or row["case"] != mode or not 0 < row["bytes"] <= counter:
        raise SystemExit("Payload was not accounted for by the expected ESP association")
    if not math.isclose(row["mbps"], row["bytes"] * 8 / row["seconds"] / 1e6):
        raise SystemExit("Inconsistent native speed accounting")
    print("ESP speed", json.dumps(dict(row, run=int(run), esp_bytes=counter), sort_keys=True))
PY
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}
if ((speed_runs == 0)); then
    echo "SKIP native speed sessions (set IMONITOR_ESP_SPEED_RUNS=1 to enable)"
fi
for ((run=1; run<=speed_runs; run++)); do speed_trial "$run"; done

echo "Refuse a conflicting interface and preserve its identity"
ip -n "$a" link delete imtest0
ip -n "$a" link add imtest0 type dummy
before=$(ip -n "$a" -o -d link show dev imtest0)
expect_refusal a conflict
[[ $(ip -n "$a" -o -d link show dev imtest0) == "$before" ]]
kill -INT "$control_pid"
wait "$control_pid"
awk '/packets transmitted/ {print "Control tunnel packets sent", $1, "received", $4; ok=($1>=4 && $4==$1)} END {exit !ok}' "$tmp/control"
echo "Validate the three-failure suspension, read-only inspections and bounded command supervision"
for regression in \
    runner::esp_watchdog::tests::three_failed_repairs_suspend_writes_until_verified_recovery \
    guarded_ip::tests::hung_child_trips_breaker_then_recovers \
    guarded_ip::tests::pipe_deadline_keeps_slot_until_reader_finishes
do
    timeout -k 3 20 "$binary" --exact "$regression" >"$tmp/result" 2>&1
    grep -q 'test result: ok. 1 passed' "$tmp/result"
    echo "PASS $regression"
done
echo "PASS: ESP targeted recovery, SA continuity and conflict protection"
