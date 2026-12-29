#!/bin/sh
# In a throwaway Linux guest only, after test database initialization, before serve.
# The browser test checks one real pair without external routes or real data.
set -eu
test "${IMONITOR_ACCEPT_DISPOSABLE:-}" = 1
test -x /qa/panel
test -f /tmp/test.db
test -z "$(ip route show default)"
test -d /sys/class/net/lo
umask 077
modprobe veth
modprobe ip_gre
ip netns add im-br-peer
ip link add brqa0 type veth peer name brqa1
ip link set brqa1 netns im-br-peer
ip addr add 192.0.2.1/30 dev brqa0
ip link set brqa0 up
peer() { ip netns exec im-br-peer "$@"; }
peer ip link set lo up
peer ip addr add 192.0.2.2/30 dev brqa1
peer ip link set brqa1 up
ip tunnel add qa-gre0 mode gre local 192.0.2.1 remote 192.0.2.2
peer ip tunnel add qa-gre1 mode gre local 192.0.2.2 remote 192.0.2.1
ip addr add 10.73.0.1/30 dev qa-gre0
peer ip addr add 10.73.0.2/30 dev qa-gre1
ip link set qa-gre0 up
peer ip link set qa-gre1 up
ping -q -c 2 -W 2 -I qa-gre0 10.73.0.2
peer ping -q -c 2 -W 2 -I qa-gre1 10.73.0.1

# Read a fresh fixture credential into both endpoints without using argv, stdout or logs.
token=$(mktemp /tmp/gre-token.XXXXXX)
head -c 48 /dev/urandom | base64 >"$token"
sqlite3 -bail /tmp/test.db <<SQL
INSERT INTO checks(check_id,label,kind,enabled,public_visible,check_json,created_at_unix,updated_at_unix)
VALUES ('gre-sample','Lab GRE','tunnel',1,0,
json_object('kind','tunnel','id','gre-sample','protocol','gre','auto_create_interface',json('false'),
            'interface','qa-gre0','local_outer','192.0.2.1','outer_remote','192.0.2.2',
            'inner_local_cidr','10.73.0.1/30','inner_probe','10.73.0.2','interval_secs',15,
            'speedtest_token',rtrim(CAST(readfile('$token') AS TEXT),char(10))),
unixepoch(),unixepoch());
SQL
peer /qa/panel speedtest-server --bind 10.73.0.2:5201 --peer 10.73.0.1 --token-file "$token" --lifetime 300 &
peer /qa/panel speedtest-server --bind 192.0.2.2:5201 --peer 192.0.2.1 --token-file "$token" --lifetime 300 &
echo 'Guest GRE pair online, test listeners available for 300 seconds.'
