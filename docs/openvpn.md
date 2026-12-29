# OpenVPN on a managed pair

Use this adapter for an encrypted IPv4 link between two fixed Linux peers.
It runs one foreground OpenVPN process per managed check. The lower outer
IPv4 address takes the TLS server role. Both peers initiate UDP communication
and authenticate each other. There is no shared multi-client server.

## Requirements

Install the community OpenVPN 2.x package, version 2.6 or later, built with
OpenSSL 1.1.1 or newer and TLS 1.3. The provisioning machine also needs Bash
and the OpenSSL CLI. On Debian 12 and Ubuntu 24.04, use
`apt-get install openvpn openssl iproute2 iputils-ping`. On other releases,
check the available version before installation. OpenVPN 2.5 and OpenVPN
3 clients cannot run this configuration. Do not start a standalone systemd
instance for the same tunnel.

The node needs access to `/dev/net/tun` and permission to administer its
network namespace. Allow UDP port 1194 from the other outer address only on
each host. If you change ports, each `listen_port` must equal the opposite
`transport_port` (1024–65535). Use fixed peer addresses, without port
translation. Choose a dedicated private IPv4 /30 for the two inner hosts.
Check that both clocks are synchronized and the inner IPs are free.

## Pair the endpoints

Run once as root on a trusted provisioning machine. Use a private working
directory on tmpfs and a new destination for each pair.

```sh
umask 077
bash scripts/provision-openvpn.sh ovpn0 /run/ovpn-pair 10.201.0.1/30 10.201.0.2/30
```

The script creates a one-use ECDSA P-256 CA, two distinct keys and role-bound
leaf certificates. It removes the signing key and puts the opposite leaf's
SHA-256 fingerprint and a shared OpenVPN TLS control key in each bundle.
The CIDRs identify the intended peers in the output. Set the IPs on the
checks themselves. They are independent of certificate identity.

Transfer only `a/` to the lower outer IPv4 address and only `b/` to the
higher one using an authenticated, encrypted channel with verified host
keys. For example, place the contents of each assigned bundle in a private
root-only directory named `/run/received` on that peer. As root on each
node, run the following for a new installation.

```sh
set -eu
umask 077
dest=/etc/imonitor/peers/openvpn/ovpn0
install -d -m 0700 /etc/imonitor/peers/openvpn
mkdir -m 0700 "$dest"
cd /run/received
openssl verify -purpose "ssl$(cat role)" -CAfile ca.crt node.crt
openssl x509 -in node.crt -checkend 604800 -noout
install -m 0600 ca.crt node.crt node.key peer.sha256 role control.key "$dest/"
```

Check the local `openssl x509 -in node.crt -noout -fingerprint -sha256`
against the opposite peer's `peer.sha256` over the verified channel. Remove
the staging copies securely after installation. Keep the credentials out
of check JSON, tickets, and shell history. Store protected recovery backups
separately from the panel database.

## Configure both checks

Replace the documentation addresses with assigned addresses. Select
OpenVPN in the tunnel form or use these mirrored check definitions.

**Host A**

```json
{
  "kind": "tunnel",
  "id": "ovpn-a",
  "protocol": "openvpn",
  "interface": "ovpn0",
  "auto_create_interface": true,
  "local_outer": "192.0.2.1",
  "outer_remote": "192.0.2.2",
  "inner_local_cidr": "10.201.0.1/30",
  "inner_probe": "10.201.0.2",
  "listen_port": 1194,
  "transport_port": 1194,
  "mtu": 1360
}
```

**Host B**

```json
{
  "kind": "tunnel",
  "id": "ovpn-b",
  "protocol": "openvpn",
  "interface": "ovpn0",
  "auto_create_interface": true,
  "local_outer": "192.0.2.2",
  "outer_remote": "192.0.2.1",
  "inner_local_cidr": "10.201.0.2/30",
  "inner_probe": "10.201.0.1",
  "listen_port": 1194,
  "transport_port": 1194,
  "mtu": 1360
}
```

The adapter uses a managed TUN device with peer addressing. It rejects
pushed routes by running point-to-point without pull and disables OpenVPN
scripts, compression and DCO. This retains a TUN file descriptor for
lifecycle management. The OpenVPN data channel uses AES-GCM. The TLS
channel requires the pair CA, the opposite leaf fingerprint, the expected
certificate name and the matching client or server purpose. Control
packets also use `tls-crypt`. Keepalives run every 10 seconds when idle.
After 60 seconds of silence OpenVPN retries with the TUN device retained.

## Verification and rotation

From A, check `ip route get 10.201.0.2 from 10.201.0.1` and
`ping -I ovpn0 -c 3 10.201.0.2`. Reverse the addresses on B. Confirm
that the route uses `ovpn0` and that `ip -s link show dev ovpn0`
shows advancing counters in both directions. Allow the peer's ICMP echo
requests for a verified inner probe. To measure throughput, provision an
independent, matching native speed-test token and inner TCP port on both
nodes. An existing local device alone does not prove TLS connectivity.

For an unsuccessful deployment, check the assigned role, outer source
route, UDP firewall, TUN availability, file ownership and permissions, and
certificate dates. An unexpected pin mismatch warrants investigation
before exchanging credentials. Do not turn off verification.

Leaf certificates last 365 days. Check remaining validity regularly with
`openssl x509 -in node.crt -checkend 2592000 -noout` in the credential
directory. A nonzero exit warrants action within 30 days. Schedule a
maintenance window, generate a new pair, disable both checks, and replace
both complete directories. Verify permissions, reenable both checks and
repeat the bidirectional tests. If the old pair was compromised or has
expired, keep it disabled even if deployment of the new pair fails.
Retire the root-owned credential directories explicitly when permanently
decommissioning a pair.
