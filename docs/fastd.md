# fastd point-to-point tunnels

The fastd adapter connects two Linux TUN devices using UDP. Both ends initiate handshakes and accept handshakes only from the configured IP and port. Each end pins the other end's public key. The sole data method is the [upstream recommendation for authenticated encryption](https://fastd.readthedocs.io/en/stable/manual/methods.html), `salsa2012+umac`, with the `ec25519-fhmqvc` handshake. Use fixed IPv4 endpoints with stable UDP mappings. This configuration disables peer roaming.

## Prepare the hosts

Use fastd v22 or newer with the specified encryption method enabled. Debian 12 provides the `fastd` 22-4 package. On both peers run

```sh
sudo apt-get install fastd iproute2 iputils-ping
fastd --version
test -c /dev/net/tun
```

The iMonitor service needs access to the TUN device and permission to configure interfaces. Keep the chosen interface name free. Allow UDP 10000 from the opposite outer IPv4 address on each host. A separate fastd service on that port would conflict with iMonitor. The addresses below are documentation examples. Replace the outer addresses with the ones actually assigned to your hosts.

## Generate the identities

On a trusted Linux provisioning host with fastd installed, use a fresh directory under a root-only parent. The script uses fastd's own random key generator and public-key derivation.

```sh
sudo bash scripts/provision-fastd.sh fd0 /root/fd0-pair 10.201.0.1/30 10.201.0.2/30
```

Transfer **only** `/root/fd0-pair/a` to the lower outer address and **only** `/root/fd0-pair/b` to the higher outer address over a host-key-verified SSH connection or an authenticated secret store. Place the respective bundle under `/root/fd0-incoming` on each host. Each contains a local `secret.key` and the other host's `peer.pub`. Keep both files out of the panel, exports and support logs.

On each peer, as root, install that peer's bundle once. The final directory must be new.

```sh
set -eu
umask 077
dest=/etc/imonitor/peers/fastd/fd0
install -d -m 0700 /etc/imonitor/peers/fastd
mkdir -m 0700 "$dest"
install -m 0600 /root/fd0-incoming/secret.key /root/fd0-incoming/peer.pub "$dest/"
```

Keep these credentials in place across service restarts and upgrades. Protect backups of the peer directories and retire staging copies after verifying the connection.

## Configure both ends

Use the following tunnel checks. A transport port targets the remote listener. To use different UDP ports, mirror the listening and transport ports across the pair. Match the MTU on both ends. For IPv4 TUN with this method, [allow 52 bytes for encapsulation](https://fastd.readthedocs.io/en/stable/manual/mtu.html).

**Host A**

```json
{
  "kind": "tunnel", "id": "fastd-a", "protocol": "fastd",
  "interface": "fd0", "auto_create_interface": true,
  "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
  "listen_port": 10000, "transport_port": 10000,
  "inner_local_cidr": "10.201.0.1/30", "inner_probe": "10.201.0.2",
  "mtu": 1360, "ip_version": "ipv4", "interval_secs": 60
}
```

**Host B**

```json
{
  "kind": "tunnel", "id": "fastd-b", "protocol": "fastd",
  "interface": "fd0", "auto_create_interface": true,
  "local_outer": "192.0.2.2", "outer_remote": "192.0.2.1",
  "listen_port": 10000, "transport_port": 10000,
  "inner_local_cidr": "10.201.0.2/30", "inner_probe": "10.201.0.1",
  "mtu": 1360, "ip_version": "ipv4", "interval_secs": 60
}
```

## Verify and maintain the connection

On host A run `ip route get 10.201.0.2`, `ping -I fd0 -c 3 10.201.0.2` and `ip -s link show fd0`. Repeat on B targeting `10.201.0.1`. Require replies in both directions and advancing counters. An idle persistent interface can exist before a handshake succeeds. For a native speed test set a separate, matching random speed-test token on both peers and allow the test port only over the inner path.

If startup fails, check the fastd version, compiled methods, UDP port conflicts and the credentials directory's root ownership and permissions. If the interface appears but probes time out, check the paired bundles, firewall, port mappings and inner addresses. A NAT that changes the source port can prevent authentication. Keep peer address verification enabled.

To rotate, prepare a fresh pair, disable both checks, and wait for the supervised processes to exit. Replace both credential directories with the new bundles, re-enable the checks and repeat the probes. If verification fails, disable the checks before restoring both previous directories. Delete stored keys only after confirming that the interface and credentials have been retired.

To exercise the installed fastd configuration parser on a disposable Linux system, run

```sh
IMONITOR_SKIP_BPF_BUILD=1 cargo test --locked --bin iranmonitor_node verify_generated_config_with_fastd -- --ignored
```

This test generates transient credentials and invokes `fastd --verify-config`. It does not open a tunnel. Use the two-peer checks above to prove forwarding.
