# Nebula point-to-point tunnels

Nebula authenticates each peer with a certificate and creates an encrypted UDP overlay. iMonitor runs one foreground process per enabled managed interface. Each pair has a dedicated CA, a static peer map, and a firewall that allows only the opposite inner IP. Discovery, relays, DNS service, administrative SSH and subnet advertisements are disabled. The two hosts have symmetric roles.

## Requirements

- On each Linux endpoint install the upstream [Nebula release](https://github.com/slackhq/nebula/releases) for the host architecture, or the distribution's `nebula` package. Use a maintained, patched 1.9 or 1.10 release. Check `nebula -version` before enabling a tunnel. The binary must be available to the iMonitor service.
- Provide `/dev/net/tun`, network administration privileges, iproute2 and iputils. Allow UDP 4242 from the other endpoint's outer IPv4 address only, or permit the selected listening port. Each endpoint's `transport_port` must equal the other's `listen_port`.
- Reserve both usable addresses of an unused RFC 1918 IPv4 `/30`. Nebula installs this route from its signed certificate. Avoid overlap with host addresses, LANs, other tunnels and underlay routes.
- On an offline provisioning machine use Bash, coreutils, and `nebula-cert` from the same Nebula release. Verify the published release checksum before installing any binary. Keep host clocks synchronized.

## Issue and install credentials

In a root-only directory on the provisioning machine run the following from the repository, substituting your own unused address pair. The output directory must be new. Use an encrypted working volume or private memory-backed storage.

```sh
sudo bash scripts/provision-nebula.sh neb0 /run/neb0-pair 10.201.0.1/30 10.201.0.2/30
```

The script creates a new restricted CA, signs and verifies two one-year endpoint certificates, then removes the signing key. It requests v1 certificates for compatibility across Nebula 1.9 and 1.10. Each bundle contains `ca.crt`, `host.crt`, `host.key` and `binding`. The last file binds the interface, both addresses, a bundle checksum and a renewal deadline. Do not edit it. The daemon verifies the certificates and keys.

Transfer **only** `a/` to the first host and **only** `b/` to the second over an authenticated encrypted channel with verified host identities. Stage the contents of the applicable directory in a fresh, root-only `/run/neb0-input` on each node. As root, run on both hosts in a trusted filesystem with no symbolic links in the destination path.

```sh
set -eu
umask 077
cd /run/neb0-input
nebula-cert verify -ca ca.crt -crt host.crt
install -d -o root -g root -m 0700 /etc/imonitor/peers/nebula
dest=/etc/imonitor/peers/nebula/neb0
mkdir -m 0700 "$dest"
install -o root -g root -m 0600 ca.crt host.crt host.key binding "$dest/"
```

Remove temporary copies after verifying both installations. Never paste private keys into iMonitor, shell arguments, documentation or tickets.

## Mirrored check definitions

Replace the example documentation addresses with reachable, distinct IPv4 addresses assigned to the two hosts. Use the provisioned interface name and exact inner IPs on each side.

**Endpoint a**

```json
{
  "kind": "tunnel", "id": "nebula-a", "protocol": "nebula",
  "interface": "neb0", "auto_create_interface": true,
  "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
  "inner_local_cidr": "10.201.0.1/30", "inner_probe": "10.201.0.2",
  "listen_port": 4242, "transport_port": 4242, "mtu": 1300
}
```

**Endpoint b**

```json
{
  "kind": "tunnel", "id": "nebula-b", "protocol": "nebula",
  "interface": "neb0", "auto_create_interface": true,
  "local_outer": "192.0.2.2", "outer_remote": "192.0.2.1",
  "inner_local_cidr": "10.201.0.2/30", "inner_probe": "10.201.0.1",
  "listen_port": 4242, "transport_port": 4242, "mtu": 1300
}
```

## Verify and maintain

Enable both checks. From a, verify `ip route get 10.201.0.2` selects `neb0`, then run `ping -I neb0 -c 3 10.201.0.2`. Reverse the addresses on b. Confirm RX and TX counters increase with `ip -s link show dev neb0`. For a native TCP test, set the same unique test token and inner test port on both endpoints. Restrict application ports at the host firewall because the two authenticated inner addresses can exchange all protocols.

If startup fails, check the installed version, interface collision, service executable search path, credentials directory owner and permissions, and `nebula-cert verify -ca ca.crt -crt host.crt` from the credentials directory. If the TUN is present but probes fail, check clocks, UDP rules, peer addresses and the common MTU. Use `nebula-cert print -path host.crt` to inspect certificate validity locally.

Schedule replacement well before the deadline printed during provisioning. iMonitor refuses new sessions from the bundle one hour before expiry. Nebula disconnects peers with invalid certificates. To rotate, generate fresh bundles, disable both checks, preserve the previous root-only directories for rollback, install each replacement into a new directory at the original path and re-enable both checks. Verify traffic in both directions. Reissue both bundles after a suspected compromise or a change of inner addresses or interface name. Retire old credentials securely once rollback is no longer needed.
