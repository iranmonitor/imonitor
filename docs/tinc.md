# tinc point-to-point links

The Linux adapter starts a dedicated foreground `tincd` and attaches its TUN
device to two IPv4 addresses. The higher outer IPv4 address initiates the TCP
control connection. Each end binds its configured local IPv4 address and port
for both TCP and UDP. Permit only the declared peer on those ports. The default
is 655. Use matching explicit ports if another tinc service already uses 655.

## Requirements

- Linux with `/dev/net/tun`, `iproute2`, `ping`, and permission to create a TUN.
- Security-maintained **tinc 1.1pre18 or newer in the 1.1 series**, including
  `tinc` and `tincd`. Check both with `--version`. Upstream labels the 1.1
  series prerelease. Qualify the particular build on disposable peers before
  deployment. Alpine 3.22 community calls this package `tinc-pre`. A distribution
  offering only 1.0 needs a separately approved 1.1 package. Avoid replacing an
  existing 1.0 service as part of installation.
- Bash and coreutils on the offline provisioning machine.

[SPTPS](https://www.tinc-vpn.org/documentation-1.1/) authenticates each end
using pinned Ed25519 keys and negotiates ephemeral session keys. The adapter
sets `ExperimentalProtocol = yes`, the upstream name for SPTPS. It supplies
neither RSA credentials nor an invitation key. Only the two known
identities and two exact /32 host routes enter the generated config. The
daemon cannot learn additional subnets from a peer. Compression, multicast
discovery, UPnP and forwarding to additional peers are disabled. An independent
system tinc service must leave this interface to iMonitor.

## Create the pair

In a trusted root shell on the provisioning machine, choose a fresh directory
on a private filesystem. The script makes two independent Ed25519 identities.
It creates no interfaces, opens no listeners and makes no remote changes.

```sh
umask 077
bash scripts/provision-tinc.sh tnc0 /run/tnc-pair 10.201.0.1/30 10.201.0.2/30
```

Transfer only directory `a` to the lower outer IPv4 host and directory `b` to
the higher one over a confidential, host-key-verified channel. Protect the
private files during transfer. Place each host's own directory at
`/run/tnc-bundle` and run the following on that host as root on first install.

```sh
set -eu
umask 077
base=/etc/imonitor/peers/tinc
mkdir -p "$base"
mkdir -m 0700 "$base/tnc0"
for file in role own.pub peer.pub ed25519_key.priv; do
    install -o root -g root -m 0600 "/run/tnc-bundle/$file" "$base/tnc0/$file"
done
```

Keep the credential path root-owned and free of symbolic links. Confirm that
the SHA-256 digest of `own.pub` on each end matches that of `peer.pub` on the
other over an independent authenticated channel. Never display or transfer
`ed25519_key.priv` to the opposite node. Dispose of staging copies after
verification. The configuration below contains no credentials.

### Lower outer IPv4 address, bundle a

```json
{
  "kind": "tunnel", "id": "tinc-a", "protocol": "tinc", "interface": "tnc0",
  "auto_create_interface": true, "ip_version": "ipv4",
  "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
  "inner_local_cidr": "10.201.0.1/30", "inner_probe": "10.201.0.2",
  "listen_port": 655, "transport_port": 655, "mtu": 1360
}
```

### Higher outer IPv4 address, bundle b

```json
{
  "kind": "tunnel", "id": "tinc-b", "protocol": "tinc", "interface": "tnc0",
  "auto_create_interface": true, "ip_version": "ipv4",
  "local_outer": "192.0.2.2", "outer_remote": "192.0.2.1",
  "inner_local_cidr": "10.201.0.2/30", "inner_probe": "10.201.0.1",
  "listen_port": 655, "transport_port": 655, "mtu": 1360
}
```

## Verify, troubleshoot and rotate

Substitute real addresses on the managed endpoints. Confirm the host route
selects the dedicated interface with `ip route get 10.201.0.2` on a, then
`ping -I tnc0 -c 3 10.201.0.2`. Reverse the addresses on b. Check that RX and
TX increase with `ip -s link show dev tnc0`. A TUN interface by itself cannot
establish that the peer authenticated. Configure the native speed test
separately with its own independent shared token on the two inner endpoints.

For startup errors check the version, TUN access, bundle role, owner and
modes, name collisions, and TCP/UDP port conflicts. For a quiet peer check
the pins, both firewall directions, and inner ICMP rules. Never switch to
legacy authentication to recover connectivity.

To rotate, generate a fresh pair and verify both new pins. Disable the two
checks and wait for their processes to stop. Preserve the old bundles in
private rollback storage, replace the two per-interface directories and
enable both checks. Repeat the bidirectional checks. If necessary, stop both
ends and restore the previous pair together. Revoke a compromised identity by
removing its pin from the opposite host while that tunnel is disabled.
Administrators own the credential directories and should retire them after
deleting the corresponding checks.
