# Yggdrasil private pair

Use this mode to carry IPv6 between two Linux hosts over one TCP connection. It runs a dedicated Yggdrasil node per endpoint with multicast discovery, public peers and the admin socket disabled. Both ends pin the opposite Ed25519 identity. The lower outer IPv4 address listens for a TLS connection, the higher address initiates it.

## Requirements

- Install the [official Yggdrasil package](https://yggdrasil-network.github.io/installation.html) on both hosts and the provisioning machine. Use a current, patched 0.5 release **at least 0.5.5** with `-publickey`, `-exportkey` and `-address`. Confirm with `yggdrasil -version`. A distribution's older 0.4 package is incompatible.
- Provide Bash, Linux IPv6 support, a working `/dev/net/tun`, iproute2 and iputils ping. The iMonitor service needs network administration privileges. Disable automatic package service startup **on a fresh dedicated host** before installation. Leave any existing independently managed service alone.
- Use a separate host or network namespace if another local service uses `200::/7`. Yggdrasil installs that connected route for the whole overlay. Use one managed pair per network namespace. Check `ip -6 route show 200::/7` before deployment.
- Ensure the initiating host's route to its peer selects the configured local IPv4 source. Restrict TCP 9443 on the lower-address host to the other outer IPv4 address. Allow ICMPv6 and the intended application ports on the TUN interface only from the opposite generated node. Link identity pinning alone does not restrict application traffic from a routed overlay.

## Provision the identities

Run once as root in a private, trusted working directory. The target must be new. The script sends no network traffic and prints only public addresses.

```sh
bash scripts/provision-yggdrasil.sh ygg0 pair
```

The script writes separate directories `pair/a` and `pair/b`, each containing that endpoint's private `node.key` and its peer's public `peer.pub`. Files `pair/a.ip` and `pair/b.ip` contain the generated IPv6 addresses. The keys determine those addresses. Do not substitute manually chosen subnets.

Deliver only directory `a` to the lower outer IPv4 host and only `b` to the higher host using an encrypted transfer with verified host keys. On each host set `bundle` to its single delivered directory and run as root for a fresh installation.

```sh
set -eu
bundle=/root/received
dest=/etc/imonitor/peers/yggdrasil/ygg0
umask 077
install -d -m 0700 /etc/imonitor/peers /etc/imonitor/peers/yggdrasil
mkdir -m 0700 "$dest"
install -m 0600 "$bundle/node.key" "$bundle/peer.pub" "$dest/"
```

Protect or dispose of the staging copies according to your key custody policy. Never paste the private identity into the panel or send the entire pair to either server.

## Configure and verify

Replace `A_IPV6` and `B_IPV6` below with the values from `a.ip` and `b.ip`. Replace the example outer addresses with the real managed addresses, maintaining numeric order. Save the first tunnel on host A and the second on host B.

```json
[
  {
    "kind": "tunnel", "id": "ygg-a", "protocol": "yggdrasil",
    "interface": "ygg0", "auto_create_interface": true,
    "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
    "listen_port": 9443, "transport_port": 9443,
    "inner_local_cidr": "A_IPV6/7", "inner_probe": "B_IPV6", "mtu": 1360
  },
  {
    "kind": "tunnel", "id": "ygg-b", "protocol": "yggdrasil",
    "interface": "ygg0", "auto_create_interface": true,
    "local_outer": "192.0.2.2", "outer_remote": "192.0.2.1",
    "listen_port": 9443, "transport_port": 9443,
    "inner_local_cidr": "B_IPV6/7", "inner_probe": "A_IPV6", "mtu": 1360
  }
]
```

Check `ip -6 address show dev ygg0`, `ip -6 route get B_IPV6` and `ping -6 -I ygg0 -c 3 B_IPV6` on A, then reverse the test on B. Confirm both RX and TX counters advance. An active interface alone does not establish connectivity. For a native speed test, configure a separate matching speed-test token and port on both peers.

The upstream TLS layer uses self-signed transport certificates. Peer authentication relies on Yggdrasil's signed Ed25519 identities, the inbound allowlist, the outbound key pin and end-to-end overlay encryption. Choose a CA-validated protocol if your policy requires PKI verification of the TLS carrier. A credential mismatch stops deployment. Check bundle placement, permissions and the generated addresses before retrying.

To rotate keys, provision a new pair in a new directory, disable both tunnel checks, replace each complete credential directory and update **both** inner addresses, peer firewall rules and application bindings. Re-enable the checks and repeat the bidirectional probes. Keep the previous pair offline until verification. After permanently removing the tunnel, retire its stored identities separately.

The ignored Rust test `compare_against_yggdrasil_identity_and_address` checks that the installed daemon's native key export, public key and address match the adapter. Run it in a disposable environment with `cargo test --locked --bin iranmonitor_node compare_against_yggdrasil_identity_and_address -- --ignored`.
