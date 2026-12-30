# Tunnel profiles and packet settings

Profiles fill in settings for real transports; they do not introduce proprietary
IP protocol numbers or promise a measured latency improvement. Saved tunnels
retain their existing settings until explicitly edited.

## Performance presets

Use `GET /api/v1/profiles` for the current choices. Submit `performance_profile`
and `security_profile` alongside the configuration when creating or editing a
tunnel. Omitted values preserve custom parameters. The saved record contains
the effective settings. A history label matches those settings exactly, so an
edit can change the label to Custom. Observation-only definitions require
Custom in both selectors and never acquire new forwarding settings.

| Performance ID | MTU | Overlay MTU | TCP or ICMP lanes | Check interval | Timeout |
| --- | ---: | ---: | ---: | ---: | ---: |
| `balanced` | 1400 | 1360 | 1 | 60 s | 3 s |
| `low_latency` | 1320 | 1280 | 1 | 15 s | 2 s |
| `high_throughput` | 1420 | 1380 | 4 | 60 s | 4 s |
| `low_resource` | 1400 | 1360 | 1 | 180 s | 3 s |
| `high_stability` | 1280 | 1280 | 1 | 30 s | 8 s |
| `custom` | Supplied | Supplied | Supplied | Supplied | Supplied |

The overlay column applies to ESP, native TUN, SSH in either direction and the
five daemon adapters. Other managed protocols use the first MTU column.
Lane counts apply only to native TUN TCP and ICMP. Choose matching MTU and
lane settings on both peers. More lanes can reorder traffic. Short timeouts
can cause spurious failures, and longer intervals delay detection. Actual
path MTU and throughput depend on the network. Measure before widening the
packet size. Presets leave the host routing table, congestion control and
kernel buffer defaults alone.

## Security policies and compatibility

The protocol catalog at `GET /api/v1/protocols` returns local executable
availability, controls, requirements, available security policies and
warnings. Local readiness covers common binaries in standard Linux locations.
Verify kernel support, optional transport tools, daemon versions, firewall
access, peer readiness and credential validity separately.

| Protocol | Security choices in addition to Custom | Authentication and operational requirements |
| --- | --- | --- |
| WireGuard | Standard, Enhanced, Strict | Static peer public key, optional independent PSK, automatic session key management |
| OpenVPN | Standard, Enhanced, Strict | OpenVPN 2.6+, mutual TLS, UDP 1194 by default |
| fastd | Standard, Enhanced, Strict | fastd 22+, pinned peer key, UDP 10000 |
| Nebula | Standard, Enhanced, Strict | Nebula 1.9+, CA-signed peer identities, UDP 4242 |
| tinc | Standard, Enhanced, Strict | tinc 1.1, SPTPS Ed25519 peer keys, TCP and UDP 655. Choose an unprivileged port for Strict |
| Yggdrasil | Standard, Enhanced, Strict | Yggdrasil 0.5.x, TLS pinned peer keys, TCP 9443, key-derived IPv6 inner addresses |
| Managed ESP | Standard, Enhanced | CBC/HMAC with HKDF, manual peer rotation, no automatic rekey or forward secrecy |
| Outgoing SSH | Standard, Enhanced | Verified host key, authenticated login, point-to-point TUN enabled |
| Reverse SSH | None | The independent SSH server sets identity and access policy |
| GRE, GRETAP, IPIP, IPv4 in IP, SIT, GUE, VXLAN, GENEVE, L2TP and native TUN | None | No authenticated encryption. Use a trusted path or a separate encrypted layer |
| EtherIP | None | Observation only, externally managed |

* `standard` requires a supported authenticated transport and validates its
  configuration. Changing the policy never changes the protocol or creates
  matching secrets on a remote server.
* `enhanced` also requires distinct unicast inner and outer address pairs and
  a separate source interface. Outgoing SSH needs a private key and no
  password. WireGuard excludes default routes in AllowedIPs.
* `strict` adds unprivileged listener ports. If speed testing is enabled, use
  a separate unprivileged port and a random token of at least 32 characters.
  WireGuard requires a dedicated PSK and the peer's sole /32 or /128 host route.
* `custom` leaves all normal adapter checks active. An unencrypted protocol
  stays unencrypted. Security policies validate a requested configuration at
  save time. Reapply the policy when making changes through an older client.

## SSH and WireGuard upgrade checks

**Before upgrading an outgoing SSH tunnel**, verify the SSH server's host public
key and fingerprint through a trusted channel such as its console. Install
that public key in `/etc/ssh/ssh_known_hosts`. The service account's
`~/.ssh/known_hosts` can work on hosts that grant access to home directories.
The supplied systemd unit sets `ProtectHome=true`, which hides that file.
For a nonstandard port the host field uses
`[192.0.2.2]:2222`. Use the actual peer IP and port. A service may instead set
`IMONITOR_SSH_KNOWN_HOSTS` to a protected absolute file path containing only
letters, numbers, slashes, underscores, dots and dashes. This replaces both
default host files. Missing or mismatched entries now stop setup. Verify any
replacement before updating the trusted file. The client never accepts a
first contact automatically.

Use a dedicated SSH account with only the permissions needed for the peer
TUN device. Key authentication takes precedence over password authentication.
The password fallback uses a private pipe to sshpass. Temporary private keys
and WireGuard configuration files require a writable `/run` on Linux. The
service creates exclusive 0600 files and removes them after setup, including
on failure. Keep the node database and backups accessible only to the service
operator. WireGuard rejects malformed or all-zero keys and reused PSKs.
Generate a new private key locally when rotating, exchange public keys through
a trusted channel and update both peers together. Test the handshake and a
bound inner connection before declaring the change complete.

## Choosing a profile

| Profile | Transport | Use and limits |
| --- | --- | --- |
| Gaming | IPIP inside GUE / UDP, port 5555 | Kernel forwarding of IPv4 inner packets between IPv4 outer peers; MTU 1400, outer TTL 64, traffic class 0. It does not encrypt traffic. |
| Secure | WireGuard / UDP | Standard WireGuard private/public keys and an optional shared preshared key, with automatic session key management. MTU is adjustable; the app does not override outer TTL or TOS. |
| Secure manual alternative | ESP, IP protocol 50, AES-CBC/HMAC-SHA256 + HKDF | AES-256-CBC encryption with separate HMAC-SHA256 authentication keys and a 128-bit tag, with the same random shared secret on both peers. Manual ESP does not provide automatic rekey or forward secrecy. |
| Ethernet transports (Custom) | VXLAN / UDP | A managed Ethernet tunnel with matching VNI and port on both peers; GRETAP and GENEVE are alternatives. |
| Custom | Any supported transport | Choose the protocol, mirrored endpoints, keys/identifiers, ports, and supported packet settings directly. |

Kernel GUE avoids adding a userspace TCP carrier around gaming UDP traffic. This
is an architectural distinction, not a benchmark result. Actual path latency,
loss, and throughput require measurement on the deployed hosts.

WireGuard selects its outer source through the host route. If Local Outer or a
source interface is configured, iMonitor verifies that the route matches that
choice before applying the tunnel. Use a literal peer endpoint IP for this
validation; a mismatch produces a diagnostic and requires correcting the host
route or source-IP rules. The app does not silently rewrite host routing.

New managed ESP peers select `esp_cipher=aes_cbc_hmac_sha256` and
`esp_key_derivation=hkdf_sha256`. HKDF derives separate encryption and
authentication keys for each traffic direction; Linux supplies the CBC IVs.
Both peers must use the same cipher, derivation, and newly generated shared
secret. Rotate manual shared secrets deliberately on both peers. Replay state
protects a live SA; manual state recreation cannot preserve its replay history.
WireGuard is the default Secure profile for automatic session key management.

Saved configurations without `esp_cipher` retain `legacy_aes_gcm` identity.
iMonitor reuses their exact existing live states and policies, preserving
traffic and replay counters, but refuses static GCM creation or recreation after
state loss/reboot. Coordinate migration on both peers to CBC/HMAC with a new
random secret, or use externally managed dynamic IKE and select monitoring only.
AES-GCM ESP requires automated key management to prevent nonce/key reuse; see
[RFC 4106 sections 2 and 10](https://www.rfc-editor.org/rfc/rfc4106.html).

MTU and monitoring edits preserve these existing live legacy SAs. An enabled
legacy GCM check cannot be renamed or have its forwarding resources/keys changed
while retaining managed GCM; the save is rejected before teardown. Choose the
new cipher explicitly when coordinating a migration. Deliberate disable/delete
and protocol migration remain available.

## New kernel transports

- **VXLAN:** Ethernet over UDP, explicit destination port 4789 and VNI 42 by
  default. Both peers must use the same VNI and destination port. A fixed unicast
  remote endpoint carries unknown unicast and ARP/ND; dynamic MAC learning is
  disabled for this two-peer setup. Local outer IP and source interface can be
  specified.
- **GENEVE:** Ethernet over UDP, destination port 6081 and VNI 42 by default.
  Mirror the VNI and port. The portable setup uses the source IP/interface chosen
  by the host route to the outer peer. If Local Outer or source interface is set,
  the backend verifies that the selected route matches it and reports a clear
  diagnostic on mismatch. Newer iproute2 versions have additional source-IP
  controls; these are not required by this setup.
- **GRETAP:** Ethernet over GRE, IP protocol 47, using `gretap` for IPv4 outer
  peers and `ip6gretap` for IPv6 outer peers. An optional numeric or dotted-quad
  GRE key (decimal, `0x` hexadecimal, or dotted IPv4-style) must match on both
  peers. GRE keys identify traffic and do not encrypt
  it.

These transports create actual Linux interfaces. They require corresponding
kernel support and firewall access. Standard Linux does not provide the legacy
EtherIP link type used by the old command: EtherIP remains available for
monitoring externally managed interfaces, while GRETAP/VXLAN provide managed
Ethernet alternatives.

## Mirroring two peers

For a sample VXLAN pair, host A uses outer `192.0.2.1`, peer `192.0.2.2`, inner
`10.20.0.1/30`, and probe `10.20.0.2`. Host B swaps these to outer `192.0.2.2`,
peer `192.0.2.1`, inner `10.20.0.2/30`, and probe `10.20.0.1`. Both use VNI 42,
UDP port 4789, and the same MTU. Replace documentation addresses with the real
host addresses. Set a speed-test token separately and copy the same token and
test port to both peers.

GRETAP follows the same address pairing but uses GRE access through the firewall
instead of a UDP destination port. GENEVE uses UDP port 6081 and must have a host
route that selects the intended source. The Gaming profile uses IPv4 pairs and
GUE port 5555. Secure modes add their documented key exchange requirements.

## Packet settings

| JSON/form field | Valid values | Applies to |
| --- | --- | --- |
| `mtu` | 576–9000 bytes; at least 1280 for IPv6 inner packets | All managed interfaces; blank preserves the device default |
| `ttl` | 1–255; blank uses the kernel default | GRE, GRETAP, IPIP, SIT, GUE, VXLAN, GENEVE; maps to hop limit for IPv6 outer tunnels |
| `traffic_class` | 0–255, the outer TOS / traffic-class byte | The same kernel modes; blank preserves the default |
| `vni` | 1–16777215, default 42 | VXLAN and GENEVE only |
| `tun_lanes` | 1–8, default 1 | Native TUN TCP and the existing ICMP carrier only |

MTU limits inner packet size, and outer encapsulation needs additional path MTU.
Match it on both peers and lower it if the path cannot carry encapsulated
packets. The native TCP/ICMP TUN helper also rejects frames larger than the
configured MTU before reading their payload. Existing configurations without an
explicit limit preserve the legacy framing ceiling. Increasing TUN lanes can
reorder packets; retain one lane when predictable packet order matters. ICMP
uses IPv4 outer peers and requires the existing ptunnel-ng prerequisite.

TTL and traffic-class settings are applied through the corresponding Linux
device options; intermediate networks can impose their own forwarding/QoS
behavior. Unsupported combinations produce a validation error rather than
being silently ignored. Monitoring an existing interface does not apply packet
settings or change its addresses.

Managed GUE listeners are reused across monitoring cycles instead of deleting
and recreating their shared receive socket. Native TUN TCP reads into MTU-sized lane buffers after a framing prefix and waits for descriptor readiness. The two-byte frame format remains compatible. See [transport measurements](transport-validation-2.2.0.md) for throughput tradeoffs. See [protocol-validation.md](protocol-validation.md)
for the required Linux acceptance and performance comparison before release.

Sources: [iproute2 link options](https://man7.org/linux/man-pages/man8/ip-link.8.html),
[Linux VXLAN documentation](https://www.kernel.org/doc/html/latest/networking/vxlan.html),
[AES-CBC ESP](https://www.rfc-editor.org/rfc/rfc3602.html),
[HMAC-SHA256 ESP](https://www.rfc-editor.org/rfc/rfc4868.html),
[iproute2 IPIP/SIT options](https://github.com/iproute2/iproute2/blob/main/ip/link_iptnl.c),
[current GENEVE implementation](https://github.com/iproute2/iproute2/blob/main/ip/iplink_geneve.c).
