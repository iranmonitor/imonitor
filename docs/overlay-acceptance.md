# Managed encrypted overlays

iMonitor runs the following five Linux implementations as separate foreground
processes. Each implements a distinct wire protocol. SSH TUN, WireGuard, static
ESP, the kernel overlays, native TUN carriers and their aliases were already
present in the 2.1 release. The new daemons are separately installed software.
The release archive includes credential provisioners, without bundling the
upstream daemons or any keys.

| Mode and setup guide | Why use it | Default outer carrier | Peer authentication | Inner addressing |
| --- | --- | --- | --- | --- |
| [OpenVPN](openvpn.md) | Established certificate deployment and interoperable UDP transport | UDP 1194 | TLS 1.3, dedicated CA, opposite role, name and leaf fingerprint | Private IPv4 /30 |
| [fastd](fastd.md) | Lightweight point-to-point operation without a CA | UDP 10000 | Pinned key, authenticated encrypted fastd method | Private IPv4 /30 |
| [Nebula](nebula.md) | Hosts with certificate-bound addresses and overlay firewalls | UDP 4242 | Dedicated constrained CA and peer-specific rules | Private IPv4 /30 |
| [tinc](tinc.md) | Explicit subnet pinning with separate TCP control and UDP forwarding | TCP and UDP 655 | SPTPS, Ed25519 identity pins | Private IPv4 /30 |
| [Yggdrasil](yggdrasil.md) | IPv6 hosts identified by their keys over an IPv4 underlay | TCP 9443 | Yggdrasil identity pinning over TLS | Generated node addresses in `200::/7` |

These integrations target two fixed IPv4 outer addresses and a dedicated TUN
per pair. They do not configure a general mesh, automatic NAT traversal, DNS,
host forwarding or a default route. Permit only the peer and required carrier
on the underlay. Check the network policy and firewall on each inner link.
The encrypted transport does not by itself restrict which applications may
connect. Select a free private /30 for each IPv4 pair and use at most one
Yggdrasil pair per network namespace. MTU defaults to 1360 bytes with an
accepted range of 1280 to 1500. Verify the actual path before raising it.

## Operating model

1. Check the implementation's version on both hosts. Install its dependencies
   using the linked guide. The panel checks for the executable, while the
   installer and provisioning tools enforce version requirements. Keep the
   official Linux release installer on its supported glibc targets.
2. Generate a fresh pair on a trusted offline machine. Use the same interface
   name on both hosts. The lower numerical outer address receives bundle
   `a`. Transport each bundle separately over an authenticated encrypted
   channel. Never upload a bundle through the panel or put key material into
   the tunnel JSON. The source scripts live in `scripts/`. On a packaged node
   look in the installation's `tools/` directory.
3. Place each bundle at `/etc/imonitor/peers/<protocol>/<interface>`. Use
   lowercase protocol IDs. The directory must belong to root with mode 0700.
   Its files must be root-owned regular files, mode 0600, with no links. Parent
   directories, including the root filesystem, must be protected from writes
   by other users. Back up credentials separately from the panel database.
4. Create both mirrored checks. The save-time preflight checks device support
   and reads the local bundle. Network reachability requires an actual check.
   The monitor starts only enabled, managed checks. A successful interface
   creation still needs an interface-bound ping to verify the peer. Inspect the
   check result and native speed test on each end.
5. To rotate or retire a pair, disable both checks and wait for the helpers
   to exit. Existing daemon-owned ephemeral links disappear with their owners.
   Rotate both credential bundles together. For Yggdrasil replace the inner
   addresses as well. Re-enable the checks and verify both directions. Keep
   rollback material private. Deleting a monitor leaves the operator-owned
   credential directory in place for explicit retirement.

The supervisor creates private, single-use configuration directories in
`/run/imonitor-peers`. It rejects path traversal, embedded commands, missing
credentials, competing interface ownership and conflicting inner routes.
It checks the child process's Linux TUN file descriptor before assigning
addresses. OpenVPN, fastd and tinc use a point-to-point host address. Nebula
and Yggdrasil assign their own addresses. Check history reports validated
status and failure categories. Child process output is discarded to avoid
inadvertent key disclosure. If a helper exits repeatedly, launch attempts are
delayed from five seconds up to five minutes. The scheduler retries on checks,
so actual recovery also depends on the monitoring interval.

## Reproduce the Linux verification

Use a disposable Linux guest with a conventional root-owned filesystem,
network namespaces, veth, TUN, IPv6, Bash, coreutils, iproute2, iputils,
the five programs and their provisioning commands. The test needs root and
an unused `imtest0` credential path under each protocol. It creates only
synthetic peers, reuses no production secrets and needs no outside network.

```sh
export IMONITOR_SKIP_BPF_BUILD=1
cargo test --locked --bin iranmonitor_node runner::daemons::
test_bin=$(cargo test --locked --bin iranmonitor_node --no-run --message-format=json |
  python3 -c 'import json, sys
for line in sys.stdin:
    doc = json.loads(line)
    if doc.get("executable") and doc.get("profile", {}).get("test") and doc["target"]["name"] == "iranmonitor_node":
        print(doc["executable"])')
test -x "$test_bin" || exit 1
"$test_bin" --ignored --exact runner::daemons::fastd::tests::verify_generated_config_with_fastd
"$test_bin" --ignored --exact runner::daemons::yggdrasil::tests::compare_against_yggdrasil_identity_and_address
sudo env IMONITOR_ACCEPT_DISPOSABLE=1 bash scripts/daemon-acceptance.sh "$test_bin"
```

Set `IMONITOR_DAEMON_MODES` to a space-separated subset for a targeted rerun.
The isolated Rust fixture selects endpoint-specific credential subdirectories
under `imtest0`. Production binaries have no credential path override.
With test-specific XDP omission, this procedure does not verify XDP or the
release build.

## Recorded verification

Linux 6.12.123 under QEMU TCG with two virtual CPUs, no guest NIC, iproute2
6.15.0 and an x86-64 musl Rust test executable. The initial run rejected
an initramfs root directory with mode 1777. The guest was prepared with
normal root directory protection and rerun. All 14 overlay unit tests and
both optional native CLI tests passed. The following first successful pair
run used executable SHA-256
`464b3254761591e89b80a5131973034e7e951b499d170028140b615cf71ac173`.

| Program | Upload bytes | Upload Mbit/s | Download bytes | Download Mbit/s |
| --- | ---: | ---: | ---: | ---: |
| OpenVPN 2.6.23 | 3,276,800 | 29.722 | 3,473,408 | 30.201 |
| fastd 23 | 3,735,552 | 37.292 | 3,407,872 | 31.156 |
| Nebula 1.9.5 | 3,276,800 | 31.608 | 8,716,288 | 85.772 |
| tinc 1.1pre18 | 4,980,736 | 48.285 | 5,832,704 | 52.359 |
| Yggdrasil 0.5.12 | 2,228,224 | 19.715 | 2,424,832 | 22.086 |

Each test built a pair, checked the selected route and MTU, verified both
inner probes, repeated a check without replacing the interface, transferred
authenticated TCP data in both directions and checked that both sets of
interface counters advanced. It then retired the pair and checked for leftover
processes and devices. One stream requested 750 ms per direction. Rates use
the measured transfer time, including draining. These short emulated transfers
are smoke tests. The previous release had no equivalent adapter baseline.
No WAN speed ranking or relative improvement follows from these numbers.

An additional run using executable SHA-256
`357f62b0763bbebed0ae5e341aaeec52f1151985d4c6778e48314f55fc7536b6`
exercised the live ownership check during reuse. For all five protocols,
both endpoints rejected the wrong source interface without losing the working
daemon, stopped when removed from the active set, recreated a fresh interface
on restart, exchanged a new pair of protected probes and retired cleanly.
All 14 unit tests and the two CLI interoperability tests passed again.

| Program | Upload bytes | Upload Mbit/s | Download bytes | Download Mbit/s |
| --- | ---: | ---: | ---: | ---: |
| OpenVPN | 5,046,272 | 46.494 | 3,080,192 | 29.860 |
| fastd | 3,211,264 | 31.058 | 4,259,840 | 42.192 |
| Nebula | 2,555,904 | 21.311 | 2,818,048 | 24.785 |
| tinc | 3,145,728 | 28.241 | 3,145,728 | 26.031 |
| Yggdrasil | 1,703,936 | 12.915 | 1,900,544 | 15.068 |

The two guest runs varied substantially. For example, Nebula download ranged
from 24.785 to 85.772 Mbit/s. Use repeated measurements on dedicated physical
hosts before selecting a deployment profile based on throughput.

The tinc 1.1 branch remains a prerelease. The tested signed Alpine 3.22
x86-64 `tinc-pre-1.1.18-r2` build emits an unknown version string. The
provisioner accepts that special case only if both executables match their
verified package SHA-256 values. This guest used fastd from Alpine's edge
testing repository. Qualify supported, security-maintained builds for the
actual deployment system before rollout. The test does not establish
compatibility across other distributions, firewalls, NAT or independent
physical hosts.

## Package provenance

The signed x86-64 Alpine package indexes used for verification list the
following software licenses. Check the notices in the actual packages if
redistributing binaries. Each adapter invokes the program as a separate
process. No new tunnel implementation is linked into iMonitor.

| Program | Tested package | Alpine repository | Declared package license |
| --- | --- | --- | --- |
| [OpenVPN](https://openvpn.net/) | openvpn 2.6.23-r1 | 3.22 main | GPL-2.0-only with the OpenVPN OpenSSL exception |
| [fastd](https://github.com/NeoRaider/fastd/) | fastd 23-r0 | edge testing | BSD-2-Clause and BSD-3-Clause |
| [Nebula](https://github.com/slackhq/nebula) | nebula 1.9.5-r8 | 3.22 community | MIT |
| [tinc](https://tinc-vpn.org/) | tinc-pre 1.1.18-r2 | 3.22 community | GPL-2.0-or-later |
| [Yggdrasil](https://yggdrasil-network.github.io/) | yggdrasil 0.5.12-r10 | 3.22 community | LGPL-3.0-only |
