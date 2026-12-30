# Transport verification for the 2.2.0 candidate

## Environment

All endpoints were synthetic peers inside disposable Linux 6.12.123-0-virt
guests. QEMU used TCG, two virtual CPUs, 352–428 MiB RAM, an in-memory root
filesystem, no host shares, no network adapter, and no disks. Tests created
private network namespaces and an isolated veth underlay. The root filesystem
was set to 0755 before the overlay tests. An initial guest with a 1777 root
correctly rejected credential loading on all five adapters.

Transport verification used x86_64-unknown-linux-musl test fixtures. A separate Linux guest loaded the XDP object. Packages came from verified Alpine v3.22 main and community indexes,
with fastd and libuecc from Alpine edge testing. The ICMP test used the Debian
trixie ptunnel-ng package 1.43-1, whose help output identifies itself as 1.42.
Package hashes were checked against the signed index. This fixture does not
establish that those packages are available on every supported distribution.

## Paired traffic

The kernel fixture verifies both inner directions, a 1400-byte MTU boundary,
the expected outer packet carrier and endpoints, runtime reuse where supported,
and authenticated TCP upload and download. The second layer of checks starts
the actual server and reads its monitoring snapshots.

- The first reduced guest lacked AF_PACKET. Packet capture failed even though
  the peers exchanged data. The verification guest loaded AF_PACKET and used
  tcpdump 4.99.5. IPv6 GRE and IP tunnels also required a capture filter that
  follows the Destination Options header. Assertions still check the exact
  carrier protocol and both outer addresses.
- OpenSSH 10.0p1 with fresh Ed25519 identities passed the managed SSH and
  reverse SSH fixtures. Both pinned the synthetic server key, retained the
  original helper and interfaces across monitoring intervals, and rejected
  an incorrect source interface before recovering.
- OpenVPN 2.6.23, fastd 23, Nebula 1.9.5, tinc-pre 1.1.18-r2 and Yggdrasil
  0.5.12 passed paired setup with newly generated credentials. The fixture
  checked ownership, interface-bound reachability, reuse, rejection of the
  wrong source interface, acknowledged traffic in both directions, advancing
  device byte counters, retirement, restart with a different interface index,
  and cleanup on both ends. Fourteen unit tests and two real CLI checks
  (fastd and Yggdrasil) passed in the packaged guest.
- The tests exercise each daemon locally, with provisioned bundles on both
  peers. They do not establish remote provisioning, distribution upgrades,
  automatic startup on every target OS, sustained WAN performance or
  interoperability with unrelated peers.

## Tagged 2.1.0 comparison

See [paired measurements by mode](transport-comparison-2.2.0.md) for a
separate test of the existing implementations against the stable tag.
The baseline, scheduling and trial counts differ from the repeated
helper comparison that follows.

## Native TCP TUN comparison

The [24 raw samples](transport-benchmark-2.2.0.csv) compare the development
helper before and after the packet allocation and polling changes. The
baseline is the immediately preceding development build. Both builds used
the same guest, measurement binary, outer source, destination, inner pair,
MTU and test duration. Every trial passed the packet and transfer assertions.

| TCP lanes | Direction | Before median (Mbit/s) | After median (Mbit/s) | Change |
|---:|---|---:|---:|---:|
| 1 | Upload | 98.04 | 85.45 | −12.9% |
| 1 | Download | 65.60 | 94.76 | +44.5% |
| 4 | Upload | 47.17 | 58.47 | +24.0% |
| 4 | Download | 57.51 | 65.13 | +13.2% |

Each median covers three trials of four streams, requesting 500 ms per
direction. The CSV records the elapsed transfer time, which can be longer
while data drains. The order was AB, BA, AB, with one and four TUN lanes
tested in each run. The one-lane upload median fell. Variation was large,
including baseline one-lane download observations between 49.34 and 110.19
Mbit/s. Repeat with longer intervals on two disposable machines before
making performance claims or changing defaults.

SHA-256 identifies the exact binaries used for this comparison.

| Binary | SHA-256 |
|---|---|
| Before | `0683859d67d6a7ec8b008e198b0ec3e72125dd71813f0df514258031f7e38343` |
| After | `04ee68e2eb809cdbe9c7b525971cc988a8b53b0604d1bcfa7f9b7e2757900cde` |
| Measurement | `c8bc2d99dc82bf052aa6e66f388f1483a7fc44ef1a17b834e2c8b59eaf70140c` |

## Repeat the comparison

Use a disposable Linux guest as root. Build both production helpers with
identical compiler settings and set `BEFORE`, `AFTER` and `TEST_BINARY` to
absolute paths. The test executable must contain the ignored fixtures.
Start from the repository root with tcpdump, iproute2, iputils, Bash,
coreutils, veth and the TUN driver available.

```bash
set -eu
export IMONITOR_ACCEPT_DISPOSABLE=1
export IMONITOR_KERNEL_MODES='tuntcp1 tuntcp4'
work=$(mktemp -d)
round=0
for executable in "$BEFORE" "$AFTER" "$AFTER" "$BEFORE" "$BEFORE" "$AFTER"; do
  round=$((round+1))
  export IMONITOR_PRODUCTION_BINARY="$executable"
  export IMONITOR_KERNEL_PLAN_DIR="$work/$round"
  "$TEST_BINARY" --ignored --exact runner::tests::export_kernel_acceptance_plans
  cp -R tests/fixtures/kernel-extra/. "$IMONITOR_KERNEL_PLAN_DIR/"
  bash scripts/kernel-acceptance.sh "$IMONITOR_KERNEL_PLAN_DIR" "$TEST_BINARY"
  grep -H '^{"bytes":' "$IMONITOR_KERNEL_PLAN_DIR"/results-*/*-speed-client.log
done
```

Each output line identifies its lane count in the filename and reports the
receiver's byte total, elapsed time and rate. Compute medians separately for
each lane count, direction and build. The other transport checks establish
functionality only. See [protocol validation](protocol-validation.md) for
the full deployment comparison and the additional fixtures.

## Final transport pass

The final combined run passed all 21 kernel-plan fixtures and both OpenSSH
roles. There were no unsupported entries or skipped modes in that set.
Separate production TUN runs covered seven carrier and lane configurations.
The five daemon pairs passed again on the final node test binary. The table
lists **single observations** in decimal Mbit/s for each direction. The
kernel and SSH fixtures use four streams and a nominal 500 ms interval.
The daemon fixture uses a single stream and 750 ms. Some transfers drain
longer. The [raw observations](transport-observations-2.2.0.csv) retain
elapsed seconds, payload bytes and stream counts. Compare these only within
the stated test conditions. The [profile reference](tunnel-profiles.md)
describes the exact transport aliases and the externally managed EtherIP case.

| Fixture | Mode | Upload | Download |
| --- | --- | ---: | ---: |
| Kernel plan | `esp4` | 202.313 | 210.059 |
| Kernel plan | `esp6` | 164.767 | 165.098 |
| Kernel plan | `geneve4` | 2144.008 | 1979.692 |
| Kernel plan | `geneve6` | 1695.828 | 1818.194 |
| Kernel plan | `gre4` | 1415.961 | 1451.869 |
| Kernel plan | `gre6` | 1560.026 | 1545.374 |
| Kernel plan | `gretap4` | 1569.731 | 1680.571 |
| Kernel plan | `gretap6` | 2033.242 | 2154.987 |
| Kernel plan | `gue4` | 1999.269 | 2176.722 |
| Kernel plan | `ip6ip6` | 2128.549 | 1473.747 |
| Kernel plan | `ipip4` | 1732.712 | 1666.310 |
| Kernel plan | `ipip6` | 1569.758 | 1483.124 |
| Kernel plan | `l2tpip` | 586.088 | 568.624 |
| Kernel plan | `l2tpudp` | 583.584 | 629.034 |
| Kernel plan | `sit4` | 1186.460 | 1466.875 |
| Kernel plan | `tuntcp1` | 90.495 | 88.050 |
| Kernel plan | `tuntcp4` | 79.575 | 58.821 |
| Kernel plan | `vxlan4` | 2256.416 | 1821.775 |
| Kernel plan | `vxlan6` | 2133.556 | 1385.793 |
| Kernel plan | `wireguard4` | 58.082 | 43.361 |
| Kernel plan | `wireguard6` | 43.646 | 51.338 |
| New daemon | `fastd` | 18.957 | 27.367 |
| New daemon | `nebula` | 28.593 | 30.857 |
| New daemon | `openvpn` | 16.985 | 12.189 |
| New daemon | `tinc` | 16.827 | 16.524 |
| New daemon | `yggdrasil` | 9.812 | 9.805 |
| OpenSSH | `reverse_ssh` | 10.182 | 7.243 |
| OpenSSH | `ssh` | 9.661 | 10.230 |
| Production TUN carrier | `tunbip4` | 71.538 | 82.943 |
| Production TUN carrier | `tunicmp1` | 54.968 | 42.113 |
| Production TUN carrier | `tunicmp4` | 3.220 | 4.050 |
| Production TUN carrier | `tuntcp1` | 68.689 | 106.428 |
| Production TUN carrier | `tuntcp4` | 58.982 | 57.898 |
| Production TUN carrier | `tunudp4` | 19.992 | 20.314 |
| Production TUN carrier | `tunudp6` | 61.873 | 72.308 |

The ESP6 fixture initially failed on iproute2 6.15.0. Filtering a device by
one host address also returned an empty JSON object for a link-local address.
The watchdog now inspects the full bounded family list, checks each owner
and still blocks writes on malformed data. Both ESP families passed after
the change. An intermittent /proc entry disappeared during one production
carrier enumeration. The test tolerated that exited process and passed.
Separate OpenRC and systemd service-reboot checks used a TCP monitor. Per-daemon restart
checks here do not establish persistent recovery after every possible reboot.
