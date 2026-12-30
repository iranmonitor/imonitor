# ESP fault and speed acceptance

Run in a disposable Linux VM with no external network and no production data.
The test binary must be built from the same revision as the shell script.
Follow the build steps in [the watchdog guide](../../docs/esp-watchdog.md).
Include this directory in the guest alongside the checkout so the test can
read `tests/fixtures/esp-underlay.interfaces`.

```sh
sudo env IMONITOR_ACCEPT_DISPOSABLE=1 IMONITOR_ESP_SPEED_RUNS=3 \
  bash scripts/esp-watchdog-test.sh "$test_bin"
```

The script creates two network namespaces with a veth pair. Two independent
XFRM interfaces share the same outer addresses. A control tunnel uses different
outer addresses on the same veth. An ordinary ping follows the synthetic
default route even while the shared address or preferred-source route is
missing. The script checks that each affected monitor reports the expected
common cause on its next check. Alert aggregation is a separate application
test. A PATH wrapper counts attempted `ip` changes without recording arguments
or batch input. Each successful repair also requires a second, clean check.

When BusyBox ifupdown, unshare and `/etc/network` are available, the harness
isolates hook and state directories in a private mount namespace. BusyBox reads
the fixture, brings it down and up, and re-applies it after both injected
faults. Otherwise the script prints a skip and restores the synthetic host
path with explicit commands. Never install this interface file on a real host.
For reboot testing, include the same fixture in the guest boot image and run
the script at boot. Restart only that guest, then verify distinct boot IDs,
identical profile SHA-256 and successful reloads and protected traffic on
both boots. The script itself never initiates a reboot.

The trial elapsed time uses guest monotonic uptime at 10 ms resolution.
It includes launching the fixture and completing the requested checks. A
recovery trial includes reinspection and the interface-bound peer probe.
These values exclude any wait for the scheduler. The control ping summary
counts loss across fault injection. A separate deterministic-clock test
exercises repeated failed repair attempts, suspension and verified recovery.

Set `IMONITOR_ESP_SPEED_RUNS` to 1–5 to measure both TCP versions and the
rate-limited UDP test after recovery. Zero, the default, explicitly skips
this optional stage. Each run measures a one-second, one-stream upload and
download. TCP order alternates between runs. UDP uses a 4 Mbps cap. A fresh
test-only token is generated in the guest. The listener accepts the configured
inner peer only. Each payload count must fit inside the corresponding
directional ESP byte delta, including overhead. The test independently
recomputes Mbps from received bytes and measured time. Results describe only
the guest's synthetic path and cannot establish production WAN performance.

## Recorded two-boot acceptance

Both runs passed on Alpine Linux 6.12.123-0-virt with iproute2 6.15.0, QEMU
TCG, two vCPUs and 512 MiB RAM. The guest had no external NIC, host share or
block disk. A guest-initiated reboot changed the Linux boot ID. On each boot
BusyBox read and reloaded the same immutable interface fixture from the
initramfs. Each run created new synthetic peers and random secrets.

| Trial | First boot, ms | After reboot, ms | IP writes per trial |
| --- | ---: | ---: | ---: |
| Outer address loss, first / second monitor | 130 / 120 | 470 / 150 | 0 / 0 |
| Preferred source loss, first / second monitor | 150 / 130 | 100 / 120 | 0 / 0 |
| Missing outbound policy | 1630 | 1020 | 1 |
| Missing inner route | 1310 | 1780 | 1 |
| Link down and kernel-removed host route | 1330 | 1810 | 2 |
| Lost inner address and route, wrong MTU | 1960 | 1440 | 3 |
| Missing inbound CBC/HMAC association | 1870 | 1640 | 1 |
| Observe only / unmanaged | 410 / 260 | 330 / 300 | 0 / 0 |
| Hung inspection | 3080 | 3070 | 0 |
| Silent peer | 4320 | 4280 | 0 |
| Foreign interface | 700 | 640 | 0 |

The control tunnel received 252 of 252 probes before reboot and 248 of 248
after reboot. The recovered application exchange sent and received 8,192
bytes per boot. The corresponding outgoing and incoming ESP packet counters
advanced by 15 and 14 on the first boot, then 13 and 14 on the second.
Every clean recheck recorded zero further repairs. The failed-repair limit,
hung child and blocked reader tests passed on both boots.

| Session | First upload / download, Mbps | Second upload / download, Mbps |
| --- | ---: | ---: |
| TCP v1 | 74.286 / 79.164 | 73.882 / 72.659 |
| TCP v2 | 71.558 / 69.303 | 72.580 / 87.108 |
| UDP v2, 4 Mbps cap | 3.996 / 3.996 | 3.998 / 3.992 |

All four UDP measurements reported zero loss. Across these two one-second
trials per direction, mean TCP v2 upload was 2.72% lower and mean download
3.02% higher than v1. Both versions ran from the same build. Variance
between runs, fixed test order within each boot, and emulation limit what
can be inferred about changes in production throughput.

This run covers IPv4 in namespaces. It does not exercise an installed service
persisting across reboot, a production network manager, IPv6 XFRM, notification
delivery or a WAN. The test executable and script SHA-256 digests were
`464b3254761591e89b80a5131973034e7e951b499d170028140b615cf71ac173` and
`ebe1cd9ae730047db244d4f60c8ecca979aaab3f59aaaae8a483d71b8a8aaa2c`.

The [final two-boot rerun](../../docs/verification-2.2.0.md#esp-release-requirement)
includes the IPv6 address inventory correction, 413 additional control probes
and updated session comparisons. Separate [OpenRC](../openrc-reboot.sh) and
[systemd](../systemd-reboot.sh) fixtures verify the generated services across
guest reboots with persistent private ext4 disks.
