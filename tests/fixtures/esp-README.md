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
