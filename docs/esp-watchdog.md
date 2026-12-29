# ESP watchdog

The existing monitor cycle runs the watchdog. No new daemon, port, dependency on a remote controller or database migration is required. The interval is the tunnel's configured check interval. Allow time for the next check and any retry delay.

## Operator controls

Open **Tunnels**, edit an ESP tunnel and choose **Check and repair automatically** or **Observe only, without setup or repairs**. The Persian form labels the control **بازیابی خودکار ESP**. The corresponding JSON field is `esp_watchdog`. Setting it to `false` stops repair writes. The separate `auto_create_interface: false` setting always leaves the interface externally managed.

Existing managed definitions without the new field keep automatic setup enabled. Editing a stored tunnel through an older client preserves its existing management and watchdog choices when omitted. Disabling a check stops monitoring. Switching to observation leaves the live tunnel in place. Editing or deleting an actively managed tunnel can retire its resources after an ownership audit. An observed tunnel is left for its owner to maintain.

| Admin status | What to check |
| --- | --- |
| Local checks passed | Inspect the separate protected peer probe before treating the path as up. |
| Repaired | Review the list of local objects restored and the current peer result. |
| Observing only | Fix any drift manually or deliberately turn on management and repair. |
| Peer unreachable | Investigate the remote peer and its link, firewall, routing and ICMP policy. An unanswered ping cannot identify the cause. |
| Review required | Check the error for host address loss, an ownership conflict, a missing dependency or a legacy association. |
| Waiting to retry | The displayed delay was measured at the last check. Read-only inspections continue. |

The check result includes `esp_watchdog_status`, `esp_repairs` and, when applicable, `esp_watchdog_retry_secs`. `esp_underlay_ready` reports the host prerequisite check. Diagnostic output never needs raw key-bearing state dumps. Use `ip -s xfrm state list nokeys` for manual counter checks.

## Repair boundaries

1. Check the local outer address, route to the configured peer from that address, and parent link. Restore missing host addresses and host routes through the system's network manager. A working default route alone cannot prove that a particular tunnel is usable.
2. Verify the XFRM interface type and ID, inner address and peer-specific host route. Treat conflicting objects and failed inspections as errors. Check the directional SAs and all three policies before repairing link drift.
3. Restore only missing or misconfigured owned components. Recheck each operation. Reuse matching associations and preserve their counters. A lost legacy static AES-GCM association requires coordinated operator migration. The watchdog will not recreate it. Existing ESP algorithms and key derivation are unchanged.
4. Probe the inner peer through the tunnel interface. Local configuration and end-to-end reachability are separate checks. An unreachable peer alone triggers no local rebuild.

The runner serializes writes by interface. Independent interfaces can proceed concurrently. A local repair or failed local inspection delays subsequent writes by 30, 60, then 600 seconds, with up to 10% per-check jitter. Ten minutes of confirmed clean local inspections reset the penalty. The cooldown is in memory and resets after process restart, retirement or a relevant configuration change.

The guarded command path admits at most 12 concurrent `ip` processes and 12 ping processes. An `ip` timeout after three seconds pauses new netlink commands for ten seconds. An uninterruptible kernel task retains its slot until reaped. Persistent kernel hangs need operator investigation. Do not reset the whole network stack to repair a single monitor.

## Isolated verification

Use a disposable Linux VM with XFRM and ESP kernel support, veth, dummy, Bash, iproute2, iputils, coreutils, awk, curl, SQLite, Python 3 and the Rust toolchain. Run the commands below from a trusted checkout. The test harness skips the optional XDP build. This is a test configuration only.

```sh
export IMONITOR_SKIP_BPF_BUILD=1
cargo test --locked --bin iranmonitor_node
test_bin=$(cargo test --locked --bin iranmonitor_node --no-run --message-format=json |
  python3 -c 'import json,sys
for line in sys.stdin:
    r=json.loads(line)
    if r.get("executable") and r.get("profile",{}).get("test") and r["target"]["name"]=="iranmonitor_node":
        print(r["executable"])')
test -x "$test_bin" && sudo env IMONITOR_ACCEPT_DISPOSABLE=1 bash scripts/esp-watchdog-test.sh "$test_bin"
```

The test creates synthetic peers in temporary network namespaces. It exercises the same managed setup and protected probe used by the monitor. It injects faults into those namespaces only. The real-kernel suite covers IPv4. IPv6 state parsing also has unit coverage.

## Rollout and rollback

Before any deployment, save the current executable, configuration, SQLite backup and service unit. Follow the project's full Linux build process, including its normal XDP helper. Start on a disposable copy with **Observe only**. Confirm the parent, addresses, selectors and peer probe. Enable repair for one managed pair, then check traffic on adjacent tunnels before extending the rollout.

To suspend repairs immediately, select **Observe only** on both ends. To revert the application, stop the monitor during a maintenance window, restore its previous binary and saved configuration and verify the peer before resuming checks. Older builds do not enforce the new observation flag. Keep automatic management disabled on any link that must remain read-only.
