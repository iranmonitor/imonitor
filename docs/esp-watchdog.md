# ESP watchdog

The existing monitor cycle runs the watchdog on startup and at the tunnel's configured interval, with a ten-second minimum. The first startup check ignores cached timestamps. The watchdog needs no new daemon, listener, remote controller or database migration.

To request an earlier check, use `POST /api/v1/tunnels/{id}/check` with `tunnels:operate`. A `202` response acknowledges scheduling. The scheduler coalesces duplicate IDs and accepts up to 64 distinct pending IDs. It re-reads enabled definitions and uses the same inspection, ownership, cooldown and suspension checks as a scheduled run. This endpoint bypasses only the check interval. A disabled tunnel cannot be queued. If the queue is full, wait for the current cycle and retry after the `429` response. Read the completed observation with `GET /api/v1/tunnels/{id}/health` and `tunnels:read`.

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
| Suspended | Three repair attempts failed in ten minutes. Restore the local configuration and check the protected path before authorizing another attempt. |

The health result separates `esp_underlay_ready`, `esp_local_status` (healthy, drift or unverified) and `esp_peer_status` (reachable, unreachable or unverified). A positive interface-bound inner ping is required to report peer reachability. A missing utility, an unavailable worker or insufficient evidence leaves reachability unverified. A failed inner probe alone never triggers a rebuild. The recovery fields include `esp_watchdog_status`, a redacted `esp_watchdog_reason` on failure, `esp_repairs`, `esp_failed_repairs` and, during backoff, `esp_watchdog_retry_secs`. Avoid raw XFRM dumps. Inspect local packet counters with `ip -s xfrm state list nokeys` and share only the relevant counter deltas.

## Host network incidents

The first completed check after an outage identifies a shared prerequisite with `esp_failure_group`. When Telegram alerts are configured, iMonitor sends a grouped alert immediately, without waiting for the usual consecutive-failure threshold. It lists the affected tunnel labels, up to 18 plus a count of additional tunnels. Inspect individual health results for the full set. A failure affecting a common address or preferred source can appear even while ordinary Internet connectivity works.

| Group prefix | Persistent configuration to inspect |
| --- | --- |
| `outer_address` | Verify the configured Local Outer address is present on an active interface and survives a network manager reload. |
| `parent_link` | Check the selected uplink name, carrier, startup profile and permissions needed to inspect the link. |
| `preferred_source` | Check the per-peer route's preferred source and policy rules. An explicit source lookup can still succeed when the ordinary lookup selects another address. |
| `peer_route` | Check both peer lookups, including the selected device, routing table, gateway and source rules. |
| `repair_suspended` | Inspect the named check's local drift, failure count and attempted actions. Follow the recovery procedure below. |

Use read-only commands such as `ip -brief address show`, `ip link show dev PARENT`, `ip route get PEER` and `ip route get PEER from LOCAL`. Substitute the configured addresses and use `ip -6 route get` for IPv6. The ordinary and source-bound lookups must both select the expected parent and source. Configure Local Outer explicitly when a particular address must survive a reload. For automatic selection, iMonitor can validate the current selection but cannot infer which former address an operator intended.

Restore addresses and routes using the existing host network manager. The watchdog never rewrites host networking, flushes XFRM or restarts unrelated services. Verify persistence through a manager reload and guest reboot on a disposable replica before changing any live network profile.

## Repair boundaries

1. Check the local outer address, route to the configured peer from that address, and parent link. Restore missing host addresses and host routes through the system's network manager. A working default route alone cannot prove that a particular tunnel is usable.
2. Verify the XFRM interface type, ID and parent, inner address, peer-specific host route and effective route. Treat conflicting objects and failed inspections as errors. Check both directional SAs and the inbound, outbound and forwarding policies before repairing link drift. A pre-existing link needs at least one exact matching association to establish ownership before writes. If both SAs disappeared while the link survived, inspect ownership manually. A fresh managed pair can be provisioned when the interface is absent and no conflicting objects are found.
3. Restore only missing or misconfigured owned components. Recheck each operation. Reuse matching associations and preserve their counters. A lost legacy static AES-GCM association requires coordinated operator migration. The watchdog will not recreate it. Existing ESP algorithms and key derivation are unchanged.
4. Probe the inner peer through the tunnel interface. Local configuration and end-to-end reachability are separate checks. An unreachable peer alone triggers no local rebuild.

External interfaces always remain read-only. Their health checks use the actual link ID, both directional state records without keys and the three matching host policies. A different selector layout, ambiguous active associations during a rekey, an unidentified parent or incomplete evidence can leave an externally managed tunnel unverified. iMonitor does not authenticate the external manager's keys.

## Backoff, suspension and recovery

The runner serializes writes by interface. Independent interfaces can proceed concurrently. After a write attempt, retry delays double from 30 seconds to a 600-second cap, plus up to 10% per-check jitter. Ten minutes of clean local inspections reset ordinary backoff. Failed preflight inspections and silent peers consume no repair attempts. A pass that attempted writes and then failed counts once, including a failed verification.

Three failed repairs within ten minutes suspend all further automatic writes on that check. Inspections continue even after the ten-minute window ends. The last completed monitor cycle saves failure times, the retry deadline and suspension in `monitor_state.json`. Keep this file with the runtime backup. A service restart restores the most recent saved budget. A crash before a cycle saves its results can lose that cycle's attempt. Earlier versions have no saved budget.

1. Repair the underlying issue using the owning network manager or an authorized maintenance procedure.
2. Run a check. A clean local inspection followed by a successful protected peer response clears suspension automatically. A successful Internet ping alone cannot clear it.
3. If a new managed attempt is necessary, an authorized administrator can select **Observe only**, save the change, wait for a completed observation, verify ownership and deliberately re-enable automatic repair. A change to forwarding configuration or retirement also resets the in-memory circuit. Changing the check interval alone leaves it in place.

The guarded command path allows 12 concurrent `ip` processes and 12 ping processes, each with at most 12 waiting callers and a two-second admission deadline. A three-second `ip` timeout pauses new netlink commands for ten seconds. Ping runs in a separate pool. Each reader caps ordinary stdout at 1 MiB and stderr at 8 KiB. Private XFRM batch commands use stdin and discard both output streams. A blocked child or pipe reader retains its slot until cleanup finishes. Persistent kernel hangs need operator investigation.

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

The test creates synthetic peers in temporary network namespaces, injects faults there and counts mutating `ip` calls independently of the application. It checks a second tunnel sharing the affected source and a separate control tunnel. Per-trial elapsed times include fixture startup and verification. The failure-budget test uses a controlled clock. The real-kernel suite covers IPv4. IPv6 state parsing also has unit coverage.

With BusyBox ifupdown, mount namespaces and the bundled test profile available, the script exercises a manager reload in the isolated guest. Set `IMONITOR_ESP_SPEED_RUNS=1` alongside the disposable opt-in to include the optional native transfer and ESP byte checks. Record any `SKIP` lines. A script run alone cannot prove persistence across a reboot. Boot the same disposable guest configuration again and verify the persisted profile and effective peer paths before claiming reboot coverage.

## Rollout and rollback

Before any deployment, save the current executable, configuration, SQLite backup and service unit. Follow the project's full Linux build process, including its normal XDP helper. Start on a disposable copy with **Observe only**. Confirm the parent, addresses, selectors and peer probe. Enable repair for one managed pair, then check traffic on adjacent tunnels before extending the rollout.

To suspend repairs immediately, select **Observe only** on both ends. To revert the application, stop the monitor during a maintenance window, restore its previous binary and saved configuration and verify the peer before resuming checks. Older builds do not enforce the new observation flag. Keep automatic management disabled on any link that must remain read-only.
