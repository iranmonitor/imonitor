# iMonitor 2.2.0

This release includes the ESP watchdog and retains the 2.1 data model, English and Persian interfaces and source-available license. The Linux x86-64 packages match the independently rebuilt node and helper binaries from `edc9459`.

[Download the release](https://github.com/iranmonitor/imonitor/releases/tag/v2.2.0) and check the [installation and rollback instructions](docs/installer-upgrade.md). The SHA-256 digest of the final `sha256sums.txt` is `2ec1fb17bdafb0e5e683df38ceb7be9ddd4bebd5fb0b33ead8df254144d346d9`. This manifest includes the versioned archives and their aliases.

## What changed

| Area | Operator-visible change |
| --- | --- |
| Interface | New [connected M artwork](docs/brand.md), responsive shell, compact navigation, dark and light palettes, local fonts, keyboard search, persistent filters and columns, copy actions, row menus, bulk actions and confirmations. Existing custom logos remain configurable. |
| Overview | Server and tunnel health, host utilization, network rates, active alerts, recent incidents, busy links, sample-based history, preset and custom time windows and an inspectable topology. Missing observations remain unavailable. |
| Servers | Register enabled ICMP or TCP checks for literal peers. Optionally pair [read-only remote resources](docs/remote-telemetry.md) using protected configuration files, a scoped credential and verified HTTPS. The last verified sample expires. |
| Tunnels | A [five-step workflow](docs/tunnel-wizard.md) covers endpoints, capabilities, configuration, policy and review. It includes quick and advanced modes, dependency and port checks, private disabled drafts, preserving edits, duplication, redacted templates and bound peer probes. |
| Adapters | Five [new encrypted overlays](docs/overlay-acceptance.md) use maintained external implementations, dedicated identities, controlled foreground processes, verified TUN ownership, health checks, counters and retirement. |
| Profiles | [Balanced, latency, throughput, resource, stability and custom](docs/tunnel-profiles.md) settings apply supported packet and scheduling parameters. Standard, enhanced, strict and custom policies validate actual authentication, exposure and routing capabilities. |
| ESP | [The watchdog](docs/esp-watchdog.md) checks host prerequisites at startup and on each cycle, groups shared failures, separates local state from peer evidence and limits repairs. Manual checks enter the same scheduler. |
| Diagnostics | Authenticated TCP or paced UDP tests between configured peers, direct and tunneled path verification, configurable limits, cancellation, live gauge and chart, receiver-confirmed payload counts, endpoint resources, retained history, comparison and JSON export. |
| Automation | [89 operations](docs/api-coverage.md) across 71 paths. Open the interactive explorer at `/admin/api` and download OpenAPI 3.1 at `/api/v1/openapi.json`. [Examples](docs/api.md) cover cURL, Python, JavaScript, registration, protocol setup, monitoring and speed jobs. |
| Events | [One authenticated WebSocket](docs/realtime.md) per active document, permission checks per topic, bounded latest snapshots, heartbeats, reconnect with jitter, visibility handling and HTTP fallback. |
| Operations | Transactional schema upgrades, session hashing, file-permission checks, bounded SQLite processes, indexed histories, connection and check-worker limits, startup reconciliation, graceful shutdown, pinned package checks, verified backups and rollback guidance. |

The Rust node still embeds the UI and uses the SQLite CLI. Registered routes
drive both authorization and documentation. HTTP handlers, the scheduler and
event subscribers use the same observed jobs and check results. No separate
web frontend build or remote orchestration service is required.

## Why these five

| Implementation | Operational fit | Limits in this integration |
| --- | --- | --- |
| [OpenVPN](docs/openvpn.md) | Certificate-based interoperability with mutual TLS | OpenVPN 2.6+, private IPv4 /30, UDP |
| [fastd](docs/fastd.md) | Small pinned-key pair without running a CA | fastd 22+, authenticated encrypted method, IPv4 /30 |
| [Nebula](docs/nebula.md) | Certificate-bound overlay addresses and policy | Patched 1.9+ in the 1.x line and matching certificate tool |
| [tinc](docs/tinc.md) | Separate control and transfer channels with SPTPS identity pins | Requires the 1.1 prerelease line, legacy 1.0 rejected |
| [Yggdrasil](docs/yggdrasil.md) | Key-derived IPv6 node addresses and TLS peer pins | Supported 0.5 series, one pair per namespace, free 200::/7 route |

These are separate wire protocols. Each needs a dedicated credential bundle
on each endpoint and a fixed IPv4 underlay. The full [capability matrix](docs/tunnel-profiles.md)
also covers the older modes, including external EtherIP observation. Check
[package sources and licenses](docs/overlay-acceptance.md) before choosing a
daemon. The tested fastd package came from Alpine testing.

## Upgrade safety

Follow [the installation, verification and rollback procedure](docs/installer-upgrade.md).
Use the version-pinned local option on a disposable copy with the trusted
manifest digest. Use the matching v2.2.0 installer.
Keep offline copies of the original runtime, database, external credentials,
service configuration, helper files and binaries. Existing installations skip
initialization. Restore the complete backup set when rolling back.

1. Pin outgoing SSH server keys before upgrading. An unknown or changed key
   now blocks tunnel startup. Verify the replacement out of band.
2. Keep the existing ESP management and observation settings. Confirm address,
   link and preferred-source persistence through the existing network manager.
   Lost legacy static GCM associations require coordinated migration on both
   peers. The watchdog never recreates them.
3. Keep the SQLite database and journal paths free of links. Cookies migrate
   to SHA-256 digests. Tunnel and backup secrets still require private storage
   and encrypted backups. Recheck service ownership and access to /run.
4. Upgrade both ends for v2 diagnostics. Verify host and tunnel routes,
   counters and application traffic in both directions. Configure WebSocket
   proxy headers and renew any expired delegated credentials.

## Validation and known limitations

See [verification results](docs/verification-2.2.0.md), [transport measurements](docs/transport-validation-2.2.0.md),
[tagged 2.1.0 comparison](docs/transport-comparison-2.2.0.md),
[ESP fault injection](tests/fixtures/esp-README.md), [history benchmarks](docs/history-benchmark.md)
and [browser reproduction](tests/fixtures/browser-README.md). Local emulation
does not establish WAN performance. Rehearse on the target distribution and test
recovery under realistic load before rolling out across a fleet.

Four-lane ICMP failed at the speed stage in the combined comparison and
passed a separate retry. Keep this legacy carrier out of production until
that intermittent failure and local credential exposure are addressed.
