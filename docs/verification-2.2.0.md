# Release verification for iMonitor 2.2.0

## Scope and build

The reference checkout was GitHub main at `5f39fe2`. The branch also includes
the two pre-existing local ESP commits. No production server, real peer or
customer credential was used. Linux checks ran in disposable x86-64 QEMU
guests with synthetic interfaces. The browser guest forwarded the panel only
to host loopback. Windows hosted the cross-build and the Playwright client.

The optimized candidate uses the locked Cargo graph, the release profile,
a static x86_64-unknown-linux-musl target, Zig 0.17.0, Rust LLD and a separate
BPF ELF with Linux UAPI and libbpf headers. The verification binaries use the
test profile. Kernel tests ran under Linux 6.12.123-0-virt with iproute2 6.15.0,
iputils 20240905 and SQLite 3.49.2. No debug test executable is in the package.

| Item | SHA-256 |
| --- | --- |
| Candidate node | `bf8e6883f43db4534cb3258f6a6c5c53a788c7bb3c8b6a06eb280d9abca48abe` |
| XDP object with source paths remapped | `40bdfeeeabe7aecfa1f9898a93470fc6eda7fa1c70bbf31965649dcc58b17605` |
| Node test binary | `e81963af722f67b2029a979beb09cc39de578d25d1de1ee8418a82083a51c16a` |
| Private candidate's inner checksum manifest | `84c8900890d97a557450f09c6a228da94b7c76458b147a1fedc40655303643c7` |

## Results

| Area | Observed result |
| --- | --- |
| Rust | 202 node tests passed, zero failed, 14 opted out of the default run. The BPF helper passed 13 tests, with its one Linux-only traffic-control test run separately and passed. Guest-only cases overlap these counts. |
| XDP and traffic control | Packet assertions passed for TCP, UDP, options, exact protocol matching, ESP, zero checksums, fragments and malformed input. The Linux classifier preserved 11 protocol numbers. bpftool 7.6.0 with libbpf 1.6 loaded and pinned the XDP program and maps. Generic attach and detach succeeded on a synthetic veth. libbpf skipped the unused .eh_frame sections. |
| Existing transports | All 21 kernel and TUN plans passed in one run, plus both OpenSSH roles and seven separate TUN carrier configurations. [Per-mode results](transport-validation-2.2.0.md#final-transport-pass) include payload counts, stream counts and rates. A later [comparison](transport-comparison-2.2.0.md#four-lane-icmp-retest) had a four-lane ICMP speed failure followed by a successful isolated retry. |
| Five new adapters | All five passed provisioning, two-peer traffic, peer-source rejection, counters, reuse, retirement, restart and cleanup. Fourteen adapter unit tests and two external CLI checks also passed on a development build. See [the adapter matrix](overlay-acceptance.md). |
| Server telemetry | Nine synthetic states exercised HTTPS hostname verification, a pinned address, authentication, stale and invalid responses, redirects, file permissions, symlink rejection and registration changes. No reflected bearer value was returned. Retargeting hid the old sample immediately. |
| API | Independent validation passed the official OpenAPI 3.1 schema dated 2022-10-07 and 25 JSON request examples. The Rust suite checks dispatch, permissions, revocation, conflict handling, pagination, idempotency, examples, references, unique operation IDs and documentation coverage. The browser exercised the explorer, authenticated operations and wizard. See [the complete route matrix](api-coverage.md). |
| Events | Three Node tests passed for sharing, reconnect and fallback. A live client saw 401 without credentials, 403 for foreign origin, 101 when authorized, system/check/alert/activity events, scoped agent subscription, live and final GRE speed events, pong, unsubscribe, reauthorization and close 1008 after revocation. |
| Browser | Chromium ran at 1440 × 1000, 820 × 1180 and 390 × 844. English and Persian pages, both themes, navigation, charts, modal tests, wizard save and bound GRE probe, deletion, backup picker, direct comparison, JSON export, cancel, API request and socket restoration passed. The run reported zero page or console issues and no horizontal page overflow. Ten baseline and twenty candidate captures are supplied. |
| Installer | 25 fixture checks plus the banner passed. Coverage includes fresh and generated passwords, 2.1.0, 1.2.2, original and custom paths, OpenRC, mirrors, local pinned assets, all five version gates, corrupt files, missing dependencies and rollback. Package and service commands in these fixtures were simulated. |
| Migration | Two startup cycles passed for each of two synthetic databases. One came from the exact v2.1.0 tag at `f5455db` and the other from the prior ESP checkout. Administrator login, valid old cookie, session hashing, disabled observation-only ESP definition and secrets, history, file mode, API and HTML redaction, database integrity, shutdown and the prior backup all passed. |
| OpenRC | The generated service and runlevel links, runtime and executable persisted on a private 24 MiB ext4 disk. OpenRC 0.62.6 started the candidate automatically after a real guest reboot. Both boots passed login, local HTTP, scheduled TCP checks, stop and SQLite integrity. A prior successful snapshot remained and a new one appeared. Minimal-guest warnings concerned unused device services, the uucp group and empty fstab. |
| Packaging | Candidate manifest pin, ZIP checksums, extracted version and provisioning scripts passed in Linux. The repository packaging script also built and checked its own release layout including alias ZIPs. Its node and helper payloads matched the candidate byte for byte. The private download contains only versioned ZIPs. |

## Repeating the service checks

Choose [OpenRC](../tests/openrc-reboot.sh) or [systemd](../tests/systemd-reboot.sh)
for a disposable guest that has only a loopback interface. Use a fresh,
private disk, a clean installation path and the kernel parameter
`imonitor_disposable=1`. Retain the service and runlevel directories and
`/opt` on the disk. After the default runlevel or multi-user target is
reached, run the matching script as root on each boot. For example, from
the source directory on a systemd guest with the extracted node in `/qa`:

```bash
IMONITOR_ACCEPT_DISPOSABLE=1 bash tests/systemd-reboot.sh ./install.sh /qa/imonitor
```

Only after a successful first run, reboot the disposable guest and repeat
the same command. Keep the fixture files private. The scripts use an
ephemeral test password and a synthetic database. Destroy the guest and its
storage after verifying both boots.

## systemd service and reboot

The [systemd smoke test](../tests/systemd-reboot.sh) passed on both boots of
a disposable, loopback-only x86-64 QEMU guest with 512 MiB of RAM and two
virtual CPUs. Debian 13 systemd 257.13-1~deb13u1 ran as PID 1 on Linux
6.12.123-0-virt in a minimal initramfs with custom targets and Alpine tools.
A private 24 MiB ext4 disk retained `/opt` and `/etc/systemd/system`. No
host directories or external network interfaces were attached.

The first boot used the candidate installer's binary installation, unit
generation and startup verification functions with the optimized node.
After a clean stop, unmount and guest reboot, systemd launched iMonitor
automatically through the persisted multi-user target link. The test
confirmed a different boot ID, the original successful TCP sample and
a new one. Both boots passed local HTTP access, unauthenticated rejection,
password login, authorized identity, saved settings, database mode 0600,
listener closure after service stop and SQLite integrity checks.

The manager reported `CPUWeight=80`, `TasksMax=512`, `LimitNOFILE=16384`,
`MemoryHigh=319668224`, private temporary storage, protected home directories
and `ProtectSystem=full`. Peak service memory was 19.7 MiB and 24.2 MiB in
these short runs. The guest logged missing optional kernel modules, an
unmerged-bin layout, unavailable BPF LSM support, a private unit-file mode
and broken pipes during password generation and loopback probes. These did
not prevent the checks from succeeding. This verifies the generated service
and persistence. A full distribution installation and load test remain
separate release gates.

## TLS reverse proxy verification

The optimized node ran on `127.0.0.1:6060` behind Nginx 1.28.3-r12 on
`127.0.0.1:8443`. The disposable x86-64 QEMU guest used Linux
6.12.123-0-virt, 420 MiB, two virtual CPUs, Python 3.12.16 and OpenSSL
3.5.10. Nginx, PCRE2 and OpenSSL came from the signed Alpine 3.22 main
index. There was no virtual NIC, disk or host share. The test generated a
temporary certificate and synthetic administrator in guest memory.

To reproduce the test in an isolated guest, map `panel.example.test` to
loopback. Configure an HTTPS listener with a temporary certificate whose DNS
SAN matches that name. Proxy the panel to the node, forwarding the original
Host with port and `X-Forwarded-Proto https`. Use the exact `/api/v1/events`
location in the [WebSocket guide](realtime.md). Validate with `nginx -t`.
Trust the fixture certificate only in the test client and retain hostname
verification. Verify that another DNS name fails. Log in using
`POST /api/v1/auth/login` and confirm that `GET /api/v1/auth/me` accepts
the returned bearer.

The TLS 1.3 WebSocket upgrade returned 401 without authentication, 403 with a
bearer and foreign Origin, then 101 with a valid bearer and the matching
`https://panel.example.test:8443` Origin. The client verified the handshake,
subscribed to `system`, received a numeric CPU sample, sent a ping and
received the matching pong. It observed the server's own ping and heartbeat,
sent a pong and closed the connection. After logout an identity request
returned 401.

This covers a single local TLS terminator and a bearer-authenticated client.
Rehearse certificate renewal, browser session behavior through the deployed
proxy chain, idle timeouts and load separately.

## ESP release requirement

The [watchdog procedure](esp-watchdog.md) and [fixture](../tests/fixtures/esp-README.md)
document the recovery rules and the earlier two-boot run. The final node test
binary repeated the full two-boot IPv4 suite. Both boots reloaded a persistent
BusyBox ifupdown profile. The profile was in the immutable guest image and the
synthetic peers were recreated on each boot. The systemd and OpenRC persistence
tests ran separately. No raw XFRM state was recorded in the supplied report.

| Trial | Boot 1, ms | Boot 2, ms | IP writes per trial |
| --- | ---: | ---: | ---: |
| Shared outer address missing, two checks | 70 / 70 | 110 / 80 | 0 / 0 |
| Preferred source missing, two checks | 70 / 70 | 130 / 110 | 0 / 0 |
| Missing outbound policy | 1930 | 1300 | 1 |
| Missing inner route | 1540 | 1010 | 1 |
| Down link and lost route | 1890 | 1580 | 2 |
| MTU, inner address and route | 1610 | 1900 | 3 |
| Missing inbound CBC/HMAC association | 1760 | 690 | 1 |
| Observation only / unmanaged | 250 / 230 | 180 / 160 | 0 / 0 |
| Hung inspection | 3070 | 3060 | 0 |
| Silent peer | 4490 | 4350 | 0 |
| Foreign interface | 640 | 510 | 0 |

Times include fixture execution and inspection. Add the wait to the next
scheduled check in a real outage. Ordinary control connectivity continued
while the shared source was missing. Clean rechecks made zero additional
repairs. The control tunnel delivered **218/218 and 195/195** probes, in
addition to the earlier 500/500. On each boot 8,192 application bytes crossed
in each direction. ESP packet counters increased by 15/14 and 14/13. The
three-failure suspension and bounded child tests passed twice. No requested
fault-injection stage was skipped in this fixture. IPv6 ESP traffic and MTU
were tested separately from the IPv4 drift scenarios.

## Accuracy and performance

The [tagged 2.1.0 comparison](transport-comparison-2.2.0.md) covers the
existing modes separately from the repeated TUN benchmark below. Short
single-run differences reflect substantial variation. The CSV includes
payload counts, durations and signed changes by direction.

| Measurement | Before | Candidate | Interpretation |
| --- | ---: | ---: | --- |
| Single-monitor SQL, 1,000 snapshots with 200 checks | 131.6–149.8 ms | 31.6–32.2 ms | Median over seven warm reads, newly indexed rows. Legacy rows took 131.5–137.1 ms. |
| One-lane native TUN upload / download | 98.04 / 65.60 | 85.45 / 94.76 | Mbit/s, three short trials. Upload fell 12.9%, download rose 44.5%. |
| Four-lane native TUN upload / download | 47.17 / 57.51 | 58.47 / 65.13 | Mbit/s, same test. Changes of +24.0% and +13.2%. |
| Loopback v1 vs v2 upload / download | 1835.57 / 1972.57 | 1812.94 / 1777.25 | Mbit/s, means of three 2-second transfers. Changes of −1.23% and −9.90%. |
| ESP v1 vs v2 upload / download, earlier guest | 74.084 / 75.911 | 72.069 / 78.205 | Mbit/s, means of two 1-second runs. Changes of −2.72% and +3.02%. |
| ESP v1 vs v2 upload / download, final guest | 87.008 / 86.423 | 84.846 / 76.752 | Mbit/s, means of two 1-second runs. Changes of −2.49% and −11.19%. |

The TUN comparison uses the pre-optimization development helper. The speed
session comparisons use v1 and v2 from the same binary. Measurements have
high variance and include regressions. None predict real WAN capacity or
guarantee faster service. Review [the complete transport figures](transport-validation-2.2.0.md)
and [SQL storage tradeoffs](history-benchmark.md).

The final browser run at a 5 Mbit/s cap transferred **1,875,000 bytes** per
direction per path over three seconds. GRE measured 4.9976 up and 4.9986 down.
Direct traffic measured 4.9987 up and 4.9965 down. Every result was within
0.08% of the cap. The test checked the selected interface and bound addresses.
The separate 4 Mbit/s loopback test measured TCP 3.9910/3.9897 and UDP
3.9910/3.9931. The final ESP UDP runs reported zero loss and averaged
3.998/3.993 Mbit/s. These are decimal rates. Throughput uses receiver bytes
and elapsed time. The ESP fixture independently compared the count with
directional protected traffic.

## Remaining release gates

- In the [separate comparison with v2.1.0](transport-comparison-2.2.0.md#four-lane-icmp-retest),
  29 of 30 candidate cases passed on the first attempt. Four-lane ICMP
  failed during its speed stage after upload. The reverse-order isolated
  retry passed both ways at 4.393 and 3.204 Mbit/s. The initial failure is
  unresolved. Exclude legacy ICMP from rollout pending repeated trials.

- Validate the intended GNU/Linux release artifacts on the deployment
  distribution. The private build is static musl. Full distribution installs,
  package upgrades, production TLS proxying,
  NIC offload and the full OS matrix remain unverified.
- Run sustained comparisons on an isolated two-host network for each chosen
  protocol and profile. CPU, memory, latency, jitter, loss and failover under
  realistic WAN load have no complete before/after matrix. The five new
  transports have no 2.1 implementation for a baseline.
- Each node controls its own end. The optional certificate-verified reader
  reports resource samples only. It cannot provision the remote role or
  discover all remote capabilities. Daemon credentials need separate secure
  provisioning. No multi-host transactional rollback is available.
- This remains a single-administrator system with scoped delegated tokens.
  Some network and backup edits still use the panel. Port mappings are
  separate from the wizard. Profiles use explicit values. Path MTU selection
  and speed-derived automatic tuning remain manual.
- Paired direct tests require a separately authorized listener. The two
  directions run consecutively. Limit testing to trusted links. Legacy
  ptunnel-ng passes its per-lane credential via its process arguments.
  Restrict local process visibility or choose a supported encrypted adapter.
  No daemon or test credential is supplied in the release.
- The guest tests do not cover actual Telegram delivery, arbitrary backup
  providers, a public release update, or multi-week operation. Test these
  integrations in a separate staging environment before a rollout.
