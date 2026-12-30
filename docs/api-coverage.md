# iMonitor API coverage

The [API guide](api.md) covers authentication, staged deployment and monitoring. All paths below use the `/api/v1` prefix. The node’s `/admin/api` page exports this operation and permission inventory as CSV from the running route table. The Rust documentation test checks the table here against the registry.

`public` requires no credential. `authenticated` accepts any valid credential. `tokens:manage`, `updates:install` and `users:write` require an admin session or login bearer. WebSocket topics also require [their own permissions](realtime.md). Administrative access is local to the node. Token ownership applies to credential management.

| Area | Operation | Method and path | Required permission |
| --- | --- | --- | --- |
| Reference | Download OpenAPI 3.1 | `GET /openapi.json` | `public` |
| Events | Upgrade to an authenticated WebSocket | `GET /events` | `authenticated` |
| Authentication | Sign in for one hour | `POST /auth/login` | `public` |
| Authentication | Get identity and effective scopes | `GET /auth/me` | `authenticated` |
| Authentication | Revoke the current credential | `POST /auth/logout` | `authenticated` |
| Tokens | List your delegated tokens | `GET /tokens` | `tokens:manage` |
| Tokens | Issue a scoped token once | `POST /tokens` | `tokens:manage` |
| Tokens | Revoke a delegated token | `DELETE /tokens/{id}` | `tokens:manage` |
| Audit | Review recent API activity | `GET /audit` | `audit:read` |
| Access | List node administrators | `GET /users` | `users:read` |
| Access | Read an administrator profile | `GET /users/{id}` | `users:read` |
| Access | Change your own account and revoke existing sessions | `PATCH /users/{id}` | `users:write` |
| Access | List administrator rights and delegable token scopes | `GET /roles` | `users:read` |
| Settings | Read public appearance and sharing settings | `GET /settings` | `settings:read` |
| Settings | Update public appearance and sharing settings | `PATCH /settings` | `settings:write` |
| Alerts | Read the consecutive failure rule | `GET /alerts/rules` | `alerts:read` |
| Alerts | Notify after 1 to 100 consecutive failures | `PATCH /alerts/rules` | `alerts:write` |
| Notifications | Inspect Telegram configuration without secrets | `GET /notifications` | `notifications:read` |
| Notifications | Change Telegram settings and rotate write-only credentials | `PATCH /notifications` | `notifications:write` |
| Notifications | Test bot, proxy or delivery to configured chats | `POST /notifications/test` | `notifications:test` |
| Updates | Inspect installed version and API update state | `GET /updates` | `updates:read` |
| Updates | Check the configured release channel | `POST /updates/check` | `updates:read` |
| Updates | Confirm the current version to install the latest release and restart | `POST /updates/install` | `updates:install` |
| Folders | List monitor folders | `GET /folders` | `folders:read` |
| Folders | Create a monitor folder | `POST /folders` | `folders:write` |
| Folders | Rename a folder or change its logo shape | `PATCH /folders/{name}` | `folders:write` |
| Folders | Remove a folder and ungroup its monitors | `DELETE /folders/{name}` | `folders:write` |
| Folders | Set exact folder membership, leaving other monitors unchanged | `PUT /folders/{name}/members` | `folders:write` |
| Backups | List destinations without credentials or remote paths | `GET /backups/targets` | `backups:read` |
| Backups | Inspect schedules, retention and assigned destinations | `GET /backups/jobs` | `backups:read` |
| Backups | Run one enabled backup with its configured retention policy | `POST /backups/jobs/{id}/run` | `backups:run` |
| Backups | List the latest 500 backup records | `GET /backups/records` | `backups:read` |
| Reports | Review the latest 500 report outcomes without raw payloads | `GET /reports` | `reports:read` |
| Network | List up to 256 active sockets | `GET /network/sockets` | `network:read` |
| Network | Inspect traffic watcher counters | `GET /network/watchers` | `network:read` |
| Network | List configured traffic limits | `GET /network/speed-limits` | `network:read` |
| Network | Inspect the per-address TCP policy | `GET /network/tcp-limit` | `network:read` |
| Network | List port forwarding rules | `GET /network/forwards` | `network:read` |
| Network | List source address policies | `GET /network/source-ip` | `network:read` |
| Network | Reconcile one existing network ruleset | `POST /network/apply` | `network:apply` |
| Speed tests | List recorded diagnostics | `GET /speed-tests` | `speed:read` |
| Speed tests | Start bounded diagnostics against a configured peer | `POST /speed-tests` | `speed:run` |
| Speed tests | Compare jobs by left and right ID | `GET /speed-tests/compare` | `speed:read` |
| Speed tests | Read progress or a final result | `GET /speed-tests/{id}` | `speed:read` |
| Speed tests | Cancel an active transfer | `POST /speed-tests/{id}/cancel` | `speed:run` |
| Speed tests | Delete a finished result | `DELETE /speed-tests/{id}` | `speed:delete` |
| Servers | List the local agent and registered monitored peers | `GET /servers` | `servers:read` |
| Servers | Register an enabled ICMP or TCP monitor with a literal peer IP | `POST /servers` | `servers:write` |
| Servers | Read a server registration | `GET /servers/{id}` | `servers:read` |
| Servers | Rename, relocate or explicitly rebind a server | `PATCH /servers/{id}` | `servers:write` |
| Servers | Remove registration without deleting the monitor | `DELETE /servers/{id}` | `servers:write` |
| Servers | Read observed availability and latency | `GET /servers/{id}/health` | `servers:read` |
| Servers | Read fresh agent CPU, memory, disk and bandwidth | `GET /servers/{id}/resources` | `servers:read` |
| Servers | Inspect agent status independently of peer health | `GET /servers/{id}/agent` | `servers:read` |
| Servers | Summarize observed samples for the date range | `GET /servers/{id}/statistics` | `servers:read` |
| Servers | Read time-bucketed server samples | `GET /servers/{id}/history` | `servers:read` |
| Servers | Probe only the registered, enabled endpoint | `POST /servers/{id}/connectivity` | `servers:test` |
| Monitoring | List checks and their latest observations | `GET /monitors` | `monitoring:read` |
| Monitoring | Read a redacted monitor and its interval | `GET /monitors/{id}` | `monitoring:read` |
| Monitoring | Read availability and latency by observation | `GET /monitors/{id}/history` | `monitoring:read` |
| Monitoring | Add a private check on an enrolled peer's existing endpoint | `POST /monitors` | `monitoring:write` |
| Monitoring | Edit a non-tunnel check label, interval or enabled state | `PATCH /monitors/{id}` | `monitoring:write` |
| Monitoring | Remove an unbound non-tunnel monitor | `DELETE /monitors/{id}` | `monitoring:write` |
| Monitoring | Read latest system, network and check observations | `GET /metrics/live` | `monitoring:read` |
| Monitoring | Read bucketed local resources and fleet availability | `GET /metrics/history` | `monitoring:read` |
| Monitoring | List active failures grouped by shared ESP cause | `GET /alerts` | `monitoring:read` |
| Monitoring | Read observed downtime and recovery events | `GET /incidents` | `monitoring:read` |
| Tunnels | List protocol capabilities and local prerequisites | `GET /protocols` | `tunnels:read` |
| Tunnels | Inspect one protocol | `GET /protocols/{protocol}` | `tunnels:read` |
| Tunnels | Performance and security profiles | `GET /profiles` | `tunnels:read` |
| Tunnels | List tunnels by protocol and enabled state | `GET /tunnels` | `tunnels:read` |
| Tunnels | Get redacted tunnel settings | `GET /tunnels/{id}` | `tunnels:read` |
| Tunnels | Create a tunnel | `POST /tunnels` | `tunnels:write` |
| Tunnels | Change settings and retain omitted fields | `PATCH /tunnels/{id}` | `tunnels:write` |
| Tunnels | Retire an owned tunnel or remove an observer | `DELETE /tunnels/{id}` | `tunnels:write` |
| Tunnels | Check settings, conflicts and outer route without saving | `POST /tunnels/validate` | `tunnels:write` |
| Tunnels | Find a free port without opening a listener | `POST /tunnels/available-port` | `tunnels:write` |
| Tunnels | Export a disabled template without secrets | `GET /tunnels/{id}/export` | `tunnels:read` |
| Tunnels | Create from a template and newly supplied secrets | `POST /tunnels/import` | `tunnels:write` |
| Tunnels | Copy non-secret settings with new identifiers | `POST /tunnels/{id}/duplicate` | `tunnels:write` |
| Tunnels | Enable and schedule the tunnel | `POST /tunnels/{id}/start` | `tunnels:operate` |
| Tunnels | Stop a managed tunnel or pause observation | `POST /tunnels/{id}/stop` | `tunnels:operate` |
| Tunnels | Restart one managed tunnel | `POST /tunnels/{id}/restart` | `tunnels:operate` |
| Tunnels | Start, stop or restart up to twenty tunnels | `POST /tunnels/bulk` | `tunnels:operate` |
| Tunnels | Last check and redacted recovery evidence | `GET /tunnels/{id}/health` | `tunnels:read` |
| Tunnels | Last observed tunnel counters | `GET /tunnels/{id}/traffic` | `tunnels:read` |
| Tunnels | Recent tunnel check events | `GET /tunnels/{id}/logs` | `tunnels:read` |
| Tunnels | Probe the saved inner peer through the interface | `POST /tunnels/{id}/test` | `tunnels:operate` |
| Tunnels | Queue a scheduled check with normal recovery safeguards | `POST /tunnels/{id}/check` | `tunnels:operate` |

## Legacy workflows and gaps

Use an admin session for panel forms. Keep delegated bearers on v1 routes only.

| UI workflow | Existing operation | v1 boundary |
| --- | --- | --- |
| Login, logout and access | `POST /admin/login`, `GET /admin/logout`, `POST /admin/access` | Browser sessions and API login grants are separate. Account changes are self-service. Creating additional roles is unavailable. |
| Branding and settings | `POST /admin/settings` | Public display preferences are available. File uploads and service binding changes stay in the UI. |
| Create arbitrary checks | `POST /admin/checks/save` | API creates tunnels and checks on previously enrolled endpoints. New arbitrary destinations require initial operator setup. |
| History export | `GET /admin/monitors/export.csv`, `.pdf`, `.xlsx` | Use JSON history routes for integrations. |
| Folder assignments | `POST /admin/folders/save`, `/delete`, `/assign` | v1 supports folder management and exact member assignment. |
| Backup destinations and jobs | `GET /admin/backups/browse.json`, `POST /admin/backups/target/save`, `target/delete`, `job/save`, `job/delete`, `job/run` | Read redacted inventory and run existing backups. Browsing and destination edits remain in the panel. |
| Network policy editing | `POST /admin/traffic-watchers/save`, `/admin/speed-limits/save`, `/admin/source-ip/save`, `/admin/forward-rules/save` and corresponding delete actions | v1 reads inventory and reconciles supported existing rules. Editing rules, TCP limits and socket control remain in the panel. |
| Live diagnostics | `GET /admin/monitors/tunnel-diagnostics.json`, `POST /admin/monitors/tunnel-diagnostics/start` | Use speed-test jobs. Direct measurements require an authorized paired endpoint. |
| Alerts and Telegram | `POST /admin/notifications/test`, `test-bot`, `test-socks` | v1 provides the existing failure threshold, configuration and delivery tests. |
| Local presentation | Theme, navigation, filters and table columns | Browser preferences. |
| Public status | `GET /`, `GET /status.json` | Public surfaces keep their original content types and visibility rules. |
