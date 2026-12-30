# Real-time subscriptions

Use `GET /api/v1/events` with a WebSocket version 13 upgrade. In production, use
`wss://` behind TLS. Keep credentials out of the URL. Query strings and request
bodies are rejected. Use the same admin session as the panel, or supply an
`Authorization: Bearer …` header with a client that supports custom headers.
Browsers must send an Origin matching the forwarded scheme and Host, including
the port. A client without an Origin must use a bearer token without cookies.
The node checks authentication at upgrade, on subscription changes, and every
10 seconds. Logout, revocation or lost permissions close the stream with 1008
on the next check.

## Subscribe from the panel

In an authenticated admin page, use the shared socket and release the
subscription when the view closes.

```js
const stop = window.iMonitorLive.subscribe("system", sample => {
  console.log(sample.observed_at_unix, sample.cpu_percent)
})
// Call stop() when the view closes.
```

For another same-origin browser client, open one connection and subscribe
after the upgrade succeeds.

```js
const url = new URL("/api/v1/events", location.href)
url.protocol = location.protocol === "https:" ? "wss:" : "ws:"
const events = new WebSocket(url)
events.onopen = () => events.send(JSON.stringify({
  op: "subscribe", topics: ["system", "checks", "alerts"]
}))
events.onmessage = ({data}) => {
  const update = JSON.parse(data)
  if (update.type === "event") console.log(update.topic, update.at)
  if (update.type === "error") console.warn(update.code)
}
// events.send(JSON.stringify({op:"unsubscribe",topics:["alerts"]}))
// events.close(1000)
```

## Topics and permissions

| Topic | Required scopes for a delegated token | Event data |
| --- | --- | --- |
| `system` | `monitoring:read` | Local system sample with CPU, RAM, swap and disk percentages, RAM and disk byte counts, load averages, `rx_bps` and `tx_bps` in bytes per second and `observed_at_unix`. |
| `system:en`, `system:fa` | `monitoring:read` | Localized HTML fragments for the existing panel. |
| `checks` | `monitoring:read` and `tunnels:read` | Array of current monitor results. |
| `alerts` | `monitoring:read` and `tunnels:read` | Same array filtered to down and degraded results. This reports observations independently of notification thresholds. |
| `agents` | `servers:read` | Invalidation with Unix time `at` when a [remote polling round](remote-telemetry.md) finishes. Fetch fresh agent status and resources from the server API. |
| `activity` | `monitoring:read` and `tunnels:read` | Up to 64 recent deployment and status records with `id`, `stage` and `at`. The list resets on restart. |
| `speed:<job_id>` | `speed:read` | Current diagnostics job, including status, elapsed time, ping, upload and download progress. Raw helper output is omitted. Use the exact ID returned by the speed test. |

The node authorizes the entire change before applying any subscription.
Send one masked UTF-8 JSON message with `op` set to `subscribe` or
`unsubscribe` and a nonempty `topics` array. The reply
`{"type":"subscribed","topics":["system"]}` is the complete active set
after either operation. Events carry `type: "event"`, `topic`, Unix time
in seconds as `at`, and `data`. A check has `id`, `kind`, `status`,
`observed_at_unix`, `duration_ms`, nullable `latency_ms`, a generic
`message` and allowlisted `details`. Details include observed RX/TX byte
and packet counters and ESP health when available. Omitted measurements
are unknown. Use the HTTP history endpoints for time ranges and gaps.

Errors have `type: "error"`, a `code` and optionally a `topic`.
`invalid_subscription` and `too_many_topics` require a smaller or corrected
request. Check scopes and topic names for `forbidden`. For `unavailable`
or `use_http`, read the corresponding HTTP endpoint. The browser client
uses shared polling for checks and per-view HTTP fallbacks for the system
panel and running diagnostics. It reconnects with exponential backoff and
jitter, resubscribes, and pauses while the page is hidden.

## Operating limits

Each socket allows 12 topics, 4 KiB per command and 32 incoming frames
per 5 seconds. The API source and credential rate limits apply at upgrade.
Subscription changes also use the credential quota. The server sends a ping
and a JSON `{"type":"heartbeat"}` every 20 seconds. Standard WebSocket
libraries echo ping payloads in a pong automatically. One missed pong interval
closes the socket. A blocked write has a three-second deadline. Broadcasts
keep only the latest snapshot per topic. Events larger than 1 MiB trigger
HTTP fallback. Reconnects receive current snapshots without replay.

The default HTTP limit is 256 concurrent connections. Set
`IMONITOR_HTTP_CONNECTIONS` to a value between 16 and 256 in the service
environment. WebSockets can use at most half the limit, capped at 32. On
Linux, SIGTERM or SIGINT stops accepting new connections, closes streams
and allows up to 10 seconds for outstanding HTTP requests to drain.

The panel's generated Nginx configuration includes the WebSocket route.
For existing TLS configurations, use an equivalent location inside the
HTTPS server and adjust the loopback port to match the node.

```nginx
location = /api/v1/events {
    proxy_pass http://127.0.0.1:6060;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 75s;
    proxy_buffering off;
}
```

Validate the configuration with `nginx -t` before reloading. A 426 response
usually means an upgrade header was dropped. For 403, check the external
scheme, host and port passed to the node. For 401, renew the session.
