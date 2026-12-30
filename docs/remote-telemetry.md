# Pairing read-only remote telemetry

A server registration points to a saved ICMP or TCP monitor. That check can
establish reachability independently of remote CPU and RAM. A Linux operator
can also pair up to 32 registered peers for live resource readings. This uses
the remote iMonitor API over HTTPS and requires no new inbound listener on the
polling node. It does not give the polling node control over the remote host.

## Pair a peer

1. On the remote iMonitor node, enable TLS at the reverse proxy. Use a valid
   certificate for the intended DNS name. Restrict access to trusted clients.
   Check that `GET /api/v1/servers/local/resources` returns a current local
   sample. Create a short-lived delegated token with only `servers:read`.
   This permission can read the remote node's server inventory. Store the
   token in a secret manager and rotate it before expiry.
2. On the polling node, register an enabled ICMP or TCP check with a literal
   unicast address. Get the registration's `id`, `address`, `monitor_id` and
   `bound_at_unix` from `GET /api/v1/servers/{id}`. The TLS endpoint must
   listen on that IP. Choose its port independently of the monitor port.
3. As root, create `/etc/imonitor/agents` with mode 0700. Use a private editor
   with no swap or backups to write `<server-id>.json`, where the filename
   stem is the 32 hexadecimal characters in the registration ID. Use a
   root-owned regular file with mode 0600 and no links. Every directory in
   the path must be owned by root and deny group and other writes.

The following example shows the file structure. Supply the registration's
actual values and insert the secret locally. Do not use a login token.

```json
{
  "address": "192.0.2.7",
  "monitor_id": "edge-ping",
  "bound_at_unix": 1798500000,
  "name": "edge.example.net",
  "port": 443,
  "token": "<delegated servers:read bearer>",
  "private_ca": false
}
```

4. For a private CA, set `private_ca` to true and place the trusted PEM CA
   certificate in `<server-id>.crt` next to the JSON with the same ownership
   and permissions. The CA file limit is 64 KiB. The JSON limit is 4 KiB.
   No private key belongs in either file.
5. Verify the result under **Overview → Servers**, or request
   `GET /api/v1/servers/{id}/agent` and `GET /api/v1/servers/{id}/resources`.
   A fresh result includes the remote sample timestamp, CPU, RAM and disk
   percentages and RX/TX rates in bytes per second. Historical reachability
   still comes from the local monitor. Remote samples are kept in memory.

## Behavior and recovery

Four workers at most poll the configured peers. The next round starts 15 seconds
after the previous one finishes. Each worker invokes `/usr/bin/curl` with the
verified hostname pinned to the registered address, system or private CA trust,
TLS 1.2 or higher, no redirects, no proxy, a two-second connection limit and a
four-second transfer limit. The response is bounded to 16 KiB. Credentials
travel to curl through standard input. A sample older than 90 seconds or over
five seconds in the future is rejected. Keep both clocks synchronized and set
the remote sampling interval comfortably below 90 seconds.

| Agent status | Next check |
| --- | --- |
| `online` | Review the measurement time and compare monitor health separately. |
| `unverified` | Confirm file ownership, exact filename, monitor row and enabled state. Allow a polling round. |
| `invalid_config` | Check the pinned fields, port, hostname, token format and private CA. Rebinding needs a matching new file. |
| `unauthorized` | Check token expiry, revocation and scope on the remote node. |
| `unavailable` | Verify HTTPS, name, CA, network, remote sample availability and curl installation. |
| `stale` | Check the remote scheduler, clocks and sampling interval. |
| `invalid_response` | Verify the peer runs a compatible API and returns valid numeric samples. |

When a fresh sample cannot be verified, resources return HTTP 409. Refresh
notifications use the `agents` WebSocket subscription and require
`servers:read`. A disabled or retargeted monitor immediately hides its cached
reading. To unpair, remove the private configuration, revoke its token on the
peer and retire the CA file if present. Include this directory in encrypted
backups. The installer does not manage it.
