# Automating an iMonitor node

Open **API reference** at `/admin/api` on your node. The explorer reads `/api/v1/openapi.json` from the same service that dispatches requests. Select a method and path to see the required permission, request example, schema and responses. Copy an example as cURL, Python or JavaScript. The interactive client uses the current admin session. **Sending a request can change this node.** Use disposable peers for development. The [coverage matrix](api-coverage.md) includes workflows that still require the panel.

## Authenticate and choose permissions

Use HTTPS with a valid certificate. Keep any plain HTTP listener on loopback behind a trusted proxy. For headless integrations, use **Access tokens** to issue a temporary credential with the permissions in the matrix. Copy the secret once into your secret manager. Revoke an old token after testing its replacement. Keep secrets out of shell history, source, browser storage, log files and command arguments.

For the examples, load `IMONITOR_URL` (HTTPS origin, no trailing slash) and `IMONITOR_TOKEN` into the environment from a trusted client. Use a different credential on each node. This cURL example reads the authentication header from standard input.

```sh
printf 'Authorization: Bearer %s\n' "$IMONITOR_TOKEN" |
  curl -fsS -H @- "$IMONITOR_URL/api/v1/auth/me"
```

Python 3 and `requests` support the following helper. Keep the same session for the Python examples below.

```python
import os, requests, time, uuid

base = os.environ["IMONITOR_URL"].rstrip("/") + "/api/v1"
if not base.startswith("https://"):
    raise ValueError("Use an HTTPS origin")
session = requests.Session()
session.headers["Authorization"] = "Bearer " + os.environ["IMONITOR_TOKEN"]

def api(method, path, body=None, key=None, **params):
    headers = {"Idempotency-Key": key} if key else {}
    response = session.request(method, base + path, json=body, params=params,
                               timeout=35, allow_redirects=False, headers=headers)
    if response.status_code not in (200, 201, 202):
        raise RuntimeError(response.status_code, response.headers.get("X-Request-ID"),
                           response.json().get("error", {}).get("message"))
    return response.json()["data"]

print(api("GET", "/auth/me")["scopes"])
```

Use Node.js 18+ with an ES module for this read-only example.

```js
const response = await fetch(process.env.IMONITOR_URL + "/api/v1/metrics/live", {
  headers: {Authorization: "Bearer " + process.env.IMONITOR_TOKEN},
  redirect: "error"
});
if (!response.ok) throw new Error(String(response.status));
const {data} = await response.json();
console.log(data.system?.observed_at_unix ?? "No sample available");
```

To issue a credential programmatically, use `POST /auth/login` with `username` and `password` obtained from a trusted prompt. Use the returned one-hour `data.access_token` as a bearer in `POST /tokens` with `{"name":"status-reader","scopes":["monitoring:read"],"expires_in":86400}`. Store the new `data.access_token` securely, then call `POST /auth/logout` with the original login bearer. Revoke the delegated token by its ID with `DELETE /tokens/{id}` from a fresh admin login or the panel. A delegated bearer cannot create other tokens. Session-authenticated mutations require `X-iMonitor-Request: 1`.

### Pagination, rate limits and retries

List responses place `items`, `total`, `offset` and `limit` inside `data`. Start with `GET /monitors?sort=id&order=asc&limit=25&offset=0` and increment the offset by the number of items returned. Stop on an empty page or when the offset reaches the total. Pages default to 25 and allow 100 rows. Search with `q`. Sort fields depend on the resource.

Limits are 120 requests per credential, 600 per source IP and 10 login attempts per source IP per minute. Proxied clients share the proxy's source allowance. On 429 respect `Retry-After`. Store the request ID with the reported failure and inspect `error.code` and `error.message`. Fix invalid input on 400 or 422, refresh on 401 and check scopes on 403. JSON bodies must be objects up to 256 KiB.

On supported mutations, choose an `Idempotency-Key` of 8–128 letters, digits, periods, underscores or hyphens. Retain the original key, credential, method, path, query and exact body bytes for retries within 24 hours. Small, non-secret successes can be replayed. On 409, check the resource before attempting any other write. Authentication and token issuance do not support replay.

## Register and monitor a peer

Create an enabled ICMP or TCP monitor using a literal managed IP in the panel. Find its ID, register the peer and check the result. Registration pins the approved endpoint. A remote registration does not install software or grant access to the host.

```python
matches = api("GET", "/monitors", q="edge-ping")["items"]
monitor = next(m for m in matches if m["id"] == "edge-ping" and m["enabled"])
peer = api("POST", "/servers", {"monitor_id": monitor["id"], "name": "Edge 1",
                                "location": "Frankfurt"}, str(uuid.uuid4()))
path = "/servers/" + peer["id"]
print(api("POST", path + "/connectivity"))
print(api("GET", path + "/agent"))
now = int(time.time())
history = api("GET", "/servers/local/history", from_unix=now-3600,
              to_unix=now, points=60)
print(len(history["points"]))
```

`GET /servers/{id}/history` reports observations for an enrolled server. Read the latest CPU, RAM, disk and network measurements from `GET /servers/{id}/resources`. Remote resources require [explicit pairing](remote-telemetry.md). Historical resource charts use local node samples. `GET /metrics/history` accepts Unix seconds over a maximum 31-day range and 1–1000 points. System `rx_bps` and `tx_bps` are bytes per second. Treat missing samples and nulls as unknown. Check `truncated` when requesting historical incidents and monitor results. `DELETE /servers/{id}` removes the registration while retaining the source monitor.

## Create a tunnel on both nodes

Use the credentials and origin belonging to the current end. First read `GET /protocols` and `GET /profiles` on **each** node. Check the local prerequisites, available security policies and required tools. Verify ownership of the chosen addresses, device names, ports and routes. The example addresses below are documentation addresses. Replace them with the pair’s actual endpoints.

The following stages GRE for a trusted, isolated network. GRE provides no confidentiality. For other protocols, apply the changes in the table **before** validation. Set `enabled` to false until both ends are configured.

```python
config = {
    "id": "edge-link", "label": "Edge link", "protocol": "gre",
    "interface": "imedge0", "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
    "inner_local_cidr": "10.201.0.1/30", "inner_probe": "10.201.0.2",
    "enabled": False, "public_visible": False, "auto_create_interface": True,
    "performance_profile": "balanced", "security_profile": "custom"
}
check = api("POST", "/tunnels/validate", config)
if not check["valid"] or check["outer_route"] != "available":
    raise RuntimeError("Verify the outer route and peer settings")
creation_key = str(uuid.uuid4())
created = api("POST", "/tunnels", config, creation_key)
print(created["id"])
```

On the peer swap the outer addresses and use `10.201.0.2/30` locally with `10.201.0.1` as its probe. Mirror directional settings. Keep each node's private key on that node. Secrets are write-only, so pre-provision shared credentials separately. Validation and creation are separate calls. Never rely on a generated value from validation being reused at deployment.

### Protocol-specific substitutions

Set `protocol` to the identifier in the first column. Use a dedicated interface for each pair. Use the [profile guide](tunnel-profiles.md) to choose a compatible security policy. Unencrypted overlays require a trusted underlay. For all port-based examples restrict firewall access to the intended peer.

| Protocol | Changes to the staged request and prerequisites |
| --- | --- |
| `gre` | Use the base request. Optional `tunnel_key` is the same numeric identifier on both sides. |
| `gretap` | Use a distinct Ethernet interface. Match the optional numeric GRE key. |
| `vxlan` | Set `vni` to 42 and `transport_port` to 4789 on each peer. |
| `geneve` | Set `vni` to 42 and `transport_port` to 6081. Verify the route-selected source IP. |
| `ipv4_ip_in_ip` | Use IPv4 inner and outer addresses, and allow IP protocol 4. |
| `ipip` | Use the same IPv4 plan and IP protocol 4. This existing identifier shares a carrier with IPv4-in-IP. |
| `ipv6_encapsulation` | For IPv4 outer endpoints use IPv6 inner addresses such as `fd12:201::1/64` and `fd12:201::2`, mirrored at the peer. Allow protocol 41. |
| `etherip` | Pre-create the interface externally. Set `auto_create_interface` to false and both profiles to `custom`. This adds monitoring only. |
| `encap` | Use IPv4 endpoints with the same UDP `transport_port` and `listen_port` for GUE, for example 6080. |
| `l2tp` | Choose `l2tp_encapsulation` of `udp`. Set `l2tp_tunnel_id`/`l2tp_peer_tunnel_id` to 101/102, `l2tp_session_id`/`l2tp_peer_session_id` to 201/202. Reverse the ID pairs on the peer. Match UDP listen and transport ports, for example 1701. |
| `esp` | Set `esp_cipher` to `aes_cbc_hmac_sha256`, `esp_key_derivation` to `hkdf_sha256` and supply a new matching random `tunnel_key` via a secret manager. Select `standard`. For existing ESP, review [watchdog controls](esp-watchdog.md) before changing management mode. |
| `wireguard` | Generate keys with `wg genkey` on each peer, exchange only public keys, and supply `wireguard_private_key` locally, `wireguard_peer_public_key` and `wireguard_allowed_ips` set to the peer's inner /32. Use `listen_port` and `transport_port` 51820 and `standard`. |
| `tun` | Choose `tun_transport` of `tcp`, `tun_lanes` of 1 and matching unused transport and listen ports, for example 25001. Use an isolated underlay. |
| `ssh` | Configure OpenSSH with a restricted account allowed to open TUN devices. Supply `ssh_username` and a dedicated `ssh_private_key` through a trusted client and choose `transport_port` 22. Verify host trust before enabling. |
| `reverse_ssh` | Use this receiving side for the SSH pair. Configure the receiving server externally and match the TUN addresses and SSH port. |
| `openvpn` | Follow [OpenVPN](openvpn.md) to provision mutual TLS for the selected interface. Use UDP 1194. |
| `fastd` | Install [fastd](fastd.md) and stage the pinned key pair. Use UDP 10000. |
| `nebula` | Issue the [Nebula](nebula.md) host certificates for the exact inner addresses. Use UDP 4242. |
| `tinc` | Provision [tinc](tinc.md) 1.1 Ed25519 peer identities and allow TCP and UDP on the selected port, default 655. |
| `yggdrasil` | Use [Yggdrasil](yggdrasil.md) generated IPv6 addresses in place of the private /30. Set `inner_local_cidr` to the generated local address with /7 and `inner_probe` to its peer. Use TCP 9443. |

For the last five, use `standard` security, the same dedicated interface name as the provisioner, and matching `listen_port` and `transport_port`. Stage the per-peer files under `/etc/imonitor/peers/PROTOCOL/INTERFACE`. The lower outer IPv4 address receives side A. Do not send those private files through this API.

### Start, verify and maintain

Start both ends. A queued job means the scheduler accepted the request. Verify both endpoints after the check interval.

```python
link = "/tunnels/edge-link"
api("POST", link + "/start", key=str(uuid.uuid4()))
# After both ends have started and a check has finished
health = api("GET", link + "/health")
print(health["status"], health["details"])
print(api("POST", link + "/test")["reachable"])
print(api("GET", link + "/traffic"))
```

Check both `esp_local_status` and `esp_peer_status` for ESP. An unverified probe cannot establish reachability. `POST /tunnels/{id}/check` queues the normal scheduler with its existing safety limits. Use `PATCH /tunnels/{id}` with `{"interval_secs":120}` for a cadence change. Omit secrets to preserve them. Validate changes first by including `original_check_id` in the validation body. A protocol change needs a separate replacement tunnel. Verify the replacement before retiring the old pair.

Use `POST /tunnels/{id}/stop`, `/start` or `/restart` for a single link. Bulk requests accept `{"action":"start","ids":["edge-link"]}` for up to 20 IDs. Inspect every item. Export via `GET /tunnels/{id}/export` and supply a fresh ID, interface and any required secrets to `POST /tunnels/import`. A duplicate also requires new credentials. Before deleting with `DELETE /tunnels/{id}`, preserve the existing configuration and keys independently. Redacted exports cannot restore secrets.

## Run a bounded test between peers

Configure a dedicated matching `speedtest_token` (32–128 printable non-space ASCII characters) and `speedtest_port` on the pair. Verify that the inner route uses the selected interface. Start with a modest cap. Use the returned ID to poll or subscribe.

```python
options = {"check_id":"edge-link","path":"tunnel","direction":"both",
           "duration":5,"streams":1,"bandwidth_mbps":10,"transport":"tcp"}
job = api("POST", "/speed-tests", options, str(uuid.uuid4()))
job_path = "/speed-tests/" + job["job_id"]
print(api("GET", job_path)["status"])
```

Poll every few seconds until `finished_at_unix` is populated or cancel with `POST /speed-tests/{id}/cancel`. Read `upload`, `download` and `ping` separately. A missing measurement remains unknown. For UDP, use one stream with 1–100 Mbps. For a direct baseline first arrange a protected direct peer listener, then repeat the test with `path` set to `direct`. Use `GET /speed-tests/compare?left=FIRST_ID&right=SECOND_ID` and compare matching durations, limits, directions and load. Inspect history with `GET /speed-tests` and remove completed jobs via `DELETE /speed-tests/{id}`.

## Subscribe and manage incidents

A browser signed in to the panel can subscribe on the same origin. A non-browser client can use a scoped bearer at the WebSocket handshake. Never put credentials in the URL.

```js
const socket = new WebSocket(new URL('/api/v1/events', location.origin.replace(/^http/, 'ws')));
socket.onopen = () => socket.send(JSON.stringify({op:'subscribe',topics:['system','alerts']}));
socket.onmessage = ({data}) => {
  const event = JSON.parse(data);
  if (event.type === 'event') console.log(event.topic, event.at);
};
```

`system` requires `monitoring:read`. Agent refresh notifications use `agents` with `servers:read`. Add `tunnels:read` for `checks`, `alerts` or `activity`. A `speed:JOB_ID` subscription requires `speed:read`. Send `unsubscribe` with the same topic list to stop. Expect `subscribed` with the current topics, `event` messages with `topic`, Unix timestamp `at` and `data`, and `error` messages with `code`. Respond to protocol pings. Reconnect with increasing delays, restore subscriptions and reload history after gaps. See the [event protocol](realtime.md).

Read `GET /alerts` and `GET /incidents`. Review shared ESP causes and affected check IDs before changing a tunnel. Inspect the threshold with `GET /alerts/rules`, then change it with `PATCH /alerts/rules` and `{"telegram_failure_threshold":3}`. Configure the bot under Notifications. Use `POST /notifications/test` with `{"mode":"bot"}` for a credentials check. The `delivery` mode sends a real message to the configured recipients.
