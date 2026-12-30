# Browser and speed acceptance

Use a disposable Linux VM with an isolated filesystem and no external routes.
Forward host loopback port 16543 only to the panel. Never point these tests at
an existing installation. The fixture and guest database are temporary.

1. Boot a fresh Linux guest with veth, GRE, namespace support, iproute2, iputils,
   SQLite with JSON and readfile, base64, modprobe and a POSIX shell. Place the
   candidate executable at `/qa/panel`. Use a fresh, random, test-only admin
   password. Supply the same private one-line file to the browser harness.
2. Initialize `/tmp/test.db` in the guest. Disable any outside monitor targets.
   Keep one enabled ICMP monitor with target `127.0.0.1` for analytics. Set
   the panel listener to the address and port forwarded by the hypervisor.
3. Before starting the panel, run the following as root **in the guest**.

   ```sh
   IMONITOR_ACCEPT_DISPOSABLE=1 sh tests/browser-peer.sh
   /qa/panel serve --db /tmp/test.db --data-dir /tmp/im
   ```

   The script builds a veth pair, a peer namespace and mirrored GRE endpoints.
   It pings in both directions, registers the GRE observer and generates one
   local fixture token without printing it. Two peer-only listeners expire
   after 300 seconds. Destroy the guest to remove the interfaces, database
   and temporary key.
4. On the host, use Node with Playwright and Chromium available to the test
   runner. Set `IMONITOR_BROWSER` to choose the browser executable. Run
   immediately after guest startup.

   ```sh
   IMONITOR_ACCEPT_DISPOSABLE=1 IMONITOR_BROWSER_GRE=1 \
     IMONITOR_BROWSER_OBSERVER=1 IMONITOR_BROWSER_ALL=1 \
     node tests/browser.cjs after /private/test-password ./after
   ```

   To capture the pre-upgrade UI, boot a separate disposable guest running
   the previous build with the same loopback monitor. Omit the GRE fixture,
   the three optional flags, and pass `before` and a separate output folder.

The speed scenario checks throughput in both directions over both paths,
compares exported results and verifies cancellation. It caps each stream at
5 Mbps for three seconds, for a target of 1,875,000 bytes per direction.
The observer scenario creates a second read-only check through the setup
wizard, waits for a bound inner probe reply and removes the check through
the API. Other checks cover the browser history restore event and a new
WebSocket subscription, interactive documentation, navigation, both themes,
English and Persian, the backup picker and page width at three viewport sizes.
No backup job is submitted. This is an isolated path test and does not measure
WAN capacity.

## Live protocol verification

With the guest above still online and its listeners active, run this command.

```sh
IMONITOR_ACCEPT_DISPOSABLE=1 IMONITOR_BROWSER_GRE=1 \
  node tests/realtime-live.cjs /private/test-password
```

It verifies unauthorized and cross-origin rejection, checks subscriptions,
ping and pong, unsubscribe, active and completed job events, topic scope
denial and token revocation. Keep credentials outside the checkout.
