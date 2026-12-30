# Installing and upgrading iMonitor 2.2.0

This is the candidate installer. **Wait for an approved release with matching
assets and verified Linux test results before using it on a live node.**
GitHub’s `latest` URL can still refer to 2.1.0. An installer from a different
tag cannot be used to upgrade to this version.

## Preflight

The installer targets x86-64 GNU/Linux with glibc 2.31 or later and systemd
or OpenRC. The private candidate contains static musl binaries. Its installer
still checks the host distribution. ARM and Alpine require a separate build
and installation procedure. Allow downtime for
the backup and restart. First rehearse on a disposable copy. Save an independent
offline backup of the runtime, database, executable, helper files, service unit
and overrides. Also back up the external credential directories
`/etc/imonitor/peers` and `/etc/imonitor/agents` securely. Those directories are never overwritten by
the installer.

Check the active service name and its paths. Supported layouts include
2.1.0, packaged 1.2.2 in `/opt/imonitor` and the original
`iranmonitor-node.service` under `/var/www/imonitor/1.0`. Quoted absolute paths,
a custom database, and relative paths under a service working directory are
supported. Resolve dynamic paths, executable or database symlinks and service
overrides that change paths before running the installer. Stop duplicate or
manually launched copies first. The installer rejects two active services.
Ensure the runtime is owned by the service account, cannot be modified by
untrusted users and has space for a runtime archive, separate database and
executable copies.

Required tools include Bash, util-linux `flock`, curl with trusted CA
certificates, Info-ZIP unzip, tar, coreutils (including `timeout` and
`sha256sum`), SQLite CLI with JSON functions and `-json`, iproute2 and ping.
On an existing installation, install missing dependencies before upgrading.
For Debian 12 and Ubuntu 24.04, for example, run

```sh
sudo apt-get update
sudo apt-get install bash util-linux ca-certificates curl unzip tar coreutils sqlite3 iproute2 iputils-ping
```

Fresh installations request core and optional network packages. Upgrades
do not reinstall packages by default. Install a compatible distribution
`bpftool` for XDP network controls. The installer no longer downloads an
unchecked fallback binary or requests an SSH server on Debian. Configure
any required SSH server separately without interrupting administrative access.

## Tunnel and database preflight

- Verify outgoing SSH host key fingerprints independently. Pin each key
  in `/etc/ssh/ssh_known_hosts` or use a service-readable file outside
  home directories with `IMONITOR_SSH_KNOWN_HOSTS`. The shipped systemd
  unit uses `ProtectHome=true` and hides the usual user-level file.
  For a non-default port use the form `[192.0.2.2]:2222`. See
  [SSH and WireGuard](tunnel-profiles.md#ssh-and-wireguard-upgrade-checks).
- Preserve `monitor_state.json` with the database, including any suspended
  [ESP recovery budget](esp-watchdog.md). Recheck the outer address and the
  preferred source route after reboot. Coordinate legacy static GCM migration
  on both ends before removing live state. Lost static GCM SAs cannot safely
  be recreated. Leave externally managed tunnels in observation mode.
- Check that SQLite and its journal files are regular, single-link files.
  The node tightens file permissions to 0600. It migrates active session
  cookies to SHA-256 digests and keeps existing passwords and tunnel
  credentials. The database and backups still need protection at rest.
- Upgrade both ends for authenticated v2 diagnostics. Old clients can still
  contact a compatible v1 listener. Review test keys and exposure separately.
  Set up optional [paired telemetry](remote-telemetry.md) only after upgrade.

## Rehearse a pinned local release

The private Linux candidate uses static x86-64 musl binaries and a separately
built XDP object. The standard installer keeps its GNU/Linux distribution
checks. For these instructions use a disposable x86-64 glibc host running
systemd or OpenRC. The local option replaces the release downloads only.
Normal package installation on a fresh machine can still need network access.

Obtain the SHA-256 digest of the candidate manifest independently of the ZIP.
Transfer the candidate archive to a private directory on the test host. Use
an account trusted to perform the installation. Verify the installer **before**
executing it as root.

```bash
set -euo pipefail
umask 077
stage=$(mktemp -d)
unzip -q iMonitor-2.2.0-linux-amd64-candidate.zip -d "$stage"
cd "$stage/imonitor-2.2.0"
read -r -p 'Trusted SHA-256 of sha256sums.txt > ' digest
[[ $digest =~ ^[0-9a-fA-F]{64}$ ]]
printf '%s  sha256sums.txt\n' "$digest" | sha256sum -c -
sha256sum -c sha256sums.txt
sudo env IMONITOR_LOCAL_RELEASE_DIR="$PWD" IMONITOR_MANIFEST_SHA256="$digest" bash ./install.sh
```

Local staging rejects missing or symlinked assets and requires a pinned
manifest. Copy nothing into an active installation manually. Verify the
service, authentication, counters and history as described below. Keep the
backup and the previous release together. For a live rollout wait for
approval of the exact tested build on the target distribution.

## Run the installer

After publication, download the matching release into a fresh directory.
Verify the SHA-256 of `sha256sums.txt` through a trusted independent channel.
The following commands prompt for that digest. Checksums from a single
download location detect corruption but cannot authenticate the publisher.

```bash
set -euo pipefail
stage=$(mktemp -d)
cd "$stage"
base=https://github.com/iranmonitor/imonitor/releases/download/v2.2.0
for file in install.sh sha256sums.txt; do
  curl -q -fsSL --proto '=https' --proto-redir '=https' "$base/$file" -o "$file"
done
read -r -p 'Trusted SHA-256 of sha256sums.txt > ' digest
[[ $digest =~ ^[0-9a-fA-F]{64}$ ]]
printf '%s  sha256sums.txt\n' "$digest" | sha256sum -c -
awk '$2 == "install.sh" {print}' sha256sums.txt | sha256sum -c -
sudo env IMONITOR_MANIFEST_SHA256="$digest" bash ./install.sh
```

Select GitHub if prompted. To use the official mirrors after their matching
assets are published, set `IMONITOR_DOWNLOAD_ENDPOINT` to `iranmonitor.net` or
`irnmo.ir` and use the same trusted manifest. The default repository is
`iranmonitor/imonitor`. `IMONITOR_GITHUB_REPOSITORY=owner/repository` and
`IMONITOR_RELEASE_TAG=v2.2.0` are available for authorized distributions
under the [use license](../LICENSE).

On a new host the panel binds to `127.0.0.1:6060`. Access it from the host at
`http://127.0.0.1:6060/admin/login`, through a secure SSH connection with local
port forwarding, or behind a TLS reverse proxy. Set `IMONITOR_LISTEN_ADDR` and
`IMONITOR_ADMIN_USER` only if different initial values are needed. The installer
passes the password via standard input. An automatically generated password
goes into the root-only file `/opt/imonitor/initial-password`. Read it privately,
sign in, change the password, then remove that file. Entering a custom password
interactively avoids storing that file. Protect any old `runtime/install-init.json`
from previous versions and retire it securely after rotating the password.

## Optional managed tunnels

Choose supplemental dependencies by adding, for example,
`IMONITOR_PROTOCOLS=openvpn,fastd` to the `sudo env` invocation. The installer
checks the TUN character device and daemon versions. It uses the distribution
package manager for requested missing packages except tinc and Yggdrasil. Check the
distribution’s service-start policy before requesting any packages. The
installer itself never enables standalone protocol services or creates
system-wide firewall, SSH or route changes. It checks already enabled managed
adapters on upgrade even when the variable is absent. Existing unmanaged or
disabled checks do not force optional daemon installation.

| Selection | Requirements and instructions |
| --- | --- |
| [openvpn](openvpn.md) | Community OpenVPN 2.6 or newer in 2.x, OpenSSL with TLS 1.3 |
| [fastd](fastd.md) | fastd v22 or newer with the required authenticated encryption method |
| [nebula](nebula.md) | Patched Nebula 1.9 or later in 1.x and `nebula-cert` |
| [tinc](tinc.md) | Preinstall patched 1.1pre18 or later in 1.1 with both `tinc` and `tincd`. Legacy 1.0 is rejected |
| [yggdrasil](yggdrasil.md) | Preinstall patched 0.5.5 or newer in 0.5 without auto-starting a host-wide service. Requires an unused IPv6 `200::/7` route |

If distribution packages are unavailable or too old, install a compatible
verified upstream build and repeat preflight. A version check cannot establish
that a particular build has all required options. Follow each protocol guide
to generate and install both peer identities. The main ZIP includes the five
`tools/provision-*.sh` scripts installed under `/opt/imonitor/tools` on a fresh
node. Each script is run separately by an administrator. Store only the local
peer’s credentials in `/etc/imonitor/peers/PROTOCOL/INTERFACE` with root-owned
0700 directories and 0600 files.

## Upgrade behavior and verification

Before stopping the service, the installer checks SQLite integrity, saved
listener, dependencies, release hashes, expected ZIP members and executable
version. It then stops the selected service and verifies a timestamped
backup in `<runtime>-backups/pre-2.2.0-<timestamp>-<suffix>/`. The existing
database, admin credentials, runtime, `.engine.key`, branding, monitoring
history and service unit stay in place. Existing databases skip `init`.
The executable and tools are replaced individually by rename. The installer
checks the service manager and requests the saved local login URL without
a proxy. A failed check returns a nonzero exit status.

On systemd, substitute the service name reported by the installer if needed.

```sh
sudo systemctl is-active imonitor.service
sudo systemctl is-enabled imonitor.service
sudo journalctl -u imonitor.service -n 100 --no-pager
```

On OpenRC check `sudo rc-service imonitor status` and `rc-update show`.
Verify administrator access, previous checks and history, tunnel counters,
both peer directions and [ESP observation settings](esp-watchdog.md).
Rehearse reboot recovery in an isolated guest. Retain the backup until these
checks pass. Review local logs privately for startup failures.

Fresh systemd services use a private umask, bounded restart attempts,
control-group cleanup, task and file limits, a 65% memory pressure threshold,
CPU weight and journal rate limits. Adjust these with `systemctl edit` for
the expected load. MemoryHigh is a pressure threshold, not a hard cap.
Existing service files remain unchanged. Compare them with
[the example unit](../deploy/iranmonitor-node.service) before opting into
new limits. OpenRC hosts should rotate `/var/log/imonitor.log` and
`/var/log/imonitor.err` through their local logging policy.

## Rollback

Before activation, a failed upgrade attempts to restore changed executable
artifacts and resume a previously active service. After activation, a new
database migration may already have run. The installer preserves the backup
and reports its path. Do not start an old binary against the new database.

For manual recovery, work from a root shell with the following sequence.

1. Stop the detected service and confirm that no instance is using the database.
2. Enter the exact backup directory reported in the log. Run
   `sha256sum -c sha256sums.txt` and inspect `paths.txt` and `artifacts.tsv`.
   Keep this directory private. The archive and database contain credentials.
3. Preserve the failed installation separately. Rename the current runtime to
   a new unused path, recreate its original directory and extract
   `tar -C "$runtime" -xpf runtime.tar`, where `runtime` is the original absolute
   path. Restore the separately saved `database` to the exact database path.
   Restore its saved `-wal`, `-shm` and `-journal` siblings as one set, moving
   aside any newer sidecars before restoring. Include an external database
   even when it lives outside the runtime directory.
4. For each entry in `artifacts.tsv`, restore its matching `artifact-N` to the
   specified absolute destination using `cp -p`. Move aside newly installed
   artifacts with no previous copy. Artifact 0 is also named `previous-binary`.
   Check the service file against `service-file`, retaining any original
   service links and overrides. The installer leaves existing units intact.
5. Verify ownership and permissions. Restart only the selected service, inspect
   logs and verify the saved checks. Before returning to a build without ESP
   observation controls, disable management of any read-only links.

## Local tests

```sh
bash tests/installer-banner.sh
bash scripts/test-installer.sh
```

The fixture suite uses Python 3 to create local ZIP archives, real extraction
and checksums, and disposable file trees. Service, package, SQLite and HTTP
operations are simulated. Actual migration, service startup, reboot and
traffic require separate Linux tests.
