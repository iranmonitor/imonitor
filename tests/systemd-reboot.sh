#!/usr/bin/env bash
# Run after multi-user.target on each of two boots of an isolated disposable systemd VM.
# Persist /opt and /etc/systemd/system across the guest reboot. The harness must
# request the reboot separately after this script exits successfully.
set -Eeuo pipefail
export SYSTEMD_PAGER=cat SYSTEMD_COLORS=0
[[ $(readlink /proc/1/exe) == */systemd ]]
echo "PASS PID 1 is $(readlink /proc/1/exe)"
systemctl --version | sed -n '1p'
umask 077
if [[ $EUID != 0 || ${IMONITOR_ACCEPT_DISPOSABLE:-} != 1 || $# != 2 ||
      $(ls /sys/class/net) != lo || ! -x $2 ]] ||
   ! grep -qw imonitor_disposable=1 /proc/cmdline; then
    echo "Requires an explicitly marked disposable guest, loopback only, installer and test binary" >&2
    exit 64
fi
trap 'echo "systemd smoke failed at line $LINENO" >&2' ERR
export IMONITOR_LISTEN_ADDR=127.0.0.1:16453 IMONITOR_ADMIN_USER=bootcheck
source "$1"
INSTALL_SERVICE_MANAGER=$(detect_service_manager)
[[ $INSTALL_SERVICE_MANAGER == systemd ]]
set_panel_url
boot=$(cat /proc/sys/kernel/random/boot_id)
previous=0
marker=$INSTALL_ROOT/reboot-fixture
query() { sqlite3 -batch -bail -cmd '.timeout 5000' "$DB_PATH" "$1"; }
[[ ! -L $INSTALL_ROOT && ! -L $marker && ! -L $SYSTEMD_UNIT ]]
if [[ ! -f $marker ]]; then
    [[ ! -e $INSTALL_ROOT && ! -e $OPENRC_SCRIPT && ! -e $SYSTEMD_UNIT &&
       ! -e $VENDOR_SYSTEMD_DIR/imonitor.service && ! -e $SYSTEMD_DIR/multi-user.target.wants/imonitor.service ]]
    [[ $(systemctl show -p LoadState --value imonitor.service) == not-found ]]
    mkdir -p "$BIN_DIR" "$RUNTIME_DIR"
    chmod 0700 "$INSTALL_ROOT" "$BIN_DIR" "$RUNTIME_DIR"
    atomic_install_binary "$2" "$BIN_DIR/imonitor"
    generate_password > "$INSTALL_ROOT/initial-password"
    printf '\n' >> "$INSTALL_ROOT/initial-password"
    "$BIN_DIR/imonitor" init --db "$DB_PATH" --data-dir "$RUNTIME_DIR" --listen "$LISTEN_ADDR" \
        --username "$ADMIN_USER" --password-stdin < "$INSTALL_ROOT/initial-password" >/dev/null
    # Replace only the new database's example checks before starting the service.
    sqlite3 -bail "$DB_PATH" <<'SQL'
BEGIN IMMEDIATE;
DELETE FROM checks;
INSERT INTO checks(check_id,label,kind,enabled,public_visible,check_json,created_at_unix,updated_at_unix)
VALUES ('boot-tcp','Loopback TCP','tcp',1,0,
    '{"kind":"tcp","id":"boot-tcp","target":"127.0.0.1","port":16453,"ip_version":"ipv4","interval_secs":10}',
    unixepoch(),unixepoch());
UPDATE settings SET value='systemd synthetic monitor' WHERE key='public_title';
UPDATE settings SET value='10' WHERE key='interval_secs';
COMMIT;
SQL
    write_systemd_unit
    echo "PASS Installed and enabled the generated service"
else
    read -r first previous < "$marker"
    [[ $first != "$boot" && $previous =~ ^[1-9][0-9]*$ ]]
    systemctl is-active --quiet imonitor.service
    echo "PASS systemd started the installed service on a different boot"
fi
[[ -f $SYSTEMD_UNIT && -L $SYSTEMD_DIR/multi-user.target.wants/imonitor.service ]]
[[ $(systemctl is-enabled imonitor.service) == enabled ]]
verify_startup
pid=$(systemctl show -p MainPID --value imonitor.service)
systemctl show imonitor.service -p ActiveState -p TasksMax -p MemoryHigh -p CPUWeight \
    -p ProtectHome -p PrivateTmp -p ProtectSystem -p LimitNOFILE
[[ $(readlink "/proc/$pid/exe") == "$BIN_DIR/imonitor" ]]
[[ $(query "SELECT value FROM settings WHERE key='public_title';") == 'systemd synthetic monitor' ]]
[[ $(query "SELECT check_id FROM checks;") == boot-tcp ]]
[[ $(stat -c %a "$DB_PATH") == 600 ]]
url="http://$LISTEN_ADDR/api/v1/auth"
http() { curl -q -sS --noproxy '*' --max-time 30 "$@"; }
[[ $(http -o /dev/null -w '%{http_code}' "$url/me") == 401 ]]
token=$(printf '{"username":"bootcheck","password":"%s"}' "$(cat "$INSTALL_ROOT/initial-password")" |
    http -f -H 'Content-Type: application/json' --data-binary @- "$url/login" |
    sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\(im_[a-f0-9]*\)".*/\1/p')
[[ $token =~ ^im_[a-f0-9]{64}$ ]]
printf 'header = "Authorization: Bearer %s"\n' "$token" |
    http -f --config - "$url/me" | grep -F bootcheck >/dev/null
unset token
echo "PASS password login, identity and saved settings"
up="json_extract(results_json,'\$[0].id')='boot-tcp' AND json_extract(results_json,'\$[0].status')='up'"
if (( previous )); then
    [[ $(query "SELECT count(*) FROM snapshots WHERE id=$previous AND $up;") == 1 ]]
    echo "PASS retained prior successful snapshot $previous"
fi
for attempt in {1..40}; do
    current=$(query "SELECT coalesce(max(id),0) FROM snapshots WHERE $up;")
    if (( current > previous )); then break; fi
    sleep 1
done
(( current > previous ))
echo "PASS new scheduled loopback sample $current"
systemctl stop imonitor.service
[[ ! -d /proc/$pid && $(systemctl show -p ActiveState --value imonitor.service) == inactive ]]
if http -o /dev/null "$PANEL_URL" 2>/dev/null; then exit 1; fi
[[ $(query 'PRAGMA integrity_check;') == ok ]]
echo "PASS service stop, closed listener and SQLite integrity"
if (( previous == 0 )); then printf '%s %s\n' "$boot" "$current" > "$marker"; fi
