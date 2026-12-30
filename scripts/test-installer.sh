#!/usr/bin/env bash
# Disposable filesystem and command stubs: never touches a host service or DB.
set -euo pipefail
INSTALLER="$(cd "$(dirname "$0")/.." && pwd)/install.sh"
TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/imonitor-installer-test-XXXXXX")"
trap 'rm -rf "$TEST_ROOT"' EXIT
mkdir -p "$TEST_ROOT/assets"
# ZIP fixtures use a local executable stub. No release assets are downloaded.
source "$INSTALLER"
"${PYTHON:-python3}" - "$TEST_ROOT/assets" "$APP_VERSION" "${PROTOCOLS[@]}" <<'PY'
from pathlib import Path
import sys
import zipfile

assets, version, *protocols = sys.argv[1:]
binary = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${INSTALLER_TEST_BINARY_CALLS:?}"
case "${1:-}" in
  help) printf 'iMonitor V%s\n' "${INSTALLER_TEST_HELP_VERSION:-@VERSION@}" ;;
  init)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --db) db=$2; shift 2 ;;
        --password-stdin) IFS= read -r password; shift ;;
        --password) exit 92 ;;
        *) shift ;;
      esac
    done
    [ -n "${password:?}" ]
    printf 'FRESH-DATABASE\n' > "${db:?}"
    printf '{"password":"%s"}\n' "$password"
    ;;
  *) exit 90 ;;
esac
"""
with zipfile.ZipFile(Path(assets) / f"imonitor-v{version}-linux-amd64.zip", "w") as z:
    z.writestr("imonitor", binary.replace("@VERSION@", version))
    for protocol in protocols:
        z.writestr(f"tools/provision-{protocol}.sh", "#!/bin/bash\nexit 0\n")
with zipfile.ZipFile(Path(assets) / f"imonitor-bpf-v{version}-amd64.zip", "w") as z:
    z.writestr("imonitor-bpf", "#!/bin/bash\nexit 0\n")
    z.writestr("xdp_ingress.o", "fixture-object\n")
PY
(cd "$TEST_ROOT/assets" && sha256sum ./*.zip > sha256sums.txt)

assert() { "$@" || { printf 'FAIL: %s\n' "$*" >&2; exit 1; }; }

run_case() (
  trap - EXIT
  local name=$1 mode=$2 expected=$3
  # Source the real functions, then redirect every writable location and every
  # external network/package/service operation to this case's fixture.
  source "$INSTALLER"
  CASE_ROOT="$TEST_ROOT/$name"
  INSTALL_ROOT="$CASE_ROOT/opt/imonitor"
  BIN_DIR="$INSTALL_ROOT/bin"
  RUNTIME_DIR="$INSTALL_ROOT/runtime"
  DB_PATH="$RUNTIME_DIR/iranmonitor.db"
  SYSTEMD_DIR="$CASE_ROOT/etc/systemd/system"
  VENDOR_SYSTEMD_DIR="$CASE_ROOT/lib/systemd/system"
  INITD_DIR="$CASE_ROOT/etc/init.d"
  SYSTEMD_UNIT="$SYSTEMD_DIR/imonitor.service"
  OPENRC_SCRIPT="$INITD_DIR/imonitor"
  CLI_LAUNCHER="$CASE_ROOT/usr/local/bin/imonitor"
  SERVICE_LOG="$CASE_ROOT/service-calls.log"
  DOWNLOAD_LOG="$CASE_ROOT/downloads.log"
  export INSTALLER_TEST_BINARY_CALLS="$CASE_ROOT/binary-calls.log"
  mkdir -p "$BIN_DIR" "$RUNTIME_DIR" "$SYSTEMD_DIR" "$VENDOR_SYSTEMD_DIR" "$INITD_DIR"
  : > "$SERVICE_LOG"; : > "$DOWNLOAD_LOG"; : > "$INSTALLER_TEST_BINARY_CALLS"
  ACTIVE_SERVICE='' CORRUPT='' FIXTURE_MANAGER=systemd
  IMONITOR_DOWNLOAD_ENDPOINT=github
  IMONITOR_PROTOCOLS=
  IMONITOR_MANIFEST_SHA256=
  IMONITOR_LOCAL_RELEASE_DIR=
  unset INSTALLER_TEST_HELP_VERSION
  need_root() { :; }
  acquire_install_lock() { :; }
  sleep() { :; }
  check_core_dependencies() { :; }
  read_database() {
    case "$1" in
      PRAGMA*) if [ "$mode" = bad-db ]; then printf 'corrupt'; else printf ok; fi ;;
      'SELECT value'*) printf '127.0.0.1:7443' ;;
      'SELECT DISTINCT'*) if [ "$mode" = missing-daemon ]; then printf tinc; fi ;;
    esac
  }
  validate_protocol_dependency() { return 1; }
  install_protocol_packages() { return 1; }
  print_banner() { :; }
  prompt_for_setup() { :; }
  detect_arch() { printf amd64; }
  detect_package_manager() { printf fixture; }
  detect_service_manager() { printf '%s' "$FIXTURE_MANAGER"; }
  install_packages() { :; }
  systemctl() {
    printf '%s\n' "$*" >> "$SERVICE_LOG"
    if [ "${1:-}" = enable ]; then ACTIVE_SERVICE=${*: -1}; fi
    if [ "${1:-}" = is-active ]; then [ "${*: -1}" = "$ACTIVE_SERVICE" ]; else return 0; fi
  }
  rc-service() {
    printf 'openrc %s\n' "$*" >> "$SERVICE_LOG"
    if [ "${2:-}" = status ]; then [ "${1:-}" = "$ACTIVE_SERVICE" ]; else return 0; fi
  }
  rc-update() { printf 'openrc-enable %s\n' "$*" >> "$SERVICE_LOG"; }
  curl() {
    local url='' output='' filename arg
    while [ $# -gt 0 ]; do
      arg=$1; shift
      if [ "$arg" = -o ]; then output=$1; shift
      elif [[ $arg == https://* || $arg == http://* ]]; then url=$arg; fi
    done
    printf '%s\n' "$url" >> "$DOWNLOAD_LOG"
    if [[ $url == http://127.0.0.1:*/admin/login ]]; then
      [ "$mode" != bad-startup ] || return 7
      return 0
    fi
    filename=${url##*/}
    [ -f "$TEST_ROOT/assets/$filename" ] || return 22
    cp "$TEST_ROOT/assets/$filename" "$output"
    if [ "$CORRUPT" = "$filename" ]; then printf 'corrupt fixture\n' >> "$output"; fi
  }
  old_binary="$BIN_DIR/imonitor" old_db="$DB_PATH" old_runtime="$RUNTIME_DIR" old_service="$SYSTEMD_UNIT"
  case "$mode" in
    fresh|generated)
      # No host fallback discovery is needed for an absent disposable fixture.
      detect_existing_install() { return 1; }
      ADMIN_PASSWORD=''
      if [ "$mode" = fresh ]; then ADMIN_PASSWORD=FRESH-ONLY-TEST-PASSWORD; fi
      ;;
    packaged|local-assets|local-unpinned|local-wrong-pin|previous-stable|corrupt-main|corrupt-helper|wrong-version|bad-db|bad-pin|bad-startup|missing-daemon|rollback)
      ACTIVE_SERVICE=imonitor.service
      ;;
    node|custom-db|active-node)
      old_runtime="$CASE_ROOT/var/www/imonitor/1.0/runtime"
      old_binary="$CASE_ROOT/var/www/imonitor/1.0/export/iranmonitor_node"
      old_db="$old_runtime/iranmonitor.db"
      old_service="$SYSTEMD_DIR/iranmonitor-node.service"
      ACTIVE_SERVICE=iranmonitor-node.service
      if [ "$mode" = custom-db ]; then
        old_runtime="$CASE_ROOT/data with spaces"
        old_binary="$CASE_ROOT/bin with spaces/iranmonitor_node"
        old_db="$CASE_ROOT/database with spaces/custom-paid.db"
      fi
      ;;
    openrc)
      old_runtime="$CASE_ROOT/custom data/runtime"
      old_binary="$CASE_ROOT/custom bin/paid-node"
      old_db="$CASE_ROOT/custom database/paid.db"
      old_service="$INITD_DIR/iranmonitor-node"
      ACTIVE_SERVICE=iranmonitor-node
      FIXTURE_MANAGER=openrc
      ;;
  esac
  if [ "$mode" != fresh ] && [ "$mode" != generated ]; then
    mkdir -p "$(dirname "$old_binary")" "$old_runtime/branding" "$(dirname "$old_db")"
    printf '#!/bin/sh\nprintf "iMonitor V1.2.2\\n"\n' > "$old_binary"
    if [ "$mode" = previous-stable ]; then
      printf '#!/bin/sh\nprintf "iMonitor V2.1.0\\n"\n' > "$old_binary"
    fi
    chmod 0755 "$old_binary"
    printf 'PAID-DB admin-password-hash checks listen=127.0.0.1:7443\n' > "$old_db"
    printf 'WAL-sentinel\n' > "$old_db-wal"
    printf 'SHM-sentinel\n' > "$old_db-shm"
    printf 'engine-key-sentinel\n' > "$old_runtime/.engine.key"
    printf 'monitor-state-sentinel\n' > "$old_runtime/monitor_state.json"
    printf 'branding-sentinel\n' > "$old_runtime/branding/logo.svg"
    if [ "$mode" = openrc ]; then
      cat > "$old_service" <<EOF
#!/sbin/openrc-run
command="$old_binary"
command_args="serve --db \"$old_db\" --data-dir \"$old_runtime\" --listen 127.0.0.1:7443"
directory="$old_runtime"
EOF
    else
      cat > "$old_service" <<EOF
[Service]
WorkingDirectory="$old_runtime"
ExecStart="$old_binary" serve --db "$old_db" --data-dir "$old_runtime" --listen 127.0.0.1:7443
Environment=KEEP-CUSTOM-UNIT-SETTING
EOF
    fi
    if [ "$mode" = active-node ]; then
      printf '[Service]\nExecStart=/missing/inactive/imonitor serve\n' > "$SYSTEMD_UNIT"
    fi
    cp "$old_service" "$CASE_ROOT/original-service"
    cp "$old_db" "$CASE_ROOT/original-database"
    cp "$old_binary" "$CASE_ROOT/original-binary"
  fi
  case "$mode" in
    local-assets|local-unpinned|local-wrong-pin)
      IMONITOR_LOCAL_RELEASE_DIR="$TEST_ROOT/assets"
      if [ "$mode" = local-assets ]; then
        IMONITOR_MANIFEST_SHA256=$(sha256sum "$TEST_ROOT/assets/sha256sums.txt" | cut -d' ' -f1)
      elif [ "$mode" = local-wrong-pin ]; then
        printf -v IMONITOR_MANIFEST_SHA256 '%064d' 0
      fi
      ;;
    corrupt-main) CORRUPT=imonitor-v2.2.0-linux-amd64.zip ;;
    corrupt-helper) CORRUPT=imonitor-bpf-v2.2.0-amd64.zip ;;
    wrong-version) export INSTALLER_TEST_HELP_VERSION=1.2.2 ;;
    bad-pin) printf -v IMONITOR_MANIFEST_SHA256 '%064d' 0 ;;
    rollback)
      printf 'original launcher\n' > "$CASE_ROOT/launcher"
      mkdir -p "$(dirname "$CLI_LAUNCHER")"
      cp "$CASE_ROOT/launcher" "$CLI_LAUNCHER"
      cache_local_installer() { fail "injected write failure"; }
      ;;
  esac
  # Do not put main in an if/! condition: that would disable its errexit checks.
  local status=0
  set +e
  (set -e; main </dev/null) > "$CASE_ROOT/installer.log" 2>&1
  status=$?
  set -e
  if [ "$expected" = failure ]; then
    assert test "$status" -ne 0
    if [ "$mode" != bad-startup ]; then
      assert cmp "$old_binary" "$CASE_ROOT/original-binary"
    fi
    assert cmp "$old_db" "$CASE_ROOT/original-database"
    case "$mode" in
      rollback)
        assert cmp "$CLI_LAUNCHER" "$CASE_ROOT/launcher"
        assert grep -q '^start imonitor.service$' "$SERVICE_LOG"
        assert grep -q 'restored the previous executables' "$CASE_ROOT/installer.log"
        ;;
      bad-startup)
        assert grep -q 'database may have migrated' "$CASE_ROOT/installer.log"
        assert grep -q '^restart imonitor.service$' "$SERVICE_LOG"
        assert test -n "$(find "$old_runtime-backups" -name previous-binary -print -quit)"
        ;;
      *)
        assert test "$(grep -Ec '^(stop |restart |openrc .* (stop|restart))' "$SERVICE_LOG" || true)" -eq 0
        ;;
    esac
  else
    if [ "$status" -ne 0 ]; then cat "$CASE_ROOT/installer.log" >&2; exit "$status"; fi
    if [ "$mode" = local-assets ]; then
      assert test "$(grep -c '^https://' "$DOWNLOAD_LOG" || true)" -eq 0
    else
      assert grep -Fq 'https://github.com/iranmonitor/imonitor/releases/download/v2.2.0/imonitor-v2.2.0-linux-amd64.zip' "$DOWNLOAD_LOG"
    fi
    if [ "$mode" = fresh ] || [ "$mode" = generated ]; then
      assert grep -q '^init ' "$INSTALLER_TEST_BINARY_CALLS"
      assert grep -Fq 'FRESH-DATABASE' "$DB_PATH"
      assert grep -Fq -- "--db \"$DB_PATH\" --data-dir \"$RUNTIME_DIR\"" "$SYSTEMD_UNIT"
      assert grep -q '^enable --now imonitor.service$' "$SERVICE_LOG"
      assert grep -q '127.0.0.1:6060/admin/login' "$DOWNLOAD_LOG"
      assert grep -q 'UMask=0077' "$SYSTEMD_UNIT"
      assert grep -q -- '--password-stdin' "$INSTALLER_TEST_BINARY_CALLS"
      assert test ! -f "$RUNTIME_DIR/install-init.json"
      secret=$ADMIN_PASSWORD
      if [ "$mode" = generated ]; then
        secret=$(cat "$INSTALL_ROOT/initial-password")
        assert test "${#secret}" -eq 16
      fi
      if grep -Fq "$secret" "$INSTALLER_TEST_BINARY_CALLS" "$CASE_ROOT/installer.log"; then
        printf 'FAIL password disclosure\n' >&2
        exit 1
      fi
      for protocol in "${PROTOCOLS[@]}"; do
        assert test -f "$INSTALL_ROOT/tools/provision-$protocol.sh"
      done
    else
      assert cmp "$old_service" "$CASE_ROOT/original-service"
      assert cmp "$old_db" "$CASE_ROOT/original-database"
      assert test "$(grep -c '^init ' "$INSTALLER_TEST_BINARY_CALLS" || true)" -eq 0
      assert grep -Fq 'engine-key-sentinel' "$old_runtime/.engine.key"
      assert grep -Fq 'monitor-state-sentinel' "$old_runtime/monitor_state.json"
      assert grep -Fq 'branding-sentinel' "$old_runtime/branding/logo.svg"
      assert grep -q 'INSTALLER_TEST_BINARY_CALLS' "$old_binary"
      assert test -f "$(dirname "$old_binary")/imonitor-bpf"
      assert grep -q "restart $ACTIVE_SERVICE\|openrc $ACTIVE_SERVICE restart" "$SERVICE_LOG"
      local backup
      backup=$(find "$old_runtime-backups" -name previous-binary -print -quit)
      assert test -n "$backup"
      assert cmp "$backup" "$CASE_ROOT/original-binary"
      assert cmp "${backup%/*}/database" "$CASE_ROOT/original-database"
      assert cmp "${backup%/*}/database-wal" "$old_db-wal"
      assert cmp "${backup%/*}/database-shm" "$old_db-shm"
      assert tar -tf "${backup%/*}/runtime.tar" ./monitor_state.json >/dev/null
      (cd "${backup%/*}" && sha256sum -c sha256sums.txt >/dev/null)
      assert grep -q '127.0.0.1:7443/admin/login' "$DOWNLOAD_LOG"
      if [ "$mode" = active-node ]; then assert test "$(grep -c '^stop imonitor.service$' "$SERVICE_LOG" || true)" -eq 0; fi
    fi
  fi
  printf 'PASS %s\n' "$name"
)

run_case fresh-install fresh success
run_case generated-password generated success
run_case local-release-assets local-assets success
run_case reject-unpinned-local-release local-unpinned failure
run_case reject-bad-local-pin local-wrong-pin failure
run_case previous-stable-2.1.0 previous-stable success
run_case paid-1.2.2-packaged packaged success
run_case original-node-service node success
run_case custom-db-and-quoted-paths custom-db success
run_case quoted-openrc-service openrc success
run_case active-node-over-inactive-unit active-node success
run_case reject-corrupt-main corrupt-main failure
run_case reject-corrupt-helper corrupt-helper failure
run_case reject-wrong-version wrong-version failure
run_case reject-corrupt-database bad-db failure
run_case reject-incorrect-manifest-pin bad-pin failure
run_case reject-missing-daemon missing-daemon failure
run_case restore-before-activation rollback failure
run_case preserve-after-activation-failure bad-startup failure

(
  source "$INSTALLER"
  set_download_endpoint iranmonitor.net
  assert test "$DOWNLOAD_BASE_URL" = https://iranmonitor.net/download/imonitor
  set_download_endpoint irnmo.ir
  assert test "$DOWNLOAD_BASE_URL" = https://irnmo.ir/download/imonitor
  IMONITOR_GITHUB_REPOSITORY=example/fork
  set_download_endpoint github
  assert test "$DOWNLOAD_BASE_URL" = https://github.com/example/fork/releases/download/v2.2.0
)
printf 'PASS official-mirrors-and-configurable-repository\n'
(
  source "$INSTALLER"
  openssl() { :; }
  nebula-cert() { :; }
  timeout() { printf '%s\n' "$fixture"; }
  while IFS='|' read -r protocol supported unsupported; do
    fixture=$supported
    assert validate_protocol_dependency "$protocol"
    fixture=$unsupported
    if validate_protocol_dependency "$protocol"; then
      printf 'FAIL accepted unsupported %s\n' "$unsupported" >&2
      exit 1
    fi
    printf 'PASS %s-version-gate\n' "$protocol"
  done <<'VERSIONS'
openvpn|OpenVPN 2.6.13 Linux|OpenVPN 2.5.10
fastd|fastd v22|fastd v21
nebula|Version: 1.10.2|Version: 1.8.2
tinc|tinc version 1.1pre18 (built recently)|tinc version 1.0.36
yggdrasil|Build version: 0.5.5|Build version: 0.5.4
VERSIONS
)
printf 'Installer fixtures: 25 passed\n'
