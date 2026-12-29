#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for script in install.sh scripts/package-release.sh scripts/test-installer.sh scripts/provision-*.sh; do
  bash -n "$script"
done
bash tests/installer-banner.sh
bash scripts/test-installer.sh
if command -v php >/dev/null 2>&1; then
  php -l deploy/site/services-monitoring/index.php
fi
cargo test --locked --bins
cargo build --locked --release --bins
bash scripts/package-release.sh
