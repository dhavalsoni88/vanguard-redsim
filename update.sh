#!/usr/bin/env bash
#
# update.sh — pull the latest Vanguard-RedSim code onto a running appliance/server
# and restart the service. Keeps your .env and data/ (they're git-ignored).
#
# First time on an appliance that wasn't cloned from git, run from the app dir:
#     cd /opt/vanguard-redsim
#     sudo git init -q
#     sudo git remote add origin https://github.com/dhavalsoni88/vanguard-redsim.git
#     sudo ./update.sh
# After that, every update is just:  sudo /opt/vanguard-redsim/update.sh
set -euo pipefail

DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
BRANCH="${REDSIM_BRANCH:-main}"
SERVICE="${REDSIM_SERVICE:-vanguard-redsim}"

cd "$DIR"
[ -d .git ] || { echo "ERROR: $DIR is not a git checkout. See the header of this script for first-time setup."; exit 1; }

echo "==> fetching origin/$BRANCH"
git fetch --depth 1 origin "$BRANCH"
echo "==> updating code (your .env and data/ are preserved)"
git reset --hard "origin/$BRANCH"

# refresh python deps if requirements changed (system install, matches the appliance)
if [ -f requirements.txt ]; then
  echo "==> refreshing python dependencies"
  pip3 install --break-system-packages -q -r requirements.txt 2>/dev/null \
    || pip3 install -q -r requirements.txt 2>/dev/null \
    || echo "WARN: dependency refresh skipped (install them manually if the app fails to start)."
fi

chmod +x install_generators.sh update.sh 2>/dev/null || true

echo "==> restarting $SERVICE"
if systemctl restart "$SERVICE" 2>/dev/null; then
  sleep 1; systemctl is-active "$SERVICE" >/dev/null 2>&1 && echo "    $SERVICE is running." || echo "WARN: $SERVICE not active — check: journalctl -u $SERVICE -n 50"
else
  echo "NOTE: could not restart $SERVICE via systemctl — restart it however you run it."
fi
echo "==> done. Hard-refresh the web console (Ctrl-Shift-R) to load the new UI."
