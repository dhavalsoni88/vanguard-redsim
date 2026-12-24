#!/usr/bin/env bash
#
# install.sh — install Vanguard-RedSim as a service on a local computer / server.
#
# Idempotent: safe to re-run. Creates a venv, installs the Python deps, writes a
# default .env (only if missing), and installs + enables a systemd service that
# serves the web console on 0.0.0.0:<port>.
#
# Usage:
#   sudo ./install.sh [--port 8077] [--user vanguard] [--install-dir /opt/vanguard-redsim]
#                     [--data-dir /var/lib/vanguard-redsim] [--no-service] [--skip-packages]
#
# Flags:
#   --port N          console port (default 8077)
#   --user U          service account to create/run as (default vanguard)
#   --install-dir D   where the app lives (default /opt/vanguard-redsim)
#   --data-dir D      state dir for the SQLite store + uploads (default /var/lib/vanguard-redsim)
#   --no-service      set everything up but don't install/enable the systemd unit
#   --skip-packages   don't apt/dnf install OS packages (python, nmap, hydra, tcpreplay)
#
set -euo pipefail

PORT=8077
SVC_USER=vanguard
INSTALL_DIR=/opt/vanguard-redsim
DATA_DIR=/var/lib/vanguard-redsim
DO_SERVICE=1
DO_PACKAGES=1

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2;;
    --user) SVC_USER="$2"; shift 2;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    --data-dir) DATA_DIR="$2"; shift 2;;
    --no-service) DO_SERVICE=0; shift;;
    --skip-packages) DO_PACKAGES=0; shift;;
    *) echo "unknown flag: $1"; exit 2;;
  esac
done

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Vanguard-RedSim installer"
echo "    install-dir : $INSTALL_DIR"
echo "    data-dir    : $DATA_DIR"
echo "    user        : $SVC_USER"
echo "    port        : $PORT"
echo "    service     : $([ $DO_SERVICE = 1 ] && echo yes || echo no)"

need_root() {
  if [ "$(id -u)" != "0" ]; then
    echo "ERROR: $1 needs root. Re-run with sudo, or pass --no-service and install deps yourself."
    exit 1
  fi
}

# ---- 1. OS packages ----
if [ "$DO_PACKAGES" = 1 ]; then
  need_root "installing OS packages"
  echo "==> installing OS packages"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y python3 python3-venv python3-pip nmap hydra tcpreplay curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 python3-pip nmap hydra tcpreplay curl ca-certificates
  else
    echo "WARN: no apt/dnf found — install python3/nmap/hydra/tcpreplay yourself, or use --skip-packages"
  fi
fi

# ---- 2. service user ----
if [ "$DO_SERVICE" = 1 ]; then
  need_root "creating the service user + unit"
  if ! id "$SVC_USER" >/dev/null 2>&1; then
    echo "==> creating service user $SVC_USER"
    useradd --system --create-home --shell /usr/sbin/nologin "$SVC_USER" 2>/dev/null || \
      useradd --system --create-home "$SVC_USER" || true
  fi
fi

# ---- 3. install the app ----
echo "==> installing app to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR" "$DATA_DIR"
if [ "$SRC" != "$INSTALL_DIR" ]; then
  cp -r "$SRC"/. "$INSTALL_DIR"/
fi

# ---- 4. venv + deps ----
echo "==> creating venv + installing Python deps"
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --upgrade pip >/dev/null
"$INSTALL_DIR/.venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt"

# ---- 5. default .env (only if missing) ----
if [ ! -f "$INSTALL_DIR/.env" ]; then
  echo "==> writing default .env (edit it for your lab scopes + NDR)"
  cat > "$INSTALL_DIR/.env" <<ENV
REDSIM_DATA_DIR=$DATA_DIR
REDSIM_LAB_SCOPES=192.168.10.0/24,192.168.20.0/24,10.0.0.0/8
REDSIM_EGRESS_MODE=sealed
VECTRA_BASE_URL=
VECTRA_API_TOKEN=
VECTRA_MOCK=0
REDSIM_LLM_BACKEND=none
ENV
else
  echo "==> keeping existing .env"
fi

# ---- 6. permissions ----
if [ "$DO_SERVICE" = 1 ]; then
  chown -R "$SVC_USER":"$SVC_USER" "$INSTALL_DIR" "$DATA_DIR" 2>/dev/null || true
fi

# ---- 7. systemd unit ----
if [ "$DO_SERVICE" = 1 ]; then
  echo "==> installing systemd service"
  cat > /etc/systemd/system/vanguard-redsim.service <<UNIT
[Unit]
Description=Vanguard-RedSim operator console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# Generators need raw sockets (nmap SYN, tcpreplay); grant the caps rather than full root.
User=$SVC_USER
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
WorkingDirectory=$INSTALL_DIR
Environment=PYTHONUNBUFFERED=1
ExecStart=$INSTALL_DIR/.venv/bin/python $INSTALL_DIR/cli.py serve --host 0.0.0.0 --port $PORT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now vanguard-redsim.service
  sleep 1
  systemctl --no-pager --full status vanguard-redsim.service | head -6 || true
fi

echo
echo "==> DONE"
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "    Console: http://${IP:-<this-host>}:${PORT}"
echo "    Open it now and choose its password: until then, whoever opens it first does."
if [ "$DO_SERVICE" = 1 ]; then
  echo "    Manage : systemctl {status|restart|stop} vanguard-redsim"
  echo "    Logs   : journalctl -u vanguard-redsim -f"
else
  echo "    Run    : $INSTALL_DIR/.venv/bin/python $INSTALL_DIR/cli.py serve --port $PORT"
fi
echo "    Config : edit $INSTALL_DIR/.env (lab scopes + NDR), then restart"
