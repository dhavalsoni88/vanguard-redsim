#!/usr/bin/env bash
#
# install_generators.sh — install the EXTENDED attack-generation tools so the
# "install-tool" detections in the Coverage tab light up and become fire-now.
#
# The base install ships nmap / hydra / tcpreplay (good for ~17 detections out of
# the box). This adds the established, safe-by-design tools the external_tool and
# flightsim generators drive, so the shipped extended scenarios can fire:
#
#   flightsim        C2 / tunnels / miner / DGA / exfil traffic           (AlphaSOC)
#   impacket         GetUserSPNs, wmiexec, rpcdump, ntlmrelayx            (AD/lateral)
#   netexec (nxc)    SMB account/share scan, spray, remote exec           (lateral)
#   kerbrute         Kerberos user enum + password spray                  (recon)
#   bloodhound-py    AD collection                                         (recon)
#   hping3           bounded SYN burst for Outbound DoS                    (C2)
#   tor / torsocks   TOR Activity                                          (C2)
#   sqlmap           SQL injection activity                                (lateral)
#   freerdp2         RDP auth for Suspicious Remote Desktop                (lateral)
#   ldap-utils       LDAP recon                                            (recon)
#
# These are published security tools; RedSim only orchestrates them, and every
# target is allowlist-checked against REDSIM_LAB_SCOPES. Nothing here is a bespoke
# exploit or payload. Run on the host that FIRES (the appliance or your server).
#
# Usage:  sudo ./install_generators.sh [--flightsim-only] [--no-pip]
set -euo pipefail

FLIGHTSIM_ONLY=0
NO_PIP=0
for a in "$@"; do
  case "$a" in
    --flightsim-only) FLIGHTSIM_ONLY=1;;
    --no-pip) NO_PIP=1;;
    *) echo "unknown arg: $a"; exit 1;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "ERROR: run with sudo (installs system packages)."; exit 1; }

log(){ echo "==> $*"; }

# ---- 1. system packages ----
if command -v apt-get >/dev/null 2>&1; then
  log "apt packages"
  apt-get update -y
  PKGS="curl ca-certificates git python3-pip pipx"
  [ "$FLIGHTSIM_ONLY" -eq 0 ] && PKGS="$PKGS hping3 tor torsocks sqlmap freerdp2-x11 ldap-utils smbclient"
  apt-get install -y $PKGS || echo "WARN: some apt packages missing on this release; continuing."
elif command -v dnf >/dev/null 2>&1; then
  log "dnf packages"
  PKGS="curl ca-certificates git python3-pip pipx"
  [ "$FLIGHTSIM_ONLY" -eq 0 ] && PKGS="$PKGS hping3 tor sqlmap freerdp ldap"
  dnf install -y $PKGS || echo "WARN: some dnf packages missing; continuing."
else
  echo "WARN: no apt/dnf — install flightsim/impacket/netexec/kerbrute yourself."
fi

# ---- 2. flightsim (single static binary) ----
if ! command -v flightsim >/dev/null 2>&1; then
  log "flightsim (AlphaSOC)"
  ARCH="$(uname -m)"; case "$ARCH" in x86_64) FA=amd64;; aarch64|arm64) FA=arm64;; *) FA=amd64;; esac
  # Release assets are version-stamped (flightsim_<ver>_linux_amd64.tar.gz), so a
  # static /latest/download/ URL 404s — resolve the real asset URL from the API.
  URL="$(curl -fsSL https://api.github.com/repos/alphasoc/flightsim/releases/latest 2>/dev/null \
         | grep -oE "https://[^\"]*_linux_${FA}\.tar\.gz" | head -1)"
  if [ -n "$URL" ] && curl -fsSL "$URL" -o /tmp/flightsim.tgz 2>/dev/null; then
    mkdir -p /tmp/fs-extract && tar -xzf /tmp/flightsim.tgz -C /tmp/fs-extract 2>/dev/null || true
    BIN="$(find /tmp/fs-extract -type f -name flightsim | head -1)"
    [ -n "$BIN" ] && install -m755 "$BIN" /usr/local/bin/flightsim
    rm -rf /tmp/flightsim.tgz /tmp/fs-extract
    command -v flightsim >/dev/null 2>&1 && log "flightsim installed ($(flightsim version 2>/dev/null | head -1))" \
      || echo "WARN: flightsim not on PATH — check /usr/local/bin."
  else
    echo "WARN: could not resolve/download flightsim (no egress, or API rate-limited)."
    echo "      Manual: download flightsim_*_linux_${FA}.tar.gz from github.com/alphasoc/flightsim/releases,"
    echo "      then: sudo install -m755 flightsim /usr/local/bin/flightsim"
  fi
else
  log "flightsim already present"
fi

[ "$FLIGHTSIM_ONLY" -eq 1 ] && { log "done (flightsim only)"; exit 0; }

# ---- 3. python tools via pipx (isolated, on PATH) ----
# NOTE: kerbrute is a Go binary (ropnop/kerbrute), NOT a pip package — it's handled
# separately below. Only genuine pip projects go through pipx here.
if [ "$NO_PIP" -eq 0 ] && command -v pipx >/dev/null 2>&1; then
  export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin
  # NetExec is not reliably on PyPI under the name 'netexec' — install from its
  # GitHub repo (its own documented method). Others are genuine PyPI projects.
  for pkg in impacket netexec bloodhound; do
    case "$pkg" in
      netexec) src="git+https://github.com/Pennyw0rth/NetExec.git" ;;
      *)       src="$pkg" ;;
    esac
    log "pipx install $pkg ($src)"
    pipx install "$src" 2>/dev/null || pipx upgrade "$pkg" 2>/dev/null || echo "WARN: pipx $pkg failed (may need manual install)."
  done
  # ensure the 'nxc' command name exists even if only 'netexec' was produced
  if ! command -v nxc >/dev/null 2>&1 && command -v netexec >/dev/null 2>&1; then
    ln -sf "$(command -v netexec)" "${PIPX_BIN_DIR:-/usr/local/bin}/nxc" 2>/dev/null || true
  fi
elif [ "$NO_PIP" -eq 0 ]; then
  echo "WARN: pipx not available — install impacket/netexec manually."
fi

# ---- 3b. kerbrute (Go binary, version-stamped release asset) ----
if ! command -v kerbrute >/dev/null 2>&1; then
  log "kerbrute (ropnop)"
  KA="$(uname -m)"; case "$KA" in x86_64) KFA=amd64;; aarch64|arm64) KFA=arm64;; *) KFA=amd64;; esac
  KURL="$(curl -fsSL https://api.github.com/repos/ropnop/kerbrute/releases/latest 2>/dev/null \
          | grep -oE "https://[^\"]*kerbrute_linux_${KFA}" | head -1)"
  if [ -n "$KURL" ] && curl -fsSL "$KURL" -o /usr/local/bin/kerbrute 2>/dev/null; then
    chmod +x /usr/local/bin/kerbrute
    log "kerbrute installed"
  else
    echo "WARN: could not download kerbrute (no egress / API rate-limited). Get it from github.com/ropnop/kerbrute/releases."
  fi
fi

# ---- 4. report ----
echo
log "generator tool check"
for t in flightsim nmap hydra tcpreplay nxc netexec GetUserSPNs.py wmiexec.py rpcdump.py ntlmrelayx.py kerbrute bloodhound-python hping3 torsocks sqlmap xfreerdp; do
  if command -v "$t" >/dev/null 2>&1; then printf "  \033[32m✓\033[0m %s\n" "$t"; else printf "  \033[33m–\033[0m %s (missing)\n" "$t"; fi
done
echo
echo "Now open the console → Coverage tab: the matching detections should show ▶ Fire."
echo "Tip: 'nxc' is NetExec; if only 'netexec' exists, set REDSIM so scenarios use it, or symlink: ln -s \$(command -v netexec) /usr/local/bin/nxc"
