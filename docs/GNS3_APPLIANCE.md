# Vanguard-RedSim as a GNS3 Appliance

Run Vanguard-RedSim as a node inside your GNS3 topology. The appliance plays two
roles at once: the **attacker** (its generators fire from its position in the
topology at your lab VMs) and the **console host** (its web GUI is reachable from
any other node on the same network — e.g. your Windows 11 VM's browser).

```
          GNS3 topology (e.g. 192.168.20.0/24)
   ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
   │ Windows 11   │     │ Vanguard-    │     │ Ubuntu /AD / │
   │  browser ───▶│────▶│ RedSim       │────▶│ targets      │
   │ :8077 console│     │ (appliance)  │ fire│ 192.168.20.x │
   └──────────────┘     └──────┬───────┘     └──────────────┘
                               │ SPAN/mirror
                          ┌────▼─────┐
                          │ NDR   │  scores detections
                          │ sensor   │
                          └──────────┘
```

Two ways to package it. **QEMU qcow2** is the "virtual appliance" you asked for;
**Docker** is a lighter alternative that GNS3 can open the console for directly.

---

## Option A — QEMU qcow2 appliance

### 1. Build the image (on the R820, has internet + KVM)

```bash
sudo apt-get install -y libguestfs-tools qemu-utils curl
cd vanguard-redsim/appliance
sudo ./build_qcow2.sh
```

This downloads the Ubuntu 24.04 cloud image, bakes in Python + the RedSim repo +
`nmap`/`hydra`/`tcpreplay` + the systemd service, and writes:

- `vanguard-redsim-1.0.qcow2` — the bootable appliance
- `vanguard-redsim.gns3a` — the GNS3 template (with the image's md5/size filled in)

The console service (`vanguard-redsim.service`) is enabled, so it starts on boot
and serves on `0.0.0.0:8077`.

### 2. Import into GNS3

GNS3 GUI → **File ▸ Import appliance** → pick `vanguard-redsim.gns3a` → when it asks
for the image, point it at `vanguard-redsim-1.0.qcow2`. Install for your GNS3 server
(the R820 if that's where GNS3 runs). It appears under **End Devices / Guest**.

> **"This is not the correct file" / MD5 mismatch?** If the **file size matches** but
> the MD5 doesn't, that's normal for a self-built image: a qcow2 is modified the moment
> QEMU opens it, so once you've booted it its hash no longer equals the value baked into
> the `.gns3a`. GNS3's check is meant to verify downloads from the public registry, not
> images you built. **Click Yes** to accept it. To avoid the prompt, import the freshly
> built image *before* powering it on, and keep only one copy of the qcow2 where GNS3
> searches (downloads + GNS3 images dir).

### 3. Give it its icon (optional)

`appliance/vanguard-redsim.svg` is a custom icon (red shield/crosshair) for the
node. The templates deliberately do **not** set a `"symbol"` field — GNS3 treats
a bare symbol name in an appliance template as a lookup into the *official*
GNS3 community symbol registry on GitHub and tries to fetch it from there at
import time, which 404s for anything not actually published there. So this is
a manual, per-template step instead, done entirely from a local file — no
network fetch involved:

- Import the appliance first (step 2 below) so the template/node exists.
- In GNS3, right-click the node (or open the template under Edit ▸ Preferences
  ▸ QEMU/Docker Appliances) → **Change symbol** → **Browse** → select
  `appliance/vanguard-redsim.svg` directly from wherever you unpacked this
  package.
- Skip it if you don't care — it just falls back to the default "guest" icon.

`appliance/vanguard-redsim-icon.png` (64×64) is the same artwork as a flat PNG,
for anything outside GNS3 that wants a plain image file (a wiki page, a README,
a topology diagram export) rather than the GNS3 symbol itself.

### 4. Drop it in the topology and give it a network

- Drag **Vanguard-RedSim** onto the canvas and link its NIC to the same switch/
  segment as your target VMs and the NDR sensor's SPAN source.
- It needs an IP on that segment. The image uses **DHCP** by default
  (`/etc/netplan/99-redsim.yaml`). Provide DHCP in the topology via a Cloud/NAT
  node, a router, or a DHCP VM. For a **static IP**, open the node's console
  (GNS3 console button → serial login `redsim` / `vanguard`) and edit that netplan
  file (there's a static example inside it), then `sudo netplan apply`.

### 5. Find its IP and open the console from Windows 11

On the appliance console: `ip a` → note the address (e.g. `192.168.20.9`). Then on
the **Windows 11 node's browser**: `http://192.168.20.9:8077`. That's the full
operator console — runs, scenarios, coverage, captures and settings. The first visit asks
you to choose its password; do that before anything else on the segment can.

---

## Option B — Docker node (lighter; GNS3 opens the console for you)

### 1. Build the image (on the GNS3 server host)

```bash
cd vanguard-redsim
docker build -f appliance/Dockerfile -t vanguard-redsim:1.0 .
```

### 2. Import and use

Import `appliance/vanguard-redsim-docker.gns3a` in GNS3, drop the node, link its
NIC to the topology. Because the template sets `console_type: http` on port 8077,
GNS3's **console button opens the web console directly in your browser** — and it's
also reachable from other nodes at `http://<node-ip>:8077`.

Docker nodes are smaller and boot in seconds; the qcow2 is a fuller VM (useful if
you want a real OS to also run heavier tools interactively).

---

## Configure the appliance (lab scopes, NDR)

The bench only fires at IPs inside `REDSIM_LAB_SCOPES`, so set it to your topology
subnet(s). The console's **Lab** page does it, along with the lab hosts and login, and the
**Sensor** page sets the NDR. Or edit `/opt/vanguard-redsim/.env` on the appliance:

```bash
# on the appliance console / SSH:
sudo nano /opt/vanguard-redsim/.env
#   REDSIM_LAB_SCOPES=192.168.20.0/24
#   VECTRA_BASE_URL=https://<vectra-brain>    (+ token)  -> turns on scoring
sudo systemctl restart vanguard-redsim
```

(Docker node: set the same as environment variables on the node, or exec in and
edit `.env`, then restart the container. Variables set on the node win over what the console
saved each time the container starts.)

Check it's up: `systemctl status vanguard-redsim` (qcow2) or the node's logs.

---

## Add more generators (for more detection coverage)

The base appliance ships `nmap`, `hydra`, `tcpreplay` — enough for the scan/sweep/
darknet, brute-force, and PCAP re-origination scenarios. For the rest (see
`docs/COVERAGE.md`), install the tool on the appliance and the matching
`external_tool` / `flightsim` scenario works:

```bash
# flightsim (C2 / tunnel / miner / exfil patterns)
curl -sSL https://github.com/alphasoc/flightsim/releases/latest/download/flightsim_linux_amd64.tar.gz | tar -xz -C /usr/local/bin
# Impacket + NetExec + kerbrute (AD / lateral)
pipx install impacket ; pipx install netexec
```

---

## Troubleshooting

| Symptom | Check |
|---|---|
| Console unreachable from Win11 | Appliance has an IP on the **same** segment (`ip a`); ping it from Win11; service up (`systemctl status vanguard-redsim`). |
| No IP on the appliance | Topology has no DHCP — set a static IP in `/etc/netplan/99-redsim.yaml` and `netplan apply`, or add a DHCP source. |
| Scenarios all SKIPPED (allowlist) | `REDSIM_LAB_SCOPES` doesn't include the target subnet — add it on the console's Lab page. |
| nmap/tcpreplay "permission denied" | The service runs as root for raw sockets; if you changed the user, restore root or grant `CAP_NET_RAW`/`CAP_NET_ADMIN`. |
| Scenarios fire but UNSCORED | NDR not configured — set `VECTRA_BASE_URL` + token in `.env` (or `VECTRA_MOCK=1` to demo). |
| Boot is slow | Expected on first boot; cloud-init is disabled in the image so it shouldn't hang waiting for a datasource. |

The appliance console login is `redsim` / `vanguard` (and `root` / `vanguard`);
change the password (`REDSIM_ROOT_PW=... ./build_qcow2.sh`, or `passwd` on the node).
