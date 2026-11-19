#!/usr/bin/env bash
#
# build_qcow2.sh — build a Vanguard-RedSim GNS3 QEMU appliance image.
#
# Produces:
#   vanguard-redsim-<ver>.qcow2   a bootable Ubuntu 24.04 image that runs the
#                                 RedSim web console on 0.0.0.0:8077 at boot
#   vanguard-redsim.gns3a         a GNS3 appliance template pointing at it
#
# Uses libguestfs (virt-customize) to bake deps + the repo + the systemd service
# into a copy of the Ubuntu cloud image — no provisioning boot needed. Run this on
# a host with internet + KVM (your R820). It does NOT need GNS3 installed.
#
# Requirements: qemu-img, virt-customize (libguestfs-tools), curl, md5sum, awk.
#   Ubuntu/Debian: sudo apt-get install -y libguestfs-tools qemu-utils curl
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
VER="${REDSIM_VER:-1.0}"
IMG="vanguard-redsim-${VER}.qcow2"
BASE_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
BASE_IMG="noble-server-cloudimg-amd64.img"
DISK_SIZE="${REDSIM_DISK_SIZE:-8G}"
ROOT_PW="${REDSIM_ROOT_PW:-vanguard}"

echo "==> Vanguard-RedSim appliance build (v${VER})"

# ---- 0. must be root ----
# libguestfs (virt-customize) builds a helper appliance from the host kernel at
# /boot/vmlinuz-*, which is mode 0600 (root-only) on Ubuntu/Debian. Running as a
# normal user fails with "supermin exited with error status 1" while "Examining
# the guest". So require root up front with a clear message.
if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run this as root:  sudo ./build_qcow2.sh"
  echo "       (libguestfs can't read /boot/vmlinuz-* as a normal user, which"
  echo "        causes 'supermin exited with error status 1')."
  exit 1
fi

# ---- 0b. tool check ----
for t in qemu-img virt-customize curl md5sum; do
  command -v "$t" >/dev/null 2>&1 || { echo "ERROR: '$t' not found. Install libguestfs-tools + qemu-utils."; exit 1; }
done

cd "$HERE"

# ---- 1. base cloud image ----
if [ ! -f "$BASE_IMG" ]; then
  echo "==> downloading Ubuntu 24.04 cloud image"
  curl -fL -o "$BASE_IMG" "$BASE_URL"
fi

# ---- 2. copy + resize ----
# Flat standalone copy — NOT a backing-file delta. A qcow2 created with
# `-b base.img` stays dependent on that base file by name/path forever;
# GNS3 only imports the one image you point it at, so on another machine
# (or even the same machine, once it's inside GNS3's images dir) that
# backing-file reference resolves to nothing and QEMU refuses to boot it
# ("Could not open backing file"). Copying the base image outright makes
# $IMG fully self-contained — virt-customize then bakes everything into
# this one file, and it's the only file the appliance ever needs again.
echo "==> preparing $IMG (${DISK_SIZE})"
rm -f "$IMG"
# Plain copy of the base image: the GPT partition table, the BIOS-boot partition
# and the installed GRUB are left byte-for-byte intact, so the disk stays bootable
# under GNS3's SeaBIOS. (virt-resize rewrites the partition table to grow the root
# partition offline, which on this GPT+BIOS cloud image can leave GRUB unable to
# boot — a running node with a black console and no traffic.) We only enlarge the
# qcow2 CONTAINER here; a first-boot service (installed below) runs growpart +
# resize2fs to expand the root filesystem into the extra space on first start.
# The build-time package set is trimmed to fit the base ~2 GB, so no build-time
# headroom is needed.
cp "$BASE_IMG" "$IMG"
qemu-img resize "$IMG" "$DISK_SIZE" >/dev/null

# ---- 3. package the repo (exclude build + runtime junk) ----
echo "==> packaging repo"
SRC_TAR="$(mktemp -t redsim-src-XXXX).tar.gz"
SRC_PLAIN="${SRC_TAR%.gz}"
# Plain tar first; .env.example is appended explicitly afterwards because the
# '.env.*' exclusion (which blocks local .env variants) would also drop it.
tar -cf "$SRC_PLAIN" -C "$REPO" \
  --exclude='appliance/*.qcow2*' --exclude='appliance/*.img*' \
  --exclude='appliance/vanguard-redsim.gns3a' \
  --exclude='data' --exclude='__pycache__' --exclude='*.pyc' --exclude='.git' \
  --exclude='.env' --exclude='.env.*' --exclude='.claude' --exclude='.codex' \
  --exclude='auth.json' --exclude='*credentials*' --exclude='*.pem' --exclude='*.key' \
  --exclude='*.db' --exclude='*.db-*' --exclude='*.sqlite*' \
  --exclude='*.log' --exclude='*.qcow2*' --exclude='*.img*' \
  --exclude='venv' --exclude='.venv' --exclude='.pytest_cache' \
  .
if [ -f "$REPO/.env.example" ]; then
  tar -rf "$SRC_PLAIN" -C "$REPO" .env.example
fi
gzip -f "$SRC_PLAIN"
# safety net: refuse to bake an image that still contains secret-shaped files.
# Only the exact template name .env.example is allowed among .env variants.
# Read the FULL listing into a variable first (so a tar failure is caught and a
# truncated/SIGPIPE'd pipeline can't make the check pass), then scan it.
if ! REDSIM_TAR_LISTING="$(tar -tzf "$SRC_TAR")"; then
  echo "ERROR: cannot read source archive '$SRC_TAR'; aborting build." >&2
  rm -f "$SRC_TAR"; exit 1
fi
REDSIM_FORBIDDEN="$(printf '%s\n' "$REDSIM_TAR_LISTING" \
  | grep -E '(^|/)(\.env(\..*)?|auth\.json|\.credentials\.json|.*\.db(-.*)?|vanguard-redsim\.gns3a)$|(^|/)\.(claude|codex)(/|$)' \
  | grep -vE '(^|/)\.env\.example$' || true)"
if [ -n "$REDSIM_FORBIDDEN" ]; then
  echo "ERROR: source archive contains credential-like files; aborting build:" >&2
  printf '%s\n' "$REDSIM_FORBIDDEN" | head -20 >&2
  rm -f "$SRC_TAR"; exit 1
fi

# ---- 4. bake the image ----
echo "==> customizing image (packages, repo, service) — this takes a few minutes"
virt-customize -a "$IMG" \
  --run-command 'apt-get update' \
  --install python3,python3-pip,python3-venv,git,nmap,hydra,tcpreplay,curl,ca-certificates,cloud-guest-utils \
  --mkdir /opt/vanguard-redsim \
  --upload "$SRC_TAR":/tmp/redsim-src.tar.gz \
  --run-command 'tar -xzf /tmp/redsim-src.tar.gz -C /opt/vanguard-redsim && rm -f /tmp/redsim-src.tar.gz' \
  --run-command 'pip3 install --break-system-packages --ignore-installed -r /opt/vanguard-redsim/requirements.txt' \
  --mkdir /var/lib/vanguard-redsim \
  --upload "$HERE/vanguard-redsim.service":/etc/systemd/system/vanguard-redsim.service \
  --upload "$HERE/redsim-growfs.sh":/usr/local/sbin/redsim-growfs.sh \
  --run-command 'chmod +x /usr/local/sbin/redsim-growfs.sh' \
  --upload "$HERE/redsim-growfs.service":/etc/systemd/system/redsim-growfs.service \
  --run-command 'systemctl enable redsim-growfs.service' \
  --upload "$HERE/env.appliance":/opt/vanguard-redsim/.env \
  --upload "$HERE/netplan-99-redsim.yaml":/etc/netplan/99-redsim.yaml \
  --run-command 'chmod 600 /etc/netplan/99-redsim.yaml' \
  --delete /etc/netplan/50-cloud-init.yaml \
  --write '/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg:network: {config: disabled}' \
  --run-command 'touch /etc/cloud/cloud-init.disabled' \
  --run-command 'systemctl enable systemd-networkd.service' \
  --run-command 'systemctl enable vanguard-redsim.service' \
  --run-command 'systemctl enable serial-getty@ttyS0.service 2>/dev/null || true' \
  --run-command 'systemctl mask systemd-networkd-wait-online.service 2>/dev/null || true' \
  --run-command 'sed -i "s|^GRUB_CMDLINE_LINUX_DEFAULT=.*|GRUB_CMDLINE_LINUX_DEFAULT=\"console=tty1 console=ttyS0,115200n8\"|" /etc/default/grub 2>/dev/null || true' \
  --run-command 'grep -q "^GRUB_TERMINAL" /etc/default/grub || echo "GRUB_TERMINAL=\"console serial\"" >> /etc/default/grub' \
  --run-command 'command -v update-grub >/dev/null 2>&1 && update-grub 2>/dev/null || true' \
  --hostname vanguard-redsim \
  --root-password "password:${ROOT_PW}" \
  --run-command 'useradd -m -s /bin/bash -G sudo redsim 2>/dev/null || true' \
  --run-command "echo 'redsim:${ROOT_PW}' | chpasswd" \
  --run-command 'apt-get clean'

rm -f "$SRC_TAR"

# ---- 5. GNS3 appliance template ----
echo "==> writing GNS3 appliance template"
MD5="$(md5sum "$IMG" | awk '{print $1}')"
SIZE="$(stat -c%s "$IMG")"
cat > vanguard-redsim.gns3a <<JSON
{
    "appliance_id": "7f3c2a90-redsim-4b21-9f01-vanguardredsim1",
    "name": "Vanguard-RedSim",
    "category": "guest",
    "description": "Vanguard-RedSim NDR attack-simulation bench. Boots the web operator console on 0.0.0.0:8077; reach it from any VM on the same topology network.",
    "vendor_name": "Vanguard",
    "vendor_url": "https://example.lab",
    "product_name": "Vanguard-RedSim",
    "registry_version": 6,
    "status": "stable",
    "maintainer": "lab",
    "maintainer_email": "lab@example.lab",
    "usage": "After boot, the console serves on http://<appliance-ip>:8077. Find the IP on the GNS3 console (login redsim/${ROOT_PW}, run 'ip a'), then browse to it from another node (e.g. Windows 11). Edit /opt/vanguard-redsim/.env and 'systemctl restart vanguard-redsim' to set lab scopes / NDR.",
    "qemu": {
        "adapter_type": "virtio-net-pci",
        "adapters": 1,
        "ram": 2048,
        "hda_disk_interface": "virtio",
        "arch": "x86_64",
        "console_type": "telnet",
        "boot_priority": "c",
        "kvm": "require"
    },
    "images": [
        {
            "filename": "${IMG}",
            "version": "${VER}",
            "md5sum": "${MD5}",
            "filesize": ${SIZE},
            "download_url": "",
            "direct_download_url": ""
        }
    ],
    "versions": [
        {
            "name": "${VER}",
            "images": {
                "hda_disk_image": "${IMG}"
            }
        }
    ]
}
JSON

echo
echo "==> DONE"
echo "    image    : $HERE/$IMG"
echo "    template : $HERE/vanguard-redsim.gns3a  (md5 $MD5, ${SIZE} bytes)"
echo
echo "Next: in GNS3, File > Import appliance > vanguard-redsim.gns3a, and point it"
echo "at $IMG when prompted. See docs/GNS3_APPLIANCE.md for networking."
echo
echo "NOTE: import this image BEFORE booting it. A qcow2 is modified the moment QEMU"
echo "opens it, so if you power it on first, its MD5 will no longer match the value"
echo "recorded in the .gns3a and GNS3 will warn 'not the correct file'. If the sizes"
echo "match, that warning is harmless for a self-built image — just click Yes."
echo
echo "To light up the EXTENDED coverage detections (flightsim/impacket/netexec/"
echo "kerbrute), after first boot run ONCE on the appliance console:"
echo "    sudo /opt/vanguard-redsim/install_generators.sh"
echo "(these need network + pipx, so they install post-boot, not during this build)."
