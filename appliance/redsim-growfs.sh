#!/bin/bash
# First-boot root-filesystem grow. The build only enlarges the qcow2 container;
# this expands partition 1 and the ext4 filesystem into that space on first boot,
# then stamps a marker so it never runs again. Safe to re-run (growpart/resize2fs
# are no-ops once the fs already fills the disk).
set -u
MARK=/var/lib/vanguard-redsim/.fs-grown
[ -e "$MARK" ] && exit 0

# Resolve the device holding / (works for /dev/sda, /dev/vda, nvme, etc.)
ROOT_SRC="$(findmnt -n -o SOURCE / || true)"      # e.g. /dev/sda1
case "$ROOT_SRC" in
  /dev/*p[0-9]|/dev/*p[0-9][0-9]) DISK="${ROOT_SRC%p*}"; PART="${ROOT_SRC##*p}";;
  /dev/*[0-9])                    DISK="${ROOT_SRC%[0-9]}"; PART="${ROOT_SRC##*[!0-9]}";;
  *) DISK=""; PART="";;
esac

if [ -n "$DISK" ] && [ -n "$PART" ]; then
  growpart "$DISK" "$PART" || true     # extend the partition to fill the disk
  resize2fs "$ROOT_SRC" || true        # grow the ext4 fs to fill the partition
fi

mkdir -p /var/lib/vanguard-redsim
touch "$MARK"
exit 0
