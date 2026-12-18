#!/bin/sh
set -eu
STATE=/data/state
mkdir -p "$STATE"
if [ ! -f "$STATE/device.key" ]; then
  code=$(jq -r '.enrollment_code // empty' /data/options.json)
  [ -n "$code" ] || { echo "Set enrollment_code (from: findex-server enroll <user> <device> <url>)"; exit 1; }
  findex-agent enroll "$STATE" "$code"
fi
mkdir -p /hassdata
# The partition is mounted read-write by HAOS, so a second mount must match; the mount point
# itself is then made read-only, so nothing here can write to it.
if ! mountpoint -q /hassdata; then
  mount /dev/disk/by-label/hassos-data /hassdata
  mount -o remount,bind,ro /hassdata
fi
export RUST_LOG=info
exec nice -n 19 findex-agent sync "$STATE" /hassdata/supervisor --watch --resync-minutes 360
