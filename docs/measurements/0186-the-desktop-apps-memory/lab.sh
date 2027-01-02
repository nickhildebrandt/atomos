#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The appmemory lab: one app, on atomos-compositor --headless, on a private
# session bus, measured after it has idled.
#
#   lab.sh <bindir> <schemadir> <outdir> <label> <program> <idle seconds> [VAR=value...] [-- program args]
#
# Writes <outdir>/<label>.{smaps,rollup,status,threads,app.log,comp.log,breakdown}.
set -uo pipefail
bindir=$1 schemas=$2 out=$3 label=$4 program=$5 idle=$6; shift 6
extra=(); args=()
while [ $# -gt 0 ]; do
    if [ "$1" = "--" ]; then shift; args=("$@"); break; fi
    extra+=("$1"); shift
done
here=$(dirname "$(realpath "$0")")
mkdir -p "$out" /srv/work/appmem-lab
R=$(mktemp -d /srv/work/appmem-lab/run.XXXXXX)
mkdir -p "$R/run" "$R/home" "$R/config" "$R/data" "$R/cache" "$R/state"; chmod 700 "$R/run"
pids=()
if [ -n "${LAB_KEYFILE:-}" ]; then mkdir -p "$R/config/glib-2.0/settings"; cp "$LAB_KEYFILE" "$R/config/glib-2.0/settings/keyfile"; fi
cleanup() { for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null; done; sleep 1; if [ -n "${LAB_WRAP:-}" ]; then for _ in $(seq 1 240); do kill -0 "${pids[2]}" 2>/dev/null || break; sleep 0.5; done; fi; for p in "${pids[@]}"; do kill -KILL "$p" 2>/dev/null; done; rm -rf "$R"; }
trap cleanup EXIT
base=(HOME="$R/home" XDG_RUNTIME_DIR="$R/run" PATH=/usr/bin:/bin LANG=C.UTF-8)
env -i "${base[@]}" GALLIUM_DRIVER=softpipe "$bindir/atomos-compositor" --headless 2>"$out/$label.comp.log" &
pids+=($!)
for _ in $(seq 1 100); do grep -q "serving wayland" "$out/$label.comp.log" && break; sleep 0.2; done
socket=$(grep -o "serving wayland-[0-9]*" "$out/$label.comp.log" | head -1 | awk '{print $2}')
[ -n "$socket" ] || { echo "lab: the compositor did not serve"; cat "$out/$label.comp.log"; exit 2; }
dbus-daemon --session --address="unix:path=$R/run/bus" --nofork --nopidfile 2>/dev/null &
pids+=($!)
for _ in $(seq 1 50); do [ -S "$R/run/bus" ] && break; sleep 0.1; done
start=$(date +%s.%N)
env -i "${base[@]}" WAYLAND_DISPLAY="$socket" DBUS_SESSION_BUS_ADDRESS="unix:path=$R/run/bus" \
    GSETTINGS_SCHEMA_DIR="$schemas" XDG_CONFIG_HOME="$R/config" XDG_DATA_HOME="$R/data" \
    XDG_CACHE_HOME="${LAB_CACHE:-$R/cache}" XDG_STATE_HOME="$R/state" XDG_DATA_DIRS=/usr/local/share:/usr/share \
    XDG_SESSION_TYPE=wayland "${extra[@]}" \
    taskset -c 0-11 ${LAB_WRAP:-} "$bindir/$program" "${args[@]}" >"$out/$label.app.log" 2>&1 &
app=$!; pids+=($app)
sleep "$idle"
if ! kill -0 "$app" 2>/dev/null; then echo "lab: $program ended early"; cat "$out/$label.app.log"; exit 3; fi
# A program that forked (taskset execs, so the pid is the app's own).
cp "/proc/$app/smaps" "$out/$label.smaps"
cp "/proc/$app/smaps_rollup" "$out/$label.rollup"
cp "/proc/$app/status" "$out/$label.status"
awk '{print "cpu-ticks", $14+$15, "threads-cpu-ticks", $14+$15+$16+$17}' "/proc/$app/stat" > "$out/$label.cpu"
for t in /proc/$app/task/*; do cat "$t/comm"; done | sed 's/[0-9]*$//' | sort | uniq -c | sort -rn >"$out/$label.threads"
python3 -I "$here/smaps_breakdown.py" "$out/$label.smaps" 30 "$program" >"$out/$label.breakdown"
pss=$(awk '/^Pss:/{print $2}' "$out/$label.rollup")
echo "$label $program $(cat "$out/$label.cpu") pss_kib=$pss threads=$(awk '/^Threads/{print $2}' "$out/$label.status") renderer_log=$(grep -m1 -i -o 'renderer[^,]*' "$out/$label.app.log" | head -1)"
