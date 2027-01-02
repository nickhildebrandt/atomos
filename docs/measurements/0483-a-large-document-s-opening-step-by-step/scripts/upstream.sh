#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Measurement 0483, the comparison: atomos's Text Editor and Debian 13's GNOME
# Text Editor 48.3 open the same files on Weston's headless display, each as
# a program; each process's processor time sampled from /proc/<pid>/stat
# every 20 ms until it has not changed for 2 s ("settled"). GNOME's is
# unpacked from Debian's packages into this block's target/ -- nothing is
# installed on the host.
set -u
block=$PWD; root=$block/target/m0483-upstream
rm -rf "$root"; mkdir -p "$root/debs" "$root/tree" "$root/schemas" "$root/files"
(cd "$root/debs" && apt-get download gnome-text-editor libeditorconfig0 libspelling-1-2 >/dev/null) || { echo "download failed"; exit 1; }
ls "$root/debs"
for deb in "$root"/debs/*.deb; do dpkg-deb -x "$deb" "$root/tree"; done
cp /usr/share/glib-2.0/schemas/*.xml "$root/schemas/"
cp "$root"/tree/usr/share/glib-2.0/schemas/*.xml "$root/schemas/"
glib-compile-schemas "$root/schemas"
nice -n 19 cargo build --locked --release -p atomos-text-editor 2>&1 | tail -2
ours=$block/target/release/atomos-text-editor; theirs=$root/tree/usr/bin/gnome-text-editor
ls -l "$ours" "$theirs"
# The files: Rust source and lines of four characters, 1, 5 and 10 MiB.
for mib in 1 5 10; do
  bytes=$((mib * 1048576))
  awk -v n="$bytes" 'BEGIN { s = 0; i = 0; while (s < n) { i++; t = sprintf("/// Doubles `value` where `name` is given, else returns it.\npub fn function_%d(value: u32, name: &str) -> u32 {\n    match name.chars().next() {\n        Some(first) if value > 10 => value * 2 + 0x1f, // doubled\n        _ => value,\n    }\n}\n\n", i); printf "%s", t; s += length(t) } }' | head -c "$bytes" > "$root/files/rust$mib.rs"
  awk -v n="$bytes" 'BEGIN { s = 0; i = 0; while (s < n) { printf "%04x\n", i % 65536; i++; s += 5 } }' | head -c "$bytes" > "$root/files/short$mib.txt"
done
ls -l "$root/files"
run=$(mktemp -d /tmp/m0483.XXXXXX)
export XDG_RUNTIME_DIR=$run/runtime; mkdir -m 700 "$XDG_RUNTIME_DIR"
weston --backend=headless --renderer=noop --no-config --idle-time=0 --width=1280 --height=1024 --socket=wayland-m0483 >"$run/weston.log" 2>&1 &
weston=$!
for _ in $(seq 100); do [ -S "$XDG_RUNTIME_DIR/wayland-m0483" ] && break; sleep 0.1; done
export WAYLAND_DISPLAY=wayland-m0483 GDK_BACKEND=wayland GSK_RENDERER=cairo GSETTINGS_BACKEND=memory
export GSETTINGS_SCHEMA_DIR=$root/schemas:$block/crates/atomos-text-editor/tests/fixtures/settings
export XDG_DATA_DIRS=$root/tree/usr/share:$block/crates/atomos-text-editor/data:/usr/share
export LD_LIBRARY_PATH=$root/tree/usr/lib/x86_64-linux-gnu
tick=$(getconf CLK_TCK)
settle() { # program file -> one line
  local program=$1 file=$2 home; home=$(mktemp -d "$run/home.XXXXXX")
  HOME=$home XDG_CONFIG_HOME=$home/config XDG_DATA_HOME=$home/data XDG_STATE_HOME=$home/state XDG_CACHE_HOME=$home/cache \
    dbus-run-session -- "$program" --standalone --ignore-session "$file" >"$home/out.log" 2>&1 &
  local wrapper=$! start; start=$(date +%s%N)
  local pid="" last=-1 last_change=$start now cpu
  while :; do
    now=$(date +%s%N)
    if [ -z "$pid" ]; then
      for child in $(cat /proc/"$wrapper"/task/*/children 2>/dev/null); do
        [ "$(cat "/proc/$child/comm" 2>/dev/null)" = "$(basename "$program" | cut -c1-15)" ] && pid=$child
      done
    fi
    if [ -n "$pid" ] && [ -r "/proc/$pid/stat" ]; then
      read -r -a f < "/proc/$pid/stat"; cpu=$(( f[13] + f[14] ))
      if [ "$cpu" != "$last" ]; then last=$cpu; last_change=$now; fi
      if [ $(( (now - last_change) / 1000000 )) -ge 2000 ]; then break; fi
    fi
    [ $(( (now - start) / 1000000000 )) -ge 180 ] && { echo "TIMEOUT"; break; }
    sleep 0.02
  done
  local rss; rss=$(awk '/VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null)
  echo "0483up program=$(basename "$program") file=$(basename "$file") settled_ms=$(( (last_change - start) / 1000000 )) cpu_ms=$(( last * 1000 / tick )) rss_kib=$rss load=$(cut -d' ' -f1 /proc/loadavg)"
  kill "$pid" 2>/dev/null; wait "$wrapper" 2>/dev/null
  grep -v "^$" "$home/out.log" | head -3 | sed 's/^/  stderr: /'
}
for round in 1 2 3; do
  for file in "$root"/files/*; do
    settle "$theirs" "$file"
    settle "$ours" "$file"
  done
done
kill "$weston"; wait "$weston" 2>/dev/null
rm -rf "$run"
