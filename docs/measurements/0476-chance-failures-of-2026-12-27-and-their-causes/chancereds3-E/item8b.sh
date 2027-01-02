#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Strand E, item 8: the stage "Build the image's caches" of the desktop
# fixture `bounded` (the failing tests' configuration), one build alone and
# N at once, each build in a control group of its own, whose pressure
# totals (cpu, io, memory: microseconds some task of the build stalled) and
# processor time are sampled every 0.2 s beside each build's lines, stamped.
set -u
ROUNDS=${ROUNDS:-"1 3"}
B=$PWD; REL=$B/target/release
SHARED=$PWD/target/e-item8/shared; OUT=$PWD/target/e-item8b; rm -rf "$OUT"; mkdir -p "$OUT"
echo "host $(hostname) nproc $(nproc) loadavg $(cat /proc/loadavg) kernel $(uname -r)"
"$REL/atomos" --version || exit 1
[ -f "$REL/desktop/usr/lib/atomos/atomos-compositor" ] && [ -f "$REL/manual/index.html" ] || { echo "no desktop or manual beside atomos"; exit 1; }
CG=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup); echo "cgroup $CG"; ls "$CG" | tr '\n' ' '; echo
project() { # $1 workspace
  mkdir -p "$1/cache"
  for k in blobs sources packages recipes; do ln -s "$SHARED/$k" "$1/cache/$k"; done
  cat > "$1/atomos.project.yaml" <<'Y'
name: bounded

networks:
  - name: lan
    internet: none

proprietary: true
retention:
  security_evidence: 90d

machines:
  - name: bounded
    instances: one
sites:
  - name: bounded
    timezone: UTC
    people: 10

organisation: Example Bench
title: The test bench of the fixture bounded
language: en
location:
  lookup: none
Y
  cat > "$1/bounded.atomos.yaml" <<'Y'
target: vm

networks:
  - network: lan
    socket: pci-0000:00:10.0
    tagged: false

users:
  - name: ada
    shell: /bin/bash
    service: false

ssh:
  reachable_from: [lan]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILFYIbRS+SIIxvJ+KiHtj9YDxUjMza7jw5emBIjSBvLN desktop@test
    - user: root
      keys: [generate]

acknowledge:
  - warning: root-over-ssh
    digest: 55bf6b7c763b7eb610c54aa1f81614a597785c394e4dbb68ba987549b244823f
    because: the test logs in as root with the key its build made
keyboard: us
locale: C.UTF-8

desktop:
  users: [ada]
packages: [socat]
sleep: allowed
Y
  "$REL/atomos" key create secure-boot-db --machine bounded -p "$1" > "$1/keys.log" 2>&1 \
    && "$REL/atomos" key create pcr-policy --machine bounded -p "$1" >> "$1/keys.log" 2>&1 \
    || { echo "keys for $1:"; cat "$1/keys.log"; }
}
build() { # $1 workspace, $2 cgroup
  mkdir "$2"
  ( echo $BASHPID > "$2/cgroup.procs"
    exec nice -n 19 "$REL/atomos" -v build "$1/bounded.atomos.yaml" --cache "$1/cache" --output "$1/image" \
      --manual "$REL/manual" --desktop "$REL/desktop" ) 2>&1 \
    | while IFS= read -r line; do printf '%s %s\n' "$(date +%s.%N)" "$line"; done > "$1/build.log"
}
sample() { # $1 a file that is there while the builds run, then cgroups: every 0.2 s a line per cgroup
  local running=$1; shift
  while [ -e "$running" ]; do
    now=$(date +%s.%N)
    for g in "$@"; do
      [ -d "$g" ] || continue
      printf '%s %s cpu %s io %s mem %s usage %s load %s\n' "$now" "${g##*/}" \
        "$(sed -n 's/^some .*total=//p' "$g/cpu.pressure")" "$(sed -n 's/^some .*total=//p' "$g/io.pressure")" \
        "$(sed -n 's/^some .*total=//p' "$g/memory.pressure")" "$(sed -n 's/^usage_usec //p' "$g/cpu.stat")" \
        "$(cut -d' ' -f1 /proc/loadavg)"
      for p in $(cat "$g"/cgroup.threads $(find "$g" -mindepth 2 -name cgroup.threads) 2>/dev/null); do
        printf '%s %s task %s %s %s %s\n' "$now" "${g##*/}" "$p" "$(cut -d' ' -f3 /proc/$p/stat 2>/dev/null)" "$(cat /proc/$p/wchan 2>/dev/null)" "$(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | cut -c1-80)"
      done
    done
    sleep 0.2
  done
}
# The load: three `yes` per processor at the run's nice, in a group of their
# own, each loop ended within 5 s of its marker's going.
load() {
  mkdir "$CG/load"; touch "$OUT/load.on"
  for i in $(seq $(( $(nproc) * 3 ))); do
    ( echo $BASHPID > "$CG/load/cgroup.procs"; while [ -e "$OUT/load.on" ]; do timeout 5 yes > /dev/null; done ) &
  done
}
load; echo "== load: $(( $(nproc) * 3 )) yes, loadavg $(cat /proc/loadavg)"
for n in $ROUNDS; do
  groups=(); for i in $(seq "$n"); do project "$OUT/r$n-$i"; groups+=("$CG/r$n-$i"); done
  touch "$OUT/r$n.running"
  sample "$OUT/r$n.running" "${groups[@]}" > "$OUT/r$n.samples" &
  echo "== $n at once: $(date +%T), loadavg $(cat /proc/loadavg)"
  builds=(); for i in $(seq "$n"); do build "$OUT/r$n-$i" "$CG/r$n-$i" & builds+=($!); done
  wait "${builds[@]}"
  rm "$OUT/r$n.running"
  [ "$n" = "${ROUNDS##* }" ] && rm "$OUT/load.on"
  wait "${builds[@]}"
  for i in $(seq "$n"); do
    w="$OUT/r$n-$i"; g="r$n-$i"
    line=$(grep -n "Build the image's caches" "$w/build.log" | tail -1)
    before=$(grep -B1 "Build the image's caches" "$w/build.log" | head -1 | cut -d' ' -f1)
    after=$(grep "Build the image's caches" "$w/build.log" | tail -1 | cut -d' ' -f1)
    echo "-- $g: $(echo "$line" | cut -d' ' -f2- | tr -s ' ')"
    awk -v g="$g" -v from="$before" -v to="$after" '$2==g && $1>=from && $1<=to { if (!n++) {c0=$4; i0=$6; m0=$8; u0=$10} c=$4; i=$6; m=$8; u=$10; l=$12 }
      END { printf "   window %.1f s: cpu-stall %.1f s, io-stall %.1f s, mem-stall %.1f s, cpu-used %.1f s, load %s (samples %d)\n", to-from, (c-c0)/1e6, (i-i0)/1e6, (m-m0)/1e6, (u-u0)/1e6, l, n }' "$OUT/r$n.samples"
    grep -E "sandbox (handed back|refused)|built the image's caches" "$w/build.log" | tail -2 | cut -c1-240
  done
done
# The images and trees go, the logs and samples stay.
wait
for w in "$OUT"/r*-*; do [ -d "$w" ] && rm -rf "$w/image" "$w/cache"; done
echo "== done $(date +%T); logs in $OUT"
