#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Clone each candidate (blob:none) into the lab, record its commit, scan its lock.
set -u
L=/var/tmp/ecosystemrecipes-lab; mkdir -p $L/src
here=$(pwd)
while IFS=$'\t' read -r eco url lock; do
  name=$(basename "$url")
  d=$L/src/$eco-$name
  [ -d "$d/.git" ] || timeout 600 git clone -q --filter=blob:none "$url" "$d" || { echo "CLONE-FAIL $url"; continue; }
  c=$(git -C "$d" rev-parse HEAD)
  if [ -f "$d/$lock" ]; then r=$(timeout 60 python3 -I "$here/docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/scan.py" "$eco" "$d/$lock" 2>&1 | tail -1); else r="NO $lock"; fi
  echo -e "CAND\t$eco\t$url\t$c\t$r"
done < docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/candidates.tsv
