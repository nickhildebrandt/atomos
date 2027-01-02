#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# lab: one passive probe run on the VM vm-run picks by VM_HOST; $1 seconds
set -e
nice -n 19 cargo build --release 2>&1 | tail -1
h=$(hostname)
mkdir -p /var/tmp/guestroom-lane63
out=/dev/shm/guestroom-lane63-$h
mkdir -p "$out"
echo "probe on $h out=$out seconds=$1 start $(date -u +%FT%TZ)"
./target/release/guestroom-probe "$out" /var/tmp/guestroom-lane63/canary-$h "$1"
echo "probe on $h ended $(date -u +%FT%TZ)"
