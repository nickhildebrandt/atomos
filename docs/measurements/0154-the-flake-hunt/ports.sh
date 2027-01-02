#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# ports.sh <binary> <runs> <out> <filters...>: the binary's tests named run <runs>
# times in a network namespace of their own whose ephemeral ports are 64, so that a
# port nobody holds is soon another socket's.
set -uo pipefail
bin=$1 runs=$2 out=$3; shift 3
mkdir -p "$out"; : > "$out/summary"
for i in $(seq 1 "$runs"); do
    timeout 600 nice -n 19 unshare --user --map-root-user --net sh -c \
        'ip link set lo up && echo 40000 40063 > /proc/sys/net/ipv4/ip_local_port_range && exec "$@"' _ "$bin" "$@" > "$out/run-$i.log" 2>&1
    rc=$?
    echo "$i $rc" >> "$out/summary"
    [ $rc -eq 0 ] && rm -f "$out/run-$i.log"
done
echo "failed $(awk '$2 != 0' "$out/summary" | wc -l) of $runs"
