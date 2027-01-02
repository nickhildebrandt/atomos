#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# shadercache lab (lane shadercache, 2026-12-23): the compositor's start with
# and without Mesa's shader cache. Runtime drop-ins only; everything undone at
# the end. Run as root on the test laptop, under timeout.
set -u
ROUNDS=${1:-15}
HOLD=${2:-10}
UNIT=atomos-desktop.service
OUT=/srv/work/shadercache-lab/results-$(date +%Y%m%dT%H%M%S)
TR=/sys/kernel/tracing/instances/shadercache
DROP=/run/systemd/system/$UNIT.d
LABDIR=/var/cache/atomos-shadercache-lab
mkdir -p "$OUT" "$DROP"
mkdir "$TR" || exit 1
echo mono >"$TR/trace_clock"
echo 1 >"$TR/events/drm/drm_vblank_event_delivered/enable"
echo 1 >"$TR/tracing_on"
cleanup() {
    rm -f "$DROP/60-shadercache-lab.conf"
    rmdir "$DROP" 2>/dev/null
    systemctl daemon-reload
    echo 0 >"$TR/tracing_on"
    rmdir "$TR"
    rm -rf "$LABDIR"
    systemctl start "$UNIT"
}
trap cleanup EXIT
variant() {
    case $1 in
    off) rm -f "$DROP/60-shadercache-lab.conf" ;;
    disabled) printf '[Service]\nEnvironment=MESA_SHADER_CACHE_DISABLE=true\n' >"$DROP/60-shadercache-lab.conf" ;;
    cold | warm)
        printf '[Service]\nCacheDirectory=atomos-shadercache-lab\nEnvironment=MESA_SHADER_CACHE_DIR=%s MESA_SHADER_CACHE_SHOW_STATS=true\n' "$LABDIR" >"$DROP/60-shadercache-lab.conf"
        [ "$1" = cold ] && rm -rf "$LABDIR"
        ;;
    esac
    systemctl daemon-reload
}
run() {
    local name=$1 i=$2
    variant "$name"
    echo >"$TR/trace"
    systemctl start "$UNIT"
    local start inv
    start=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$UNIT")
    inv=$(systemctl show -p InvocationID --value "$UNIT")
    local pid
    pid=$(systemctl show -p MainPID --value "$UNIT")
    sleep "$HOLD"
    systemctl stop "$UNIT"
    sleep 1
    cp "$TR/trace" "$OUT/$name-$i.trace"
    journalctl -b "_PID=$pid" -o json --no-pager >"$OUT/$name-$i.journal.json"
    du -sb "$LABDIR" 2>/dev/null | cut -f1 >"$OUT/$name-$i.cachebytes"
    printf '%s\t%s\t%s\t%s\n' "$name" "$i" "$start" "$inv" >>"$OUT/runs.tsv"
    sleep 3
}
systemctl stop "$UNIT"
sleep 3
VARIANTS=${3:-cold warm off}
for i in $(seq 1 "$ROUNDS"); do
    if [ "$VARIANTS" = shuffled ]; then
        order=$(printf '%s\n' off disabled cold | shuf | sed 's/^cold$/cold warm/' | tr '\n' ' ')
    else
        order=$VARIANTS
    fi
    printf '%s\t%s\n' "$i" "$order" >>"$OUT/order.tsv"
    for v in $order; do run "$v" "$i"; done
done
echo "$OUT"
