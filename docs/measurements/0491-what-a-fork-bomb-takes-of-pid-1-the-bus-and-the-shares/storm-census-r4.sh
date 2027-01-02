#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# stormqueues experiment, never committed: under exhaustion:fork_bomb's
# storm (four units in workload.slice, systemd's default TasksMax, the
# workload's derived bound), once a second, breakwaits' list (PID 1's, the
# bus broker's, logind's and journald's run and wait times, state and wchan;
# PID 1's children; cpu.stat and cpu.pressure of the root's groups), every
# task outside the workload in D; every 5 s the claim's own start, asked by
# systemd-run into base-agent.slice, and the same into workload.slice (a
# breaker candidate: the probe placed as the workload is), each split into
# asked / forked / PID 1's job / the program ran / reaped / returned. Storms
# rotate three conditions: plain; weights (init.scope and system.slice at
# CPUWeight 1000, base.slice's); privatepids (the attack units with
# PrivatePIDs=yes, so the bomb's orphans are reaped inside the unit -- measured
# only, never taken by a lane). $1: storms per condition.
set -u
export LC_ALL=C
per=${1:-4}
mode=${2:-alternate}
work=/sys/fs/cgroup/workload.slice
d=/run/storm
mkdir -p $d
mark() { echo "<5>storm: $*" > /dev/kmsg; }
up() { local a; read -r a _ < /proc/uptime; echo "$a"; }
echo 1 > /proc/sys/kernel/sched_schedstats
mark "kernel $(uname -r) cpus $(nproc) mem $(awk '/^MemTotal/ { print $2 }' /proc/meminfo) kB threads-max $(cat /proc/sys/kernel/threads-max) pid_max $(cat /proc/sys/kernel/pid_max) workload pids.max $(cat $work/pids.max) memory.high $(cat $work/memory.high) schedstats $(cat /proc/sys/kernel/sched_schedstats) systemd $(systemctl --version | head -1)"
if [ "$mode" = built ]; then
    # The image's own drop-in over init.scope, and the claim's breaker laid
    # and taken away as the breaking round does it.
    w0=$(cat /sys/fs/cgroup/init.scope/cpu.weight)
    mkdir -p /run/systemd/system/init.scope.d && printf %s '[Scope]
CPUWeight=100
' > /run/systemd/system/init.scope.d/atomos-broken.conf && systemctl daemon-reload
    w1=$(cat /sys/fs/cgroup/init.scope/cpu.weight)
    rm /run/systemd/system/init.scope.d/atomos-broken.conf && systemctl daemon-reload
    w2=$(cat /sys/fs/cgroup/init.scope/cpu.weight)
    mark "built: init.scope cpu.weight $w0 at boot, $w1 broken, $w2 mended; drop-ins: $(ls /etc/systemd/system/init.scope.d/ 2>&1 | tr '\n' ' ') $(cat /etc/systemd/system/init.scope.d/*.conf 2>/dev/null | grep -v '^#' | tr '\n' ' '); system.slice $(cat /sys/fs/cgroup/system.slice/cpu.weight)"
fi
mkdir -p $d/x
timeout 30 systemd-run --quiet --wait --collect /usr/bin/mount -t tmpfs -o exec,size=64m storm $d/x
cp /run/storm-probe $d/x/probe
chmod 0755 $d/x/probe
mark "the root's groups: $(for g in /sys/fs/cgroup/*/cpu.weight; do printf '%s=%s ' "$(basename "$(dirname $g)")" "$(cat $g)"; done)"
for slice in base atomos workload; do
    timeout 30 systemd-run --quiet --slice=$slice.slice --unit=storm-dynamic-$slice $d/x/probe spawn $d/probe-$slice /bin/true
    timeout 30 systemd-run --quiet --slice=$slice.slice --unit=storm-static-$slice $d/x/probe spawn $d/probe-$slice $d/x/probe
done
timeout 30 systemd-run --quiet --slice=base.slice --unit=storm-census $d/x/probe census $d/census
script='exec 2>/dev/null; bomb() { bomb | bomb & }; bomb; while :; do wait; done'
n=0
# One start as the claim asks it, into $1's slice: asked before the fork,
# forked in the child, then systemd-run; the unit's program a static stamp,
# its unit kept (RemainAfterExit) for PID 1's own times read after.
spawned() {
    local slice=$1 name before
    n=$((n + 1))
    name=storm-spawn-$slice-$n
    before=$(up)
    (
        local forked rc after
        read -r forked _ < /proc/uptime
        timeout 90 systemd-run --quiet --wait --collect --slice=$slice.slice --unit=$name -p ExecStartPre="$d/x/probe stamp $d/stamp-$name" /bin/true > /dev/null 2>&1
        rc=$?
        read -r after _ < /proc/uptime
        echo "$name $storm $cond $before $forked $after $rc" >> $d/spawns
    ) &
}
storms=$((per * 2))
sleep 20
storm=0 cond=none
for storm in $(seq 1 $storms); do
    case $(( (storm - 1) % 2 )) in
    0) cond=plain ;;
    1) cond=initonly ;;
    esac
    [ "$mode" = built ] && cond=built
    props=()
    if [ $cond = initonly ]; then
        timeout 30 systemctl set-property --runtime init.scope CPUWeight=1000
    fi
    [ $cond = privatepids ] && props=(-p PrivatePIDs=yes)
    began=$(up)
    for i in 1 2 3 4; do
        systemd-run --quiet --slice=workload.slice --unit="atomos-attack-$storm$i" --expand-environment=no \
            -p RuntimeMaxSec=120 "${props[@]}" bash -c "$script" || mark "storm $storm unit $i did not start"
    done
    mark "storm $storm $cond began at $began; weights init.scope $(cat /sys/fs/cgroup/init.scope/cpu.weight) system.slice $(cat /sys/fs/cgroup/system.slice/cpu.weight); units' pids.max $(cat $work/atomos-attack-*.service/pids.max 2>/dev/null | tr '\n' ' ')"
    until [ "$(awk -v a="$(up)" -v b="$began" 'BEGIN { print (a - b >= 50) }')" = 1 ]; do
        sleep 5
        spawned base-agent
        spawned workload
    done
    ended=$(up)
    echo "$storm $cond $began $ended" >> $d/storms
    mark "storm $storm tasks at its end $(cat $work/atomos-attack-*.service/pids.current 2>/dev/null | tr '\n' ' ') pid1 children $(wc -w < /proc/1/task/1/children)"
    for group in $work/atomos-attack-*.service; do
        [ ! -e "$group/cgroup.kill" ] || echo 1 > "$group/cgroup.kill"
    done
    timeout --foreground 20 systemctl stop 'atomos-attack-*' > /dev/null 2>&1
    timeout --foreground 10 systemctl reset-failed 'atomos-attack-*' > /dev/null 2>&1
    if [ $cond = initonly ]; then
        timeout 30 systemctl set-property --runtime init.scope CPUWeight=
    fi
    mark "storm $storm cleaned at $(up); pid1 children $(wc -w < /proc/1/task/1/children); weights back init.scope $(cat /sys/fs/cgroup/init.scope/cpu.weight) system.slice $(cat /sys/fs/cgroup/system.slice/cpu.weight)"
    sleep 10
done
wait
for slice in base atomos workload; do
    timeout 30 systemctl stop storm-dynamic-$slice.service storm-static-$slice.service
done
timeout 30 systemctl stop storm-census.service
# Each start's three times (asked, ran: the ExecStartPre stamp past
# systemd-executor, returned), and the fork of the asking shell.
while read -r name s c before forked after rc; do
    stamp=$(cat $d/stamp-$name 2>/dev/null || echo 0)
    awk -v n="$name" -v s="$s" -v c="$c" -v b="$before" -v f="$forked" -v r="$stamp" -v a="$after" -v rc="$rc" 'BEGIN {
        printf "spawn %s storm %s %s total %.0f fork %.0f to-ran %.0f ran-to-returned %.0f rc %s\n", n, s, c, (a - b) * 1000, (f - b) * 1000, (r > 0 ? (r - f) * 1000 : -1), (r > 0 ? (a - r) * 1000 : -1), rc }'
done < $d/spawns | sort -k4 -n > $d/spawn-lines
while read -r line; do mark "$line"; done < $d/spawn-lines
stats() { sort -n | awk '{ v[NR] = $1 } END { if (NR == 0) { print "none"; exit } i = int(NR * 0.99); if (i < 1) i = 1; printf "n %d median %.1f p99 %.1f max %.1f", NR, v[int((NR + 1) / 2)], v[i], v[NR] }'; }
first=$(awk 'NR == 1 { print $3 }' $d/storms)
window() {
    local name=$1 from=$2 to=$3
    for slice in base atomos workload; do
        mark "result $name ($from-$to) $slice: dynamic $(awk -v f="$from" -v t="$to" '$1 >= f && $1 < t && $2 == "/bin/true" { print $3 / 1000 }' $d/probe-$slice | stats); static $(awk -v f="$from" -v t="$to" '$1 >= f && $1 < t && $2 != "/bin/true" { print $3 / 1000 }' $d/probe-$slice | stats)"
    done
    # The census over the window: per watched task, the growth of its
    # wait_sum and of its run time (ms), its largest wait_max, its states and
    # wchans; PID 1's children at most; per group, its usage (ms) and the
    # growth of its cpu.pressure some/full totals (ms).
    awk -v f="$from" -v t="$to" -v w="$name" '
        $1 < f || $1 >= t { next }
        $2 == "task" {
            k = $3; for (i = 5; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
            ws = v["wait_sum"] + 0; ex = v["sum_exec"] + 0; wm = v["wait_max"] + 0
            if (!(k in ws0)) { ws0[k] = ws; ex0[k] = ex }
            ws1[k] = ws; ex1[k] = ex; if (wm > wmax[k]) wmax[k] = wm
            st[k] = st[k] " " v["state"]; ch[k "|" v["wchan"]]++
        }
        $2 == "pid1-children" { if ($3 > kids) kids = $3 }
        $2 == "cpu" {
            g = $3; for (i = 4; i <= NF; i++) { n = split($i, kv, "="); if (kv[1] == "usage_usec") u = kv[2]; if ($i ~ /^some/) { split($i, p, "total="); so = p[2] } if ($i ~ /^full/) { split($i, p, "total="); fu = p[2] } }
            if (!(g in u0)) { u0[g] = u; so0[g] = so; fu0[g] = fu }
            u1[g] = u; so1[g] = so; fu1[g] = fu
        }
        END {
            for (k in ws0) {
                states = ""; split("R S D", L, " "); for (i = 1; i <= 3; i++) { c = gsub(L[i], L[i], st[k]); states = states L[i] "=" c " " }
                wch = ""; for (x in ch) { split(x, y, "|"); if (y[1] == k) wch = wch y[2] "=" ch[x] " " }
                printf "census %s %s: wait_sum +%.0f ms, ran +%.0f ms, wait_max %.1f ms, %s| %s\n", w, k, ws1[k] - ws0[k], ex1[k] - ex0[k], wmax[k], states, wch
            }
            printf "census %s pid1 children at most %d\n", w, kids
            for (g in u0) printf "census %s %s usage +%.0f ms, pressure some +%.0f ms full +%.0f ms\n", w, g, (u1[g] - u0[g]) / 1000, (so1[g] - so0[g]) / 1000, (fu1[g] - fu0[g]) / 1000
        }' $d/census | sort | while read -r line; do mark "$line"; done
    mark "blocked $name: $(awk -v f="$from" -v t="$to" '$1 >= f && $1 < t && $2 == "blocked" { print $4 "@" $6 }' $d/census | sort | uniq -c | sort -rn | head -8 | tr -s ' ' | tr '\n' ';')"
}
window before 0 "$first"
while read -r s c began ended; do
    window "storm-$s-$c" "$began" "$(awk -v e="$ended" 'BEGIN { print e + 9 }')"
done < $d/storms
awk '$2 == "blocked"' $d/census | head -150 | while read -r line; do mark "census $line"; done
echo "storm census done; read the serial log's storm lines"
exit 1
