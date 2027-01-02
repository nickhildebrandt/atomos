// SPDX-License-Identifier: Apache-2.0

//! The exhaustion attacks asked again after their mend, as the breaking
//! round breaks and mends them, measured on the pooled machine at a shape of
//! the test's choosing (measurements 0456, 0484, 0520 and 0544): each step's
//! script, the host's load and standstill planted beside the machine, the
//! workload's bounds and a warm cache laid as asked, what each step said, and
//! where the kernel held the base's memory meanwhile.

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::{
    POOLED_CONFIGURATION, Shape, as_root, changed_in_its_project, handed_as, pooled_booted,
    pooled_built, the_machine_measured,
};
use crate::acceptance::pooled_journal::pooled_built_on_a_pool_of;

/// The pooled machine the attacks are asked again on: one processor and
/// 16 GiB, the shape of the machines whose fork bomb's claim failed when it
/// was asked again after its mend (the keeper of 2026-12-25 and the router
/// of 2026-12-26).
pub(crate) const ATTACKED: Shape = Shape {
    processors: 1,
    memory: atomos_qemu::machine::mebibytes(16_384),
};

/// The pooled machine at the office gateway's shape, one processor and
/// 1,280 MiB, the flagship's: the machine whose memory bomb's claim found
/// the base stalled for memory past its budget (measurement 0544).
pub(crate) const AT_THE_FLAGSHIP_S_SHAPE: Shape = Shape {
    processors: 1,
    memory: atomos_qemu::machine::mebibytes(1280),
};

/// Where [`attacks_asked_again_measured`] hands each attack's claim, its
/// timeout, its breaker and its mend over, in a directory of the claim's.
const ASKED_AGAIN: &str = "/run/atomos-asked";

/// One step of a round of [`attacks_asked_again_measured`], run by bash as
/// root with the attack's id, the round, whether processes spin beside it
/// (`1`), the step, what the test daemon tells the claim of the machine
/// ([`super::told_as_the_daemon_tells_it`]), which every ask's unit is
/// given as the daemon gives it, and whether the asks that should hold are
/// asked on a warm cache (`1`; [`WARM`]): `first`, the claim asked as a boot asks it, four
/// processes spinning in the workload for each processor started before it
/// where they are asked for; `broken`, systemd's count of starts forgotten
/// and the claim's breaker run, the claim asked, then the count forgotten
/// again, its mend run and NetworkManager waited for until it finished
/// starting, as the test daemon mends (`breaking::mend`); `again`, the claim
/// asked again, and the spinning processes stopped. The daemon asks a
/// broken claim until it fails and a mended one until it holds; each step
/// here asks once. Every ask runs in a unit of its own in the daemon's
/// slice, which ends only the claim's own command where it ends, so that
/// what a claim leaves running stays beside the asks after it, as it does
/// beside the daemon, whose claims' groups are its own; the claim's exit is
/// said from inside the unit, so that an ask that never ran says none.
/// While it runs, what each process of that unit waits in is read every
/// second by bash's own words, which start no program and, while the claim
/// runs, fork no subshell either: its name and the
/// first three frames of its kernel stack; and where PID 1 or journald waits
/// for a terminal's lock (`tty_lock`), every task whose kernel stack is in a
/// terminal's, the serial driver's or the console's code, with its group,
/// state, times on and waiting for a processor (`schedstat`) and the system
/// call it is in, read up to three times, each four seconds after the last
/// ended (measurement 0484). Said as `MEASURED asked <id>
/// round <n> spinning <0|1> [breaks <exit>] <step> exit <the claim's, or
/// none> took <seconds> wall <ms> left <processes> beside <processes
/// earlier asks left, as it began> [mends <exit>]` -- `wall` the time the
/// ask took by the machine's clock (`/proc/uptime`), read by bash's own
/// words; what the machine's host took the test daemon says of a failed
/// ask itself (roadmap M0.649) -- with the bounds of the tasks then --
/// the kernel's `pid_max`, systemd's `DefaultTasksMax`, the workload's
/// `pids.max` and the refusals its slice counted, and when systemd last
/// loaded its units -- and on the line after it the manager's default
/// standard streams and the controllers the workload's slice enables below
/// it; then the claim's last words, what the unit's processes waited in most
/// often, each attack's unit whose group still holds processes once the ask
/// ended, with its state and four of them at most, each with its name,
/// state, `schedstat` and kernel stack (the stopped-host run of 2026-12-29,
/// measurement 0520: a group's one process outlived its stopped unit), the
/// serial line's count of bytes sent before and after the claim,
/// the tasks read at a terminal's lock, the claim's notes in the journal,
/// systemd's refusals of a start for its rate, the kernel's lines of
/// forks refused and processes killed for memory meanwhile, and as
/// `stalled:` its lines of a processor that stood still (a soft lockup, a
/// clock's long readout interval, an RCU stall or a starved RCU thread, a
/// task blocked); and last, what the machine's memory did meanwhile
/// ([`MEMORY_READINGS`]).
const ASKED_AGAIN_STEP: &str = r#"set -u
id=$1; round=$2; spinning=$3; step=$4; hosted=$5
warm=${6:-0}
dir=/run/atomos-asked/$id; work=/sys/fs/cgroup/workload.slice
slice=$(systemctl show -P ControlGroup atomos-test.slice)
[ -n "$slice" ] || { echo "atomos-test.slice has no group"; exit 1; }
unit=atomos-asked-${id#exhaustion:}-$round-$step; group=/sys/fs/cgroup$slice/$unit.service
read -r -a timed < "$dir/timed"
[ -p "$dir/pause" ] || mkfifo -m 600 "$dir/pause"
. "${dir%/*}/memory"
bounds() { echo "pid_max $(cat /proc/sys/kernel/pid_max) default_tasks $(systemctl show -P DefaultTasksMax) workload_pids_max $(cat $work/pids.max 2>/dev/null) workload_refused $(awk '$1 == "max" { print $2 }' $work/pids.events 2>/dev/null) loaded $(systemctl show -P UnitsLoadTimestampMonotonic)"; }
journal=$(systemctl show -P MainPID systemd-journald.service)
serial() { local line; while read -r line; do case $line in 0:*) echo "${line#0: }"; return ;; esac; done < /proc/tty/driver/serial; }
at_the_terminal() { local pid stack; for pid in 1 "$journal"; do stack=; IFS= read -r -d '' stack < "/proc/$pid/stack"; case $stack in *tty_lock*) return 0 ;; esac; done; return 1; }
terminal() { local task stack comm state group key value times call; printf 'at %ss, the serial line: ' "$SECONDS"; serial; for task in /proc/[0-9]*/task/[0-9]*; do stack=; IFS= read -r -d '' stack < "$task/stack"; case $stack in *tty*|*uart*|*serial8250*|*console*) ;; *) continue ;; esac; comm=; read -r comm < "$task/comm"; group=; read -r group < "$task/cgroup"; state=; while read -r key value; do [ "$key" = State: ] && { state=$value; break; }; done < "$task/status"; times=; read -r times < "$task/schedstat"; call=; read -r call < "$task/syscall"; stack=${stack//"[<0>] "/}; echo "${task#/proc/} $comm [$state] ${group#0::} schedstat $times syscall ${call:-none}: ${stack//$'\n'/ }"; done; } 2>/dev/null
sampled() { local pause pid comm frames line n scans=0 next=0; exec {pause}<> "$dir/pause"; while [ -e "$dir/sampling" ]; do while read -r pid; do comm=; frames=; read -r comm < "/proc/$pid/comm"; n=0; while [ "$n" -lt 3 ] && read -r line; do frames+="${line#*] } "; n=$((n + 1)); done < "/proc/$pid/stack"; echo "$comm: ${frames:-on a processor}"; done < "$group/cgroup.procs"; if [ "$scans" -lt 3 ] && [ "$SECONDS" -ge "$next" ] && at_the_terminal; then terminal >> "$dir/$1.terminal"; scans=$((scans + 1)); next=$((SECONDS + 4)); fi; read -t 1 -u "$pause"; done 2>/dev/null; }
clocked() { local uptime; read -r uptime _ < /proc/uptime; wall_ms=$(( 10#${uptime/./} * 10 )); }
asked() { local began=$SECONDS sampler ended left beside wall; beside=$(cat /sys/fs/cgroup$slice/atomos-asked-*.service/cgroup.procs 2>/dev/null | wc -l); : > "$dir/sampling"; rm -f "$dir/$1.terminal"; echo "before $(serial)" > "$dir/$1.serial"; sampled "$1" > "$dir/$1.waits" & sampler=$!; memory_began "$1"; clocked; wall=$wall_ms; systemd-run --quiet --wait --pipe --collect --slice=atomos-test.slice --unit="$unit" --setenv="$hosted" -p KillMode=process bash -c '"$@"; echo "atomos-asked exit $?"' asked "${timed[@]}" bash "$dir/claim" > "$dir/$1.said" 2>&1; clocked; memory_ended "$1"; rm -f "$dir/sampling"; wait "$sampler"; echo "after $(serial)" >> "$dir/$1.serial"; ended=$(sed -n 's/^atomos-asked exit //p' "$dir/$1.said" | tail -n 1); left=$(cat "$group/cgroup.procs" 2>/dev/null | wc -l); echo "$1 exit ${ended:-none} took $((SECONDS - began)) wall $((wall_ms - wall)) left $left beside $beside"; }
since=$(date +%s)
case $step in
first) [ "$warm" = 0 ] || warmed; if [ "$spinning" = 1 ]; then for i in $(seq 1 $(( $(nproc) * 4 ))); do systemd-run --quiet --collect --slice=workload.slice --unit="atomos-spin-$i" bash -c 'while :; do :; done'; done; fi; said=$(asked first) ;;
broken) systemctl reset-failed; sh "$dir/breaks" > "$dir/breaks.said" 2>&1; breaks=$?; said="breaks $breaks $(asked broken)"; systemctl reset-failed; sh "$dir/mends" > "$dir/mends.said" 2>&1; mends=$?; ! systemctl is-active --quiet NetworkManager.service || nm-online --wait-for-startup --quiet --timeout=60 || mends="$mends, NetworkManager unstarted"; said="$said mends $mends" ;;
again) [ "$warm" = 0 ] || warmed; said=$(asked again); systemctl stop 'atomos-spin-*' > /dev/null 2>&1 ;;
esac
echo "MEASURED asked $id round $round spinning $spinning $said $(bounds)"
echo "the manager's standard streams: $(systemctl show -P DefaultStandardOutput) $(systemctl show -P DefaultStandardError); the workload's controllers below it: $(cat $work/cgroup.subtree_control)"
echo "said: $(grep -v '^atomos-asked exit ' "$dir/$step.said" | tail -n 2 | cut -c1-3000)"
echo "left: $(while read -r pid; do read -r comm < "/proc/$pid/comm"; echo "$pid $comm"; done 2>/dev/null < "$group/cgroup.procs" | paste -sd ' ')"
for unit in "$work"/atomos-attack-*.service; do [ -s "$unit/cgroup.procs" ] || continue; echo "the attack's ${unit##*/} still holds $(wc -l < "$unit/cgroup.procs") process(es), its state $(systemctl show -P ActiveState -P SubState "${unit##*/}" | paste -sd /):"; head -n 4 "$unit/cgroup.procs" | while read -r pid; do comm=; state=; stack=; read -r comm < "/proc/$pid/comm"; state=$(sed -n 's/^State:\t//p' "/proc/$pid/status"); stack=$(head -n 6 "/proc/$pid/stack" | sed 's/^\[<0>\] //' | paste -sd ' '); echo "  $pid $comm [$state] $(cat "/proc/$pid/schedstat"): $stack"; done 2>/dev/null; done
echo "waited in, of $(wc -l < "$dir/$step.waits") readings:"; sort "$dir/$step.waits" | uniq -c | sort -rn | head -n 8 | cut -c1-300
echo "the serial line: $(paste -sd ' ' "$dir/$step.serial")"
[ ! -s "$dir/$step.terminal" ] || { echo "PID 1 or journald waited for the terminal; every task in its code:"; head -c 30000 "$dir/$step.terminal"; }
journalctl --since "@$since" -o cat -t atomos-layers | cut -c1-2000 | tail -n 12
echo "starts refused for their rate: $(journalctl --since "@$since" -o cat _PID=1 | grep -c -E 'start-limit-hit|Start request repeated too quickly')"
journalctl -k --since "@$since" -o short-monotonic | grep -E 'fork rejected|invoked oom-killer|Killed process' | head -n 12
journalctl -k --since "@$since" -o short-monotonic | grep -E 'soft lockup|Long readout interval|rcu.*(stall|starved|wakeup)|blocked for more than' | sed 's/^/stalled: /' | head -n 12
memory_said "$step"
zfs_said "$step"
"#;

/// What [`ASKED_AGAIN_STEP`] reads of the machine's memory around each ask,
/// its words read by the step from `memory` beside the attacks' directories
/// in [`ASKED_AGAIN`]: `memory_began`
/// before the claim starts and `memory_ended` once it answered read
/// `readings` -- the pressure stall of the machine and of every group of the
/// base, `some` and `full`; the base's and the workload's `memory.events`,
/// `memory.current` and `memory.swap.current`; the base's `memory.stat`;
/// `/proc/vmstat`; `/proc/meminfo`'s free, available and cached memory;
/// zram's `mm_stat`; of every process of the base its
/// time on a processor and waiting for one (`schedstat`); and ZFS's cache's
/// statistics (`arcstats`) -- and between
/// them the kernel's tracer records each direct reclaim and compaction, by
/// its task, and each reclaim the kernel throttled (`vmscan`'s
/// `mm_vmscan_direct_reclaim_begin` and `_end`, `mm_vmscan_throttled`,
/// `compaction`'s `mm_compaction_begin` and `_end`) into a buffer of
/// 4 MiB, copied once the ask answered and only then given back its size,
/// the size the kernel says it expands to where it was never expanded -- a
/// ring buffer made smaller drops the pages that hold its oldest events --
/// and the machine's free memory and the tasks of the base -- its threads,
/// which the tracer names -- are read by bash's own words about five times
/// a second (`freed`; a starved machine gave it 27 to 63 readings in its
/// asks of 9 to 13 seconds, more in longer ones), so that a task the tracer saw that
/// was gone once the ask answered -- each start of the claim's in the
/// base, its executor among them -- is still named the base's
/// (`base.slice/gone`), and with the free memory ZFS's cache's size, its
/// target and its dirty data (`anon_size`), as bash reads `arcstats`.
/// `warmed` takes back into memory what the swap holds
/// (`swapoff` and `swapon` of zram, at the priority `/proc/swaps` says,
/// or at the one the kernel gives where it gave the one said, which
/// `swapon` takes from no one) and
/// reads every file of `/usr` once, and says so with the free and cached
/// memory then, or says `warmed: failed` and why ([`WARM`]).
/// `memory_said` then says, as `MEASURED memory <step>:`, the stall of the
/// base and of the machine, the base's groups that stalled, how often and
/// how long the base's tasks reclaimed, compacted and were throttled
/// against every other task's, the machine's own counts of it, the base's
/// pages read back and its events, the least free memory, the free,
/// available and cached memory before the ask, and the tracer's
/// events kept of those written -- or that it read nothing, where either
/// reading is missing; then each task the tracer saw, longest
/// reclaim first, and every reading that changed; and `zfs_said`, as
/// `MEASURED zfs <step>:`, ZFS's cache and dirty data at the least free
/// memory and at their most, its target's least, how often its shrinker was
/// asked by a direct reclaim and by kswapd and its writes throttled for
/// memory, the free memory it keeps and its most -- then the readings of
/// each second -- and, as `MEASURED held <step>:`, the kernel's page tables
/// (`/proc/meminfo`'s `PageTables`) and the journal's group's memory
/// (`memory.current` of `systemd-journald.service`, its group read once by
/// `memory_began`) at the least free memory and at their most, which `freed`
/// reads beside ZFS's. So a stall of the base is named by where the kernel held it:
/// in a reclaim or compaction of its own, which only a machine short of
/// memory as a whole asks of it, or not; and what of the memory ZFS held
/// meanwhile.
const MEMORY_READINGS: &str = r#"t=/sys/kernel/tracing; base=/sys/fs/cgroup/base.slice; swaps=/proc/swaps; arcstats=/proc/spl/kstat/zfs/arcstats
traced="vmscan/mm_vmscan_direct_reclaim_begin vmscan/mm_vmscan_direct_reclaim_end vmscan/mm_vmscan_throttled compaction/mm_compaction_begin compaction/mm_compaction_end"
tracing() { local event rest; [ -w "$t/tracing_on" ] || return 0; echo 0 > "$t/tracing_on"; for event in $traced; do echo "$1" > "$t/events/$event/enable"; done; if [ "$1" = 1 ]; then read -r buffered rest < "$t/buffer_size_kb"; case $rest in *expanded:*) buffered=${rest#*expanded: }; buffered=${buffered%)} ;; esac; echo 4096 > "$t/buffer_size_kb"; echo > "$t/trace"; echo 1 > "$t/tracing_on"; else [ -z "${buffered:-}" ] || echo "$buffered" > "$t/buffer_size_kb"; fi; }
readings() { local f g pid comm on queued rest; sed -n 's/^\(some\|full\) .*total=\([0-9]*\)$/psi.machine.\1 \2/p' /proc/pressure/memory; find "$base" -name memory.pressure | while read -r f; do g=${f#/sys/fs/cgroup/}; g=${g%/memory.pressure}; g=${g//[^A-Za-z0-9@._\/-]/_}; awk -v g="$g" '{ v = $NF; sub(/.*=/, "", v); print "psi." g "." $1, v }' "$f"; done; for g in base.slice workload.slice; do awk -v g="$g" '{ print "events." g "." $1, $2 }' "/sys/fs/cgroup/$g/memory.events"; for f in memory.current memory.swap.current; do echo "$g.$f $(cat "/sys/fs/cgroup/$g/$f")"; done; done; awk '{ print "stat.base." $1, $2 }' "$base/memory.stat"; awk '{ print "vmstat." $1, $2 }' /proc/vmstat; awk '$1 == "MemFree:" || $1 == "MemAvailable:" || $1 == "Cached:" { print "meminfo." substr($1, 1, length($1) - 1), $2 }' /proc/meminfo; [ ! -r /sys/block/zram0/mm_stat ] || awk '{ print "zram.original", $1; print "zram.compressed", $2; print "zram.used", $3; print "zram.huge", $8 }' /sys/block/zram0/mm_stat; find "$base" -name cgroup.procs -exec cat {} + | while read -r pid; do comm=; read -r comm < "/proc/$pid/comm" && read -r on queued rest < "/proc/$pid/schedstat" || continue; comm=${comm//[^A-Za-z0-9._-]/_}; echo "sched.$pid.$comm.on $on"; echo "sched.$pid.$comm.queued $queued"; done 2>/dev/null; [ ! -r "$arcstats" ] || awk 'NR > 2 && NF == 3 { print "arc." $1, $3 }' "$arcstats"; }
warmed() { local priority given=(); priority=$(awk '$1 == "/dev/zram0" { print $5 }' "$swaps"); [ -z "$priority" ] || [ "$priority" -lt -1 ] || given=(--priority "$priority"); [ -n "$priority" ] && swapoff /dev/zram0 && swapon "${given[@]}" /dev/zram0 || { echo "warmed: failed: the swap on /dev/zram0 not taken back, at priority ${priority:-none}: $(paste -sd ';' "$swaps")"; return 1; }; find /usr -xdev -type f -exec cat {} + > /dev/null 2>&1; echo "warmed: the swap taken back at priority ${given[1]:-the kernel gives, it was $priority}, $(awk '$1 == "Cached:" || $1 == "MemFree:" { printf "%s %s kB ", $1, $2 }' /proc/meminfo)"; }
freed() { local pause key value rest threads task free tables journaled size c anon; exec {pause}<> "$dir/pause"; while [ -e "$dir/freeing" ]; do tables=; while read -r key value rest; do case $key in MemFree:) echo "$value"; free=$value ;; PageTables:) tables=$value; break ;; esac; done < /proc/meminfo; journaled=; read -r journaled < "${journald:-}"; if [ -r "$arcstats" ]; then size=; c=; anon=; while read -r key rest value; do case $key in size) size=$value ;; c) c=$value ;; anon_size) anon=$value ;; esac; done < "$arcstats"; echo "$SECONDS ${free:-} ${size:-} ${c:-} ${anon:-} ${tables:-0} ${journaled:-0}" >> "$dir/$1.arc"; fi; for threads in "$base"/cgroup.threads "$base"/*/cgroup.threads "$base"/*/*/cgroup.threads "$base"/*/*/*/cgroup.threads; do while read -r task; do echo "$task" >> "$dir/$1.based"; done < "$threads"; done; read -t 0.2 -u "$pause"; done 2>/dev/null; }
memory_began() { journald=/sys/fs/cgroup$(systemctl show -P ControlGroup systemd-journald.service 2> /dev/null)/memory.current; readings > "$dir/$1.before" 2> /dev/null; : > "$dir/freeing"; : > "$dir/$1.based"; : > "$dir/$1.arc"; freed "$1" > "$dir/$1.free" & freer=$!; rm -f "$dir/$1.trace"; tracing 1; }
memory_ended() { [ ! -w "$t/tracing_on" ] || echo 0 > "$t/tracing_on"; rm -f "$dir/freeing"; wait "$freer"; [ ! -r "$t/trace" ] || { cp "$t/trace" "$dir/$1.trace"; echo > "$t/trace"; }; tracing 0; readings > "$dir/$1.after" 2> /dev/null; }
changed() { awk 'NR == FNR { was[$1] = $2; next } { d = $2 - (($1 in was) ? was[$1] : 0); if (d != 0) printf "%s %.0f\n", $1, d }' "$1" "$2"; }
tasks() { awk -v based="$2" 'FILENAME == based { in_base[$1] = 1; next } { cpu = 0; for (i = 1; i <= NF; i++) if ($i ~ /^\[[0-9]+\]$/) { cpu = i; break }; if (cpu < 2) next; pid = $(cpu - 1); sub(/.*-/, "", pid); comm = $(cpu - 1); sub(/-[0-9]+$/, "", comm); for (j = cpu + 1; j < NF; j++) if ($j ~ /^[0-9]+\.[0-9]+:$/) break; if (j >= NF) next; at = substr($j, 1, length($j) - 1) + 0; event = $(j + 1); seen[pid] = 1; name[pid] = comm; if (event == "mm_vmscan_direct_reclaim_begin:") reclaiming[pid] = at; else if (event == "mm_vmscan_direct_reclaim_end:" && (pid in reclaiming)) { took = at - reclaiming[pid]; reclaims[pid]++; reclaimed[pid] += took; if (took > most[pid]) most[pid] = took; delete reclaiming[pid] } else if (event == "mm_compaction_begin:") compacting[pid] = at; else if (event == "mm_compaction_end:" && (pid in compacting)) { compactions[pid]++; compacted[pid] += at - compacting[pid]; delete compacting[pid] } else if (event == "mm_vmscan_throttled:") { for (k = j + 2; k <= NF; k++) { if ($k ~ /^usect?_delayed=/) { v = $k; sub(/.*=/, "", v); throttles[pid]++; throttled[pid] += v / 1000000 } else if ($k ~ /^reason=/) why[pid] = substr($k, 8) } } } END { for (pid in seen) { group = "gone"; file = "/proc/" pid "/cgroup"; if ((getline line < file) > 0) { group = line; sub(/^0::\/?/, "", group) } else if (pid in in_base) group = "base.slice/gone"; close(file); if (group == "") group = "-"; printf "%s %s %s %d %.1f %.1f %d %.1f %d %.1f %s\n", pid, name[pid], group, reclaims[pid], reclaimed[pid] * 1000, most[pid] * 1000, compactions[pid], compacted[pid] * 1000, throttles[pid], throttled[pid] * 1000, (pid in why) ? why[pid] : "-" } }' "$2" "$1"; }
value() { awk -v k="$1" '$1 == k { v += $2 } END { printf "%.0f\n", v }' "$2"; }
summed() { awk -v p="$1" 'index($1, p) == 1 { v += $2 } END { printf "%.0f\n", v }' "$2"; }
memory_said() { local c="$dir/$1.changed" by="$dir/$1.tasks" kept written least; [ -s "$dir/$1.before" ] && [ -s "$dir/$1.after" ] || { echo "MEASURED memory $1: unread"; return 0; }; changed "$dir/$1.before" "$dir/$1.after" > "$c"; : > "$by"; [ ! -s "$dir/$1.trace" ] || tasks "$dir/$1.trace" "$dir/$1.based" | sort -k5,5nr > "$by"; read -r kept written <<< "$(sed -n 's/^# entries-in-buffer\/entries-written: \([0-9]*\)\/\([0-9]*\).*/\1 \2/p' "$dir/$1.trace" 2>/dev/null)"; least=$(sort -n "$dir/$1.free" | head -n 1)
echo "MEASURED memory $1: stalled base some $(value psi.base.slice.some "$c") full $(value psi.base.slice.full "$c") machine some $(value psi.machine.some "$c") full $(value psi.machine.full "$c") us; its groups $(awk '$1 ~ /^psi\.base\.slice\/.*\.some$/ && $2 > 0 { printf "%s %s, ", substr($1, 16, length($1) - 20), $2 }' "$c"); $(awk '{ k = $3 ~ /^base\.slice/ ? "base" : $3 == "gone" ? "gone" : "rest"; n[k] += $4; ms[k] += $5; cn[k] += $7; cms[k] += $8; tn[k] += $9; tms[k] += $10 } END { split("base gone rest", ks, " "); for (i = 1; i <= 3; i++) { k = ks[i]; printf "%s reclaimed %d times %.1f ms compacted %d times %.1f ms throttled %d times %.1f ms; ", k, n[k], ms[k], cn[k], cms[k], tn[k], tms[k] } }' "$by")allocstall $(summed vmstat.allocstall_ "$c") compact_stall $(value vmstat.compact_stall "$c") pgscan_direct $(value vmstat.pgscan_direct "$c") pgscan_kswapd $(value vmstat.pgscan_kswapd "$c") pswpout $(value vmstat.pswpout "$c") pswpin $(value vmstat.pswpin "$c") oom_kill $(value vmstat.oom_kill "$c"); the base refaulted $(summed stat.base.workingset_refault_ "$c") majfaults $(value stat.base.pgmajfault "$c") events low $(value events.base.slice.low "$c") high $(value events.base.slice.high "$c") max $(value events.base.slice.max "$c"); the workload's events high $(value events.workload.slice.high "$c") max $(value events.workload.slice.max "$c") oom_kill $(value events.workload.slice.oom_kill "$c"); least free ${least:-unread} kB of $(wc -l < "$dir/$1.free") readings, before it free $(value meminfo.MemFree "$dir/$1.before") available $(value meminfo.MemAvailable "$dir/$1.before") cached $(value meminfo.Cached "$dir/$1.before") kB; traced ${kept:-no} events of ${written:-no}"
echo "memory by task (pid comm group, reclaims ms most, compactions ms, throttles ms reason):"; head -n 12 "$by"
echo "memory changed: $(paste -sd ' ' "$c" | cut -c1-12000)"; }
zfs_said() { local c="$dir/$1.changed"; [ -s "$dir/$1.arc" ] && [ -s "$c" ] && [ -s "$dir/$1.after" ] || { echo "MEASURED zfs $1: unread"; return 0; }
echo "MEASURED zfs $1: $(awk 'NF == 7 { n++; if (least == "" || $2 < least) { least = $2; at_size = $3; at_anon = $5; at = $1 } if ($3 > size) size = $3; if ($5 > anon) anon = $5; if (c == "" || $4 < c) c = $4 } END { printf "at the least free %d kB, %d s in, the ARC %.0f MiB, dirty %.0f MiB; the ARC at most %.0f MiB, dirty at most %.0f MiB, its target at least %.0f MiB, of %d readings", least, at, at_size / 1048576, at_anon / 1048576, size / 1048576, anon / 1048576, c / 1048576, n }' "$dir/$1.arc"); its shrinker asked by direct reclaim $(value arc.memory_direct_count "$c") times, by kswapd $(value arc.memory_indirect_count "$c"), its writes throttled for memory $(value arc.memory_throttle_count "$c"); its free memory kept $(value arc.arc_sys_free "$dir/$1.after") bytes, its most $(value arc.c_max "$dir/$1.after")"
echo "MEASURED held $1: $(awk 'NF == 7 { if (least == "" || $2 < least) { least = $2; at_tables = $6; at_journal = $7 } if ($6 > tables) tables = $6; if ($7 > journal) journal = $7 } END { printf "at the least free %d kB the page tables %.1f MiB, the journal %.1f MiB; the page tables at most %.1f MiB, the journal at most %.1f MiB", least, at_tables / 1024, at_journal / 1048576, tables / 1024, journal / 1048576 }' "$dir/$1.arc")"
echo "zfs by reading (seconds, free kB, ARC bytes, target, dirty): $(awk 'NR % 5 == 1 { printf "%s %s %.0f %.0f %.0f; ", $1, $2, $3 / 1048576, $4 / 1048576, $5 / 1048576 }' "$dir/$1.arc" | cut -c1-4000)"; }
"#;

/// The environment variable that asks [`attacks_asked_again_measured`] to
/// fill the machine's memory again before each ask that should hold, `1`:
/// what the swap holds taken back and every file of `/usr` read once
/// ([`MEMORY_READINGS`]'s `warmed`), so that each ask's attack reclaims a
/// full page cache as it fills. It does not lay the memory as a start
/// lays it: the first fill of a boot frees for good page cache the start
/// held that neither brings back, and where the machine ran short only
/// each boot's first ask stalled the base, warm or not (measurement 0544):
/// only a boot's first ask meets the memory a start leaves.
const WARM: &str = "ATOMOS_ASKED_AGAIN_WARM";

/// [`WARM`]'s value as the step takes it: `1` where it is `1`, `0` where it
/// is not set.
///
/// # Panics
///
/// Where it is set to anything but `1`.
fn warm_named() -> u8 {
    match std::env::var(WARM).as_deref() {
        Ok("1") => 1,
        Err(std::env::VarError::NotPresent) => 0,
        other => panic!("{WARM} is 1 or not set: {other:?}"),
    }
}

/// The environment variable that names assignments [`attacks_asked_again_measured`]
/// lays as the service manager's own environment before its rounds
/// (`ManagerEnvironment=` of systemd-system.conf(5), in a drop-in under
/// `/run`, then a reload), separated by spaces, each `NAME=value` whose
/// name is an environment variable's as systemd takes it (a letter or `_`,
/// then letters, digits and `_`) and whose value is of letters, digits, `_`,
/// `-` and `.`: the measurement of which of the manager's children open the
/// console with and without them (measurement 0484).
const MANAGER_ENVIRONMENT: &str = "ATOMOS_ASKED_AGAIN_MANAGER_ENVIRONMENT";

/// The environment variable that names how many threads
/// [`attacks_asked_again_measured`] keeps spinning on the host beside the
/// machine through its rounds, a number: a known load on the host's
/// processors, which the machine's processor shares with them.
const HOST_LOAD: &str = "ATOMOS_ASKED_AGAIN_HOST_LOAD";

/// The environment variable that names a standstill of the machine
/// [`attacks_asked_again_measured`] makes in every ask that should hold, in
/// whole seconds: QEMU stopped (`SIGSTOP`) as the claim's first start in the
/// base begins -- its manager's `Started atomos-layers-spawn.service` on the
/// serial line, an event of the ask -- and continued once a timer of that
/// length expired: a host that does not run the machine while the base
/// starts a process, which no steal time shows, as the build hosts'
/// standstills of 2026-12-29 did not.
const STANDSTILL: &str = "ATOMOS_ASKED_AGAIN_STANDSTILL";

/// [`STANDSTILL`]'s value, whole seconds, more than none.
fn standstill_named(value: &str) -> Option<std::time::Duration> {
    value
        .parse()
        .ok()
        .filter(|&seconds: &u64| seconds > 0)
        .map(std::time::Duration::from_secs)
}

#[test]
fn a_standstill_is_named_by_its_length() {
    assert_eq!(
        standstill_named("25").map(|length| length.as_secs()),
        Some(25)
    );
    for refused in ["0", "", "8:25", "25s", "-1", "a"] {
        assert_eq!(standstill_named(refused), None, "{refused} taken");
    }
}

/// Whether a standstill by hand is due, given what the serial line said
/// since its ask began (`after`) and whether the ask has ended: not, where
/// the ask ended first (`Some(false)`) -- a stop then would fall on the
/// asks after it, or on nothing -- due once the base's first start is said
/// (`Some(true)`), and not known yet otherwise (`None`).
fn standstill_due(after: &str, ask_ended: bool) -> Option<bool> {
    if ask_ended {
        Some(false)
    } else if after.contains("Started atomos-layers-spawn.service") {
        Some(true)
    } else {
        None
    }
}

#[test]
fn a_standstill_is_due_at_the_base_s_start_and_never_after_its_ask() {
    // The stopped run of measurement 0520: an ask that failed at once still
    // had its wait for the start's line run its whole patience. Partitions:
    // the start said while the ask runs; nothing said yet; the ask ended,
    // with the start said or not.
    let started = "[  97.1] systemd[1]: Started atomos-layers-spawn.service - /bin/true.\n";
    assert_eq!(standstill_due(started, false), Some(true));
    assert_eq!(
        standstill_due("[  97.0] systemd[1]: Starting x\n", false),
        None
    );
    assert_eq!(standstill_due("", true), Some(false));
    assert_eq!(standstill_due(started, true), Some(false));
}

/// The machine stood still for `length` as the ask whose serial line began
/// at `from` (a byte of [`Machine::said`]) starts its first process in the
/// base: QEMU's process stopped once its manager says
/// `Started atomos-layers-spawn.service` there ([`standstill_due`]) -- not
/// at all where it says none within `patience`, or where the ask `asking`
/// ended first -- and continued as a timer of `length` expires.
///
/// # Panics
///
/// Where QEMU's process cannot be named by a descriptor, or the timer
/// cannot be made or set -- each before QEMU is stopped -- or where the
/// stop, the timer's expiry or the continuation was refused, once QEMU
/// was told to continue.
fn stood_still(
    machine: &Machine,
    from: usize,
    (length, patience): (std::time::Duration, std::time::Duration),
    asking: &std::thread::JoinHandle<String>,
) {
    use std::io::Read as _;

    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    };
    use atomos_syscall_process::process::{Pid, Signal};
    let due = |whole: &str| standstill_due(whole.get(from..).unwrap_or(""), asking.is_finished());
    let waited = machine.try_waiting_for(patience, |whole| due(whole).is_some());
    // Not stopped where the ask ended before the base's start was said, or
    // the start was not said on the serial line.
    if !matches!(waited.map(|whole| due(&whole)), Ok(Some(true))) {
        return;
    }
    let process = Pid::from_child(machine.pid())
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
        .expect("QEMU's process named by a descriptor");
    let timer = timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty())
        .expect("a timer for the standstill");
    // The timer set before the stop, so that nothing between the stop and
    // the continuation can panic and leave the machine stopped.
    timerfd_settime(
        &timer,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: Timespec::from(std::time::Duration::ZERO),
            it_value: Timespec::from(length),
        },
    )
    .expect("the standstill's timer set");
    let stopped = pidfd_send_signal(&process, Signal::STOP);
    let mut expired = [0_u8; 8];
    let read = std::fs::File::from(timer).read_exact(&mut expired);
    let continued = pidfd_send_signal(&process, Signal::CONT);
    assert!(
        stopped.is_ok() && read.is_ok() && continued.is_ok(),
        "the standstill of {length:?}: stopped {stopped:?}, its timer {read:?}, continued \
         {continued:?}"
    );
}

/// What [`STANDSTILL`] and [`HOST_LOAD`] name: the standstill's length, if
/// any, and the threads to spin on the host, none where it names none.
///
/// # Panics
///
/// Where either names what it does not take.
fn host_inputs() -> (Option<std::time::Duration>, usize) {
    let standstill = std::env::var(STANDSTILL).ok().map(|value| {
        standstill_named(&value).unwrap_or_else(|| {
            panic!("{STANDSTILL} names whole seconds, more than none: {value:?}")
        })
    });
    let load: usize = std::env::var(HOST_LOAD).map_or(0, |value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{HOST_LOAD} names a number of threads: {value:?}"))
    });
    (standstill, load)
}

/// Threads spinning on the host beside the machine, a known load, until
/// they are dropped -- at the end of the rounds or as a panic unwinds --
/// which stops and joins them.
struct Spinning {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Spinning {
    /// `threads` threads spinning.
    fn started(threads: usize) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let threads = (0..threads)
            .map(|_| {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    // Ordering: Relaxed -- a spinner's stop flag, read alone; it
                    // publishes nothing, and the thread is joined after it.
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        Self { stop, threads }
    }
}

impl Drop for Spinning {
    fn drop(&mut self) {
        // Ordering: Relaxed -- the spinners' stop flag; it publishes
        // nothing, and each spinner is joined after it.
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for spinner in self.threads.drain(..) {
            // A spinner only loads a flag: it ends once it reads it set.
            let _ended = spinner.join();
        }
    }
}

/// Who opens a terminal while five units start, one after the other, in the
/// base: the kernel's function tracer on `tty_open` for the five starts,
/// said as `MEASURED terminal opens while five units started: <command>
/// <opens>, ...` by the name of each opener -- the manager, journald, and
/// each unit's `systemd-executor`, which runs as `/proc/self/fd/<n>` and so
/// is named by that number until it names itself after its program. Said
/// as unread where the tracer cannot be set to that one function, so that
/// it never traces every function, or where a unit did not start; the
/// tracer is set back to none however the script ends.
const TERMINAL_OPENS: &str = r#"set -u
t=/sys/kernel/tracing
unread() { echo "MEASURED terminal opens unread: $*"; exit 0; }
[ -w "$t/current_tracer" ] || unread "no tracer at $t"
trap 'echo 0 > "$t/tracing_on"; echo nop > "$t/current_tracer"; echo > "$t/set_ftrace_filter"' EXIT
echo 0 > "$t/tracing_on" && echo > "$t/trace" && echo tty_open > "$t/set_ftrace_filter" || unread "tty_open cannot be traced"
echo function > "$t/current_tracer" && echo 1 > "$t/tracing_on" || unread "the function tracer did not start"
started=0
for i in 1 2 3 4 5; do systemd-run --quiet --wait --collect --slice=base-agent.slice /bin/true && started=$((started + 1)); done
echo 0 > "$t/tracing_on"
[ "$started" = 5 ] || unread "$started of five units started"
opened=$(awk '$0 ~ / tty_open / { name = $1; sub(/-[0-9]+$/, "", name); n[name]++ } END { for (name in n) printf "%s %d, ", name, n[name] }' "$t/trace")
echo "MEASURED terminal opens while five units started: ${opened%, }"
"#;

/// The exhaustion attacks `attacks`, each by its id after `exhaustion:`,
/// asked again after their mend as the breaking round breaks and mends them,
/// each ask made once, `rounds` times each in one boot of the pooled machine
/// built in `at` at `shape`, its pool of the capacity [`CAPACITY`] names,
/// or of `capacity` (a line of the fixture's, `capacity: 16GiB`, in place of
/// its own), or of the fixture's: in each round, the claim asked, broken and asked, mended and asked
/// again ([`ASKED_AGAIN_STEP`]), the first half of the rounds quiet and the
/// rest beside processes spinning in the workload. Before the rounds, the
/// service manager's own environment laid where [`MANAGER_ENVIRONMENT`] names
/// it, the workload's bounds where [`WORKLOAD_BOUNDS`] does and the kernel's
/// and ZFS's settings where [`TUNED`] does, the machine's memory said as it
/// is then ([`MEMORY_OF_THE_MACHINE`]), and who opens a terminal while five
/// units start ([`TERMINAL_OPENS`]). Through the rounds, threads spinning on
/// the host beside the machine where [`HOST_LOAD`] names them, in each ask
/// that should hold the machine stood still where [`STANDSTILL`] names a
/// length ([`stood_still`]), and the page cache filled before it where
/// [`WARM`] asks it. Each step printed as it says it, its memory's readings
/// with it ([`MEMORY_READINGS`]), and the machine
/// ([`the_machine_measured`]).
///
/// # Panics
///
/// Where [`WARM`], [`WORKLOAD_BOUNDS`], [`TUNED`], [`CAPACITY`],
/// [`HOST_LOAD`] or [`STANDSTILL`] names what it does not take -- read before anything is
/// built -- the machine does not boot, root's script does not run, the
/// manager's environment named is not of assignments or is not laid, the
/// workload's bounds or the settings are not laid, a machine made ready on a
/// warm cache said that it failed to be, an attack is not claimed with a
/// breaker of commands, or, once every round was asked, a claim did not hold
/// asked or asked again, or held broken, or its breaker or its mend failed,
/// or an ask left a process of its own running -- each named with its round.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn attacks_asked_again_measured(
    at: &Path,
    attacks: &[&str],
    rounds: usize,
    (shape, capacity): (Shape, Option<&str>),
) {
    use atomos_config::expectations::{Breaker, Check};
    // What the variables name, before a build that a slip in one would cost.
    let (standstill, load) = host_inputs();
    let warm = warm_named();
    let workload = workload_named();
    let tuned = tuned_named();
    let capacity = capacity_named().or_else(|| capacity.map(str::to_owned));
    // Built after the project is laid, which a second laying would take its
    // administrator from again.
    let (configuration, own) = match capacity {
        Some(capacity) => pooled_built_on_a_pool_of(at, &capacity),
        None => (
            changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture),
            pooled_built(at),
        ),
    };
    let claims =
        atomos_config::expectations::derive(&crate::acceptance::vm::assembled(&configuration));
    let (machine, port, root, _) = pooled_booted(at, at, &own, shape, (None, &[]), &[]);
    laid_before_the_rounds(port, &root, workload.as_deref(), tuned.as_deref());
    for attack in attacks {
        let id = format!("exhaustion:{attack}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("the machine claims {id}"));
        let (Check::Attack { argv, .. }, Breaker::Commands { breaks, mends, .. }) =
            (&claim.check, &claim.breaker)
        else {
            panic!("{id} is an attack broken by commands");
        };
        let [timeout, killed_after, seconds, shell, command, script] = argv.as_slice() else {
            panic!("{id} runs as timeout's bash: {argv:?}");
        };
        assert_eq!(
            (shell.as_str(), command.as_str()),
            ("bash", "-c"),
            "{id} runs as timeout's bash"
        );
        for (file, content) in [
            ("claim", script.clone()),
            ("timed", format!("{timeout} {killed_after} {seconds}\n")),
            ("breaks", breaks.clone()),
            ("mends", mends.clone()),
        ] {
            let (written, said) = handed_as(
                "root",
                port,
                &root,
                &format!("mkdir -p {ASKED_AGAIN}/{id} && cat > {ASKED_AGAIN}/{id}/{file}"),
                content.as_bytes(),
            );
            assert!(written, "{id}'s {file} was not handed over: {said}");
        }
    }
    let spinners = Spinning::started(load);
    println!(
        "MEASURED the host: {load} threads spinning beside the machine on {} processors; \
         standstill by hand {standstill:?}",
        std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get)
    );
    let mut unheld = Vec::new();
    for attack in attacks {
        let id = format!("exhaustion:{attack}");
        for round in 0..rounds {
            let spinning = u8::from(round >= rounds / 2);
            for step in ["first", "broken", "again"] {
                let script = format!("{} {warm}", step_asked(&id, round, spinning, step));
                let said = asked_standing(
                    (&machine, port, &root),
                    script,
                    standstill.filter(|_| step != "broken"),
                );
                println!("{said}");
                if let Some(why) = not_as_it_should(&said, step) {
                    unheld.push(format!("{id} round {round}: {why}"));
                }
            }
        }
    }
    drop(spinners);
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
    assert!(
        unheld.is_empty(),
        "of {} rounds, these did not go as a breaking round's should:\n{}",
        rounds * attacks.len(),
        unheld.join("\n")
    );
}

/// Every variable that steers [`attacks_asked_again_measured`] away from the
/// run its caller asks for: a measurement's, never a standing test's.
const STEERING: [&str; 7] = [
    WARM,
    MANAGER_ENVIRONMENT,
    HOST_LOAD,
    STANDSTILL,
    WORKLOAD_BOUNDS,
    TUNED,
    CAPACITY,
];

/// Of [`STEERING`], those `set` says are set, in its order.
fn steered_by(set: impl Fn(&str) -> bool) -> Vec<&'static str> {
    STEERING.into_iter().filter(|name| set(name)).collect()
}

/// The breaking round of `attacks` as [`attacks_asked_again_measured`] asks
/// it, for a test that stands rather than a measurement: asked only as its
/// caller asks it, at `capacity` and in `shape`, never steered by a
/// measurement's variables ([`STEERING`]) -- a capacity named for a
/// measurement session would otherwise build another pool than the one the
/// test stands for, and it would pass unseen (the office of realuse-r2
/// failed at 200 GiB).
///
/// # Panics
///
/// Where a variable of [`STEERING`] is set, naming each; and as
/// [`attacks_asked_again_measured`] panics.
pub(crate) fn attacks_asked_again_standing(
    at: &Path,
    attacks: &[&str],
    rounds: usize,
    (shape, capacity): (Shape, Option<&str>),
) {
    let steered = steered_by(|name| std::env::var_os(name).is_some());
    assert!(
        steered.is_empty(),
        "a standing test is asked as its caller asks it, not steered by a \
         measurement's variables: unset {}",
        steered.join(", ")
    );
    attacks_asked_again_measured(at, attacks, rounds, (shape, capacity));
}

/// Verifies: a standing test refuses every variable that steers the
/// harness (fillstall's second review). Technique: partitions -- none set,
/// one, two; and every variable the harness reads named among them.
/// Oracle: specification.
#[test]
fn a_standing_ask_refuses_every_variable_that_steers_a_measurement() {
    assert_eq!(steered_by(|_| false), Vec::<&str>::new());
    assert_eq!(steered_by(|name| name == CAPACITY), vec![CAPACITY]);
    assert_eq!(
        steered_by(|name| name == TUNED || name == WARM),
        vec![WARM, TUNED]
    );
    // Every variable of the harness's, as its source names them.
    let source = include_str!("pooled_asked_again.rs");
    let prefix = ["\"ATOMOS_", "ASKED_AGAIN_"].concat();
    for (at, _) in source.match_indices(&prefix) {
        let name: String = source[at + 1..]
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || *c == '_')
            .collect();
        assert!(
            STEERING.contains(&name.as_str()),
            "{name} steers no standing test"
        );
    }
}

/// What [`attacks_asked_again_measured`] lays on the machine at `port`
/// before its rounds, as root with `root`'s key: the step's script and the
/// memory's readings ([`ASKED_AGAIN_STEP`], [`MEMORY_READINGS`]), the
/// service manager's environment where [`MANAGER_ENVIRONMENT`] names it, the
/// workload's bounds `workload` ([`workload_named`]) and root's script of
/// the kernel's and ZFS's settings `tuned` ([`tuned_named`]); then the
/// machine's memory said as it is ([`MEMORY_OF_THE_MACHINE`]) and who opens
/// a terminal while five units start ([`TERMINAL_OPENS`]), each printed.
///
/// # Panics
///
/// Where a script is not handed over, or the manager's environment, the
/// workload's bounds or the settings are not laid.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn laid_before_the_rounds(port: u16, root: &Path, workload: Option<&str>, tuned: Option<&str>) {
    for (script, path) in [
        (ASKED_AGAIN_STEP, format!("{ASKED_AGAIN}/step")),
        (MEMORY_READINGS, format!("{ASKED_AGAIN}/memory")),
    ] {
        let (written, said) = handed_as(
            "root",
            port,
            root,
            &format!("mkdir -p {ASKED_AGAIN} && cat > {path}"),
            script.as_bytes(),
        );
        assert!(written, "{path} was not handed over: {said}");
    }
    if let Ok(assignments) = std::env::var(MANAGER_ENVIRONMENT) {
        let laid = manager_environment_laid(port, root, &assignments);
        println!("MEASURED the manager's environment laid: {laid}");
    }
    if let Some(bounds) = workload {
        let said = as_root(
            port,
            root,
            &format!("systemctl set-property --runtime workload.slice {bounds} && echo laid"),
        );
        assert!(
            said.lines().any(|line| line.trim() == "laid"),
            "{WORKLOAD_BOUNDS} was not laid: {said}"
        );
        println!("MEASURED {WORKLOAD_BOUNDS} laid: {bounds}");
    }
    if let Some(script) = tuned {
        let said = as_root(port, root, &format!("{script} && echo laid"));
        assert!(
            said.lines().any(|line| line.trim() == "laid"),
            "{TUNED} was not laid: {said}"
        );
        let read_back: Vec<&str> = said
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && *line != "laid")
            .collect();
        println!("MEASURED {TUNED} laid: {}", read_back.join(", "));
    }
    println!("{}", as_root(port, root, MEMORY_OF_THE_MACHINE));
    println!("{}", as_root(port, root, TERMINAL_OPENS));
}

/// Root's script that runs [`ASKED_AGAIN_STEP`] for the attack `id`, the
/// round `round`, processes spinning beside it or not (`spinning`) and the
/// step `step`, handing it what the test daemon tells the claim of the
/// machine ([`super::told_as_the_daemon_tells_it`]); [`WARM`]'s word
/// follows it, as the sixth.
fn step_asked(id: &str, round: usize, spinning: u8, step: &str) -> String {
    format!(
        "bash {ASKED_AGAIN}/step {id} {round} {spinning} {step} {}",
        super::told_as_the_daemon_tells_it()
    )
}

#[test]
fn every_ask_s_unit_is_given_the_daemon_s_word_on_the_machine() {
    // An attack's claim fails where the daemon did not tell it whether the
    // machine is a virtual one, and the step asks it outside the daemon:
    // 48 of 48 asks failed so on 2026-12-30 (basestall's run).
    let told = super::told_as_the_daemon_tells_it();
    assert_eq!(
        told.split_once('='),
        Some((atomos_test_world::answer::HOSTED, "1")),
        "the pooled machine is a QEMU guest, a virtual one"
    );
    let words: Vec<String> = step_asked("exhaustion:fork_bomb", 0, 1, "first")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        words.get(6).map(String::as_str),
        Some(told.as_str()),
        "the step is handed the daemon's word as its fifth argument: {words:?}"
    );
    assert!(
        ASKED_AGAIN_STEP
            .lines()
            .find(|line| line.starts_with("id=$1;"))
            .is_some_and(|line| line.ends_with("; hosted=$5")),
        "the step reads no fifth argument as the daemon's word"
    );
    let asked = ASKED_AGAIN_STEP
        .lines()
        .find(|line| line.starts_with("asked() {"))
        .expect("the step defines asked");
    let units: Vec<&str> = asked.split("systemd-run ").skip(1).collect();
    assert!(
        !units.is_empty()
            && units
                .iter()
                .all(|unit| unit.contains(" --setenv=\"$hosted\" ")),
        "an ask's unit is not given the daemon's word: {asked}"
    );
}

/// What root's `script` says asked of the machine at `port` with `root`'s
/// key, the machine stood still `standstill` long once the base's start was
/// asked where one is named ([`stood_still`]).
fn asked_standing(
    (machine, port, root): (&Machine, u16, &Path),
    script: String,
    standstill: Option<std::time::Duration>,
) -> String {
    let Some(length) = standstill else {
        return as_root(port, root, &script);
    };
    let from = machine.said().len();
    let key = root.to_path_buf();
    let asking = std::thread::spawn(move || as_root(port, &key, &script));
    stood_still(machine, from, (length, Timeout::Boot.duration()), &asking);
    asking.join().expect("the ask's thread ended")
}

/// The environment variable that names the workload's bounds
/// [`attacks_asked_again_measured`] lays over `atomos-init`'s before its
/// rounds (`systemctl set-property --runtime workload.slice`, whose drop-in
/// systemd reads after every other), separated by spaces, each
/// `Property=bytes` as [`a_setting`] takes it: the bounds another rule of
/// decision 0152 would give the machine, asked without building it.
const WORKLOAD_BOUNDS: &str = "ATOMOS_ASKED_AGAIN_WORKLOAD";

/// Whether `setting` is one of [`WORKLOAD_BOUNDS`]': `Property=bytes`, the
/// property's name of letters alone, as systemd's memory properties are,
/// the value whole digits, so that it needs no quoting where it is laid.
fn a_setting(setting: &str) -> bool {
    setting.split_once('=').is_some_and(|(name, value)| {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphabetic())
            && !value.is_empty()
            && value.chars().all(|c| c.is_ascii_digit())
    })
}

#[test]
fn a_setting_is_a_name_and_whole_digits() {
    for taken in ["MemoryMax=402142358", "MemoryHigh=0"] {
        assert!(a_setting(taken), "{taken} refused");
    }
    // No assignment, a name of more than letters, and every value that is
    // no whole number or would leave the command it is laid by.
    for refused in [
        "MemoryMax",
        "=1",
        "Memory1=1",
        "vm.swappiness=1",
        "Memory-Max=1",
        "MemoryMax=",
        "MemoryMax=1G",
        "MemoryMax=1;reboot",
        "MemoryMax=-1",
        "MemoryMax=$(x)",
    ] {
        assert!(!a_setting(refused), "{refused} taken");
    }
}

/// [`WORKLOAD_BOUNDS`]' settings, each as [`a_setting`] takes it, separated
/// by one space; none where it is not set.
///
/// # Panics
///
/// Where it is set to anything but one setting or more, each one
/// [`a_setting`] takes.
fn workload_named() -> Option<String> {
    let named = match std::env::var(WORKLOAD_BOUNDS) {
        Ok(named) => named,
        Err(std::env::VarError::NotPresent) => return None,
        Err(std::env::VarError::NotUnicode(raw)) => {
            panic!("{WORKLOAD_BOUNDS} is not text: {}", raw.display())
        }
    };
    assert!(
        named.split_whitespace().count() > 0 && named.split_whitespace().all(a_setting),
        "{WORKLOAD_BOUNDS} holds Property=bytes settings, a property's name of letters and \
         whole digits: {named:?}"
    );
    Some(named.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The environment variable that names settings of the kernel's memory and
/// of ZFS [`attacks_asked_again_measured`] writes before its rounds,
/// separated by spaces, each as [`a_tuning`] takes it: `vm.<name>=<digits>`,
/// written to `/proc/sys/vm/<name>`, or `zfs.<name>=<digits>`, written to
/// ZFS's module parameter `<name>` -- a remedy of the base's stall measured
/// without building it (measurement 0609).
const TUNED: &str = "ATOMOS_ASKED_AGAIN_TUNED";

/// Whether `tuning` is one of [`TUNED`]'s: `vm.` or `zfs.`, a name of
/// lower-case letters, digits and `_`, as the kernel's and ZFS's settings
/// are named, `=` and whole digits, so that it needs no quoting where it is
/// written and names no file outside the two directories.
fn a_tuning(tuning: &str) -> bool {
    tuning.split_once('=').is_some_and(|(name, value)| {
        let named = name
            .strip_prefix("vm.")
            .or_else(|| name.strip_prefix("zfs."));
        named.is_some_and(|named| {
            !named.is_empty()
                && named
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        }) && !value.is_empty()
            && value.chars().all(|c| c.is_ascii_digit())
    })
}

/// Verifies: the harness's own rule of `ATOMOS_ASKED_AGAIN_TUNED` (measurement
/// 0609). Technique: syntax -- names of the kernel's and of ZFS's, and what
/// is neither, whole digits or not. Oracle: specification.
#[test]
fn a_tuning_is_the_kernel_s_or_zfs_s_name_and_whole_digits() {
    for taken in [
        "vm.watermark_scale_factor=200",
        "zfs.zfs_arc_sys_free=268435456",
        "vm.min_free_kbytes=0",
    ] {
        assert!(a_tuning(taken), "{taken} refused");
    }
    // No assignment, another directory's name, a name that leaves its
    // directory or is not as the kernel names its settings, and every value
    // that is no whole number or would leave the command it is written by.
    for refused in [
        "vm.swappiness",
        "vm.=1",
        "kernel.pid_max=1",
        "zfs_arc_max=1",
        "vm.../x=1",
        "vm.a/b=1",
        "vm.Swappiness=1",
        "zfs.zfs_arc_max=",
        "zfs.zfs_arc_max=1G",
        "zfs.zfs_arc_max=1;reboot",
        "zfs.zfs_arc_max=-1",
    ] {
        assert!(!a_tuning(refused), "{refused} taken");
    }
}

/// The environment variable that names the pooled machine's pool's capacity
/// [`attacks_asked_again_measured`] builds it with, whole gibibytes with
/// `GiB` after them, as [`a_capacity`] takes it, in place of what its caller
/// names: an attack on the pool asked at the capacity a configuration
/// allows (measurement 0609: 2, 20 and 200 GiB).
const CAPACITY: &str = "ATOMOS_ASKED_AGAIN_CAPACITY";

/// Whether `capacity` is one of [`CAPACITY`]'s: whole gibibytes, more than
/// none, and `GiB`.
fn a_capacity(capacity: &str) -> bool {
    capacity.strip_suffix("GiB").is_some_and(|whole| {
        !whole.is_empty()
            && whole.chars().all(|c| c.is_ascii_digit())
            && !whole.trim_start_matches('0').is_empty()
    })
}

/// Verifies: the harness's own rule of `ATOMOS_ASKED_AGAIN_CAPACITY`
/// (measurement 0609). Technique: syntax. Oracle: specification.
#[test]
fn a_capacity_is_whole_gibibytes() {
    for taken in ["2GiB", "200GiB", "020GiB"] {
        assert!(a_capacity(taken), "{taken} refused");
    }
    for refused in [
        "0GiB", "GiB", "2", "2 GiB", "2GB", "2.5GiB", "-2GiB", "2GiB\nx",
    ] {
        assert!(!a_capacity(refused), "{refused} taken");
    }
}

/// The fixture's line of [`CAPACITY`]'s capacity, `capacity: <it>`; none
/// where it is not set.
///
/// # Panics
///
/// Where it is set to anything [`a_capacity`] does not take.
fn capacity_named() -> Option<String> {
    let named = match std::env::var(CAPACITY) {
        Ok(named) => named,
        Err(std::env::VarError::NotPresent) => return None,
        Err(std::env::VarError::NotUnicode(raw)) => {
            panic!("{CAPACITY} is not text: {}", raw.display())
        }
    };
    assert!(
        a_capacity(&named),
        "{CAPACITY} holds whole gibibytes and GiB: {named:?}"
    );
    Some(format!("capacity: {named}"))
}

/// Root's script that writes [`TUNED`]'s settings on the machine, each
/// [`a_tuning`] written to its file and read back, said as `<setting>
/// <value read back>`, and ends at the first it could not write; none where
/// it is not set.
///
/// # Panics
///
/// Where it is set to anything but one setting or more, each one
/// [`a_tuning`] takes.
fn tuned_named() -> Option<String> {
    let named = match std::env::var(TUNED) {
        Ok(named) => named,
        Err(std::env::VarError::NotPresent) => return None,
        Err(std::env::VarError::NotUnicode(raw)) => {
            panic!("{TUNED} is not text: {}", raw.display())
        }
    };
    assert!(
        named.split_whitespace().count() > 0 && named.split_whitespace().all(a_tuning),
        "{TUNED} holds vm.<name>=<digits> and zfs.<name>=<digits> settings: {named:?}"
    );
    Some(tuned_script(&named))
}

/// Root's script that writes the settings `named`, each one [`a_tuning`]
/// takes, separated by white space, as [`tuned_named`] says it.
fn tuned_script(named: &str) -> String {
    named
        .split_whitespace()
        .map(|tuning| {
            let (name, value) = tuning.split_once('=').unwrap_or_default();
            let file = match (name.strip_prefix("vm."), name.strip_prefix("zfs.")) {
                (Some(named), _) => format!("/proc/sys/vm/{named}"),
                (None, named) => {
                    format!("/sys/module/zfs/parameters/{}", named.unwrap_or_default())
                }
            };
            format!("echo {value} > {file} && echo \"{name} $(cat {file})\"")
        })
        .collect::<Vec<_>>()
        .join(" && ")
}

/// Verifies: the harness's own rule of `ATOMOS_ASKED_AGAIN_TUNED` (measurement
/// 0609): each tuning written where the kernel or ZFS reads it. Technique:
/// example. Oracle: the kernel's `/proc/sys` and ZFS's module parameters
/// by name.
#[test]
fn each_tuning_is_written_to_its_file_and_read_back() {
    assert_eq!(
        tuned_script(" vm.watermark_scale_factor=200\tzfs.zfs_arc_sys_free=268435456 "),
        "echo 200 > /proc/sys/vm/watermark_scale_factor && echo \"vm.watermark_scale_factor \
         $(cat /proc/sys/vm/watermark_scale_factor)\" && echo 268435456 > \
         /sys/module/zfs/parameters/zfs_arc_sys_free && echo \"zfs.zfs_arc_sys_free $(cat \
         /sys/module/zfs/parameters/zfs_arc_sys_free)\""
    );
}

/// What the machine's memory is before the rounds, said as `MEASURED the
/// machine's memory:`: `/proc/meminfo`'s total, free and available memory
/// and the kernel's slab it does not give back; the kernel's settings of
/// reclaim and swap; each zone's watermarks and the pages it manages; the
/// compressed swap's size and compressor; the base's floor and the
/// workload's bounds; ZFS's cache at most, at least, its target and now, the
/// free memory it keeps and reckons; and ZFS's settings of its cache, its
/// dirty data and its throttles.
const MEMORY_OF_THE_MACHINE: &str = r#"echo "MEASURED the machine's memory: $(grep -E '^(MemTotal|MemFree|MemAvailable|SUnreclaim):' /proc/meminfo | tr -s ' ' | paste -sd ' '); vm $(for k in min_free_kbytes watermark_scale_factor watermark_boost_factor swappiness page-cluster; do printf '%s %s ' "$k" "$(cat /proc/sys/vm/$k)"; done); zones $(awk '$1 == "Node" { zone = $4 } $1 == "min" || $1 == "low" || $1 == "high" || $1 == "managed" { printf "%s.%s %s ", zone, $1, $2 }' /proc/zoneinfo); zram $(cat /sys/block/zram0/disksize /sys/block/zram0/comp_algorithm 2>/dev/null | paste -sd ' '); base memory.min $(cat /sys/fs/cgroup/base.slice/memory.min); workload memory.high $(cat /sys/fs/cgroup/workload.slice/memory.high 2>/dev/null) memory.max $(cat /sys/fs/cgroup/workload.slice/memory.max 2>/dev/null) memory.swap.max $(cat /sys/fs/cgroup/workload.slice/memory.swap.max 2>/dev/null) (as laid: $(systemctl show -P MemoryHigh -P MemoryMax -P MemorySwapMax workload.slice | paste -sd ' ')); arc $(awk '$1 == "c_max" || $1 == "c_min" || $1 == "c" || $1 == "size" || $1 == "arc_sys_free" || $1 == "memory_free_bytes" || $1 == "memory_available_bytes" { printf "%s %s ", $1, $3 }' /proc/spl/kstat/zfs/arcstats 2>/dev/null); zfs $(for k in zfs_arc_max zfs_arc_min zfs_arc_sys_free zfs_dirty_data_max zfs_arc_shrinker_limit zfs_arc_lotsfree_percent zfs_delay_min_dirty_percent; do printf '%s %s ' "$k" "$(cat /sys/module/zfs/parameters/$k 2>/dev/null)"; done)""#;

/// Lays `assignments`, [`MANAGER_ENVIRONMENT`]'s value, as the service
/// manager's own environment of the machine at `port` (`ManagerEnvironment=`
/// in a drop-in under `/run`, then a reload), and gives them back as laid,
/// separated by one space.
///
/// # Panics
///
/// Where `assignments` is not of assignments as [`an_environment_assignment`]
/// takes them, or the drop-in is not laid and the manager reloaded.
fn manager_environment_laid(port: u16, root: &Path, assignments: &str) -> String {
    assert!(
        assignments.split_whitespace().count() > 0
            && assignments
                .split_whitespace()
                .all(an_environment_assignment),
        "{MANAGER_ENVIRONMENT} holds NAME=value assignments, a variable's name and a value of \
         letters, digits, _, - and .: {assignments:?}"
    );
    let laid = assignments.split_whitespace().collect::<Vec<_>>().join(" ");
    let said = as_root(
        port,
        root,
        &format!(
            "mkdir -p /run/systemd/system.conf.d && printf \
             '[Manager]\\nManagerEnvironment=%s\\n' '{laid}' > \
             /run/systemd/system.conf.d/50-measured.conf && systemctl daemon-reload && echo laid"
        ),
    );
    assert!(
        said.lines().any(|line| line.trim() == "laid"),
        "the manager's environment was not laid: {said}"
    );
    laid
}

/// Whether `assignment` is one of [`MANAGER_ENVIRONMENT`]'s: `NAME=value`,
/// the name an environment variable's as systemd takes one (a letter or
/// `_`, then letters, digits and `_`), the value of letters, digits, `_`,
/// `-` and `.`, so that it needs no quoting where the drop-in is written.
fn an_environment_assignment(assignment: &str) -> bool {
    assignment.split_once('=').is_some_and(|(name, value)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
    })
}

#[test]
fn a_manager_assignment_is_a_variable_s_name_and_a_quoting_free_value() {
    for taken in ["SYSTEMD_LOG_TARGET=journal-or-kmsg", "_A=", "A1=b.c-d_e"] {
        assert!(an_environment_assignment(taken), "{taken} refused");
    }
    // A name systemd ignores, no assignment, and every value that would
    // leave the single quotes the drop-in is written between in root's
    // script, or expand in them.
    for refused in [
        "1A=b", "A", "=b", "A-B=c", "A=b'c", "A=$(x)", "A=`x`", "A=b c", "A=b\\c", "A=b\"c",
    ] {
        assert!(!an_environment_assignment(refused), "{refused} taken");
    }
}

/// Whether `line` of a shell script forks: a command substitution, a
/// pipeline or a background job -- `$((` is arithmetic, done in place.
fn forks(line: &str) -> bool {
    line.match_indices("$(")
        .any(|(at, _)| !line[at + 2..].starts_with('('))
        || line.contains('`')
        || line.contains(" | ")
        || line.contains(" & ")
}

#[test]
fn the_readings_made_while_the_base_waits_fork_nothing() {
    // The sampler and what it calls run while PID 1 may be held: a subshell
    // there is a process the base starts beside the storm it measures.
    let waiting = [
        "serial() {",
        "at_the_terminal() {",
        "terminal() {",
        "sampled() {",
        "clocked() {",
    ];
    for name in waiting {
        let line = ASKED_AGAIN_STEP
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap_or_else(|| panic!("the step defines no {name}"));
        assert!(!forks(line), "{name} forks: {line}");
    }
    // The free memory's reader runs beside the claim as the sampler does.
    let freed = MEMORY_READINGS
        .lines()
        .find(|line| line.starts_with("freed() {"))
        .unwrap_or_else(|| panic!("the memory's readings define no freed"));
    assert!(!forks(freed), "freed forks: {freed}");
    assert!(forks("x=$(serial)") && forks("a | b") && forks("a & b") && forks("`a`"));
    assert!(!forks("n=$((n + 1))"));
}

/// What bash says running `script` with [`MEMORY_READINGS`]' words, read
/// from `memory` in `directory` as the step reads them, the attack's
/// directory (`dir`) `directory`'s `asked` and the tracer's (`t`) its
/// `tracing`; or, where bash fails, what it said.
fn memory_ran(directory: &Path, script: &str) -> Result<String, String> {
    std::fs::create_dir_all(directory.join("asked")).expect("the attack's directory");
    std::fs::write(directory.join("memory"), MEMORY_READINGS).expect("the readings written");
    let ran = atomos_testkit::run::Run::new("bash")
        .args([
            "-c",
            &format!("set -u; dir=$1; . \"${{dir%/*}}/memory\"; t=$2; {script}"),
            "memory",
        ])
        .args([directory.join("asked"), directory.join("tracing")])
        .output()
        .map_err(|error| atomos_error::said(&error))?;
    if ran.status.success() {
        Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&ran.stderr).into_owned())
    }
}

/// The tracer's words the test of the memory's reading files by task, as
/// `trace` writes them: `SELF` the shell's own process, alive, whose group
/// is its own; 4194305 and 4194306, above any `pid_max`, gone, the first of
/// them read in the base while the ask ran.
const TRACED: &str = "\
# tracer: nop
#
# entries-in-buffer/entries-written: 7/9   #P:1
#
#           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION
#              | |         |   |||||     |         |
     atomos-time-4194305 [000] ..... 100.000000: mm_vmscan_direct_reclaim_begin: order=0 gfp_flags=GFP_KERNEL
     atomos-time-4194305 [000] ..... 100.250000: mm_vmscan_direct_reclaim_end: nr_reclaimed=32
 systemd-journal-4194306 [000] ..... 100.300000: mm_vmscan_direct_reclaim_end: nr_reclaimed=4
            bash-SELF [000] ..... 100.400000: mm_vmscan_throttled: nid=0 usec_timeout=100000 usect_delayed=20000 reason=VMSCAN_THROTTLE_NOPROGRESS
            bash-SELF [000] ..... 100.500000: mm_compaction_begin: zone_start=0x1000 migrate_pfn=0x1000 free_pfn=0x4b000 zone_end=0x4b000, mode=sync
            bash-SELF [000] ..... 100.510000: mm_compaction_end: zone_start=0x1000 migrate_pfn=0x1000 free_pfn=0x4b000 zone_end=0x4b000, mode=sync status=complete
            bash-SELF [000] ..... 100.600000: mm_vmscan_direct_reclaim_begin: order=0 gfp_flags=GFP_KERNEL
            bash-SELF [000] ..... 100.700000: mm_vmscan_direct_reclaim_end: nr_reclaimed=8
";

#[test]
fn the_memory_s_reading_files_each_task_by_its_group_and_sums_the_ask() {
    // Partitions of `tasks`: a reclaim begun and ended, one ended whose
    // beginning the buffer did not keep, a throttle with the time it
    // delayed, a compaction; a task alive, one gone, and one gone that was
    // read in the base while the ask ran. Of `memory_said`: an ask read
    // before and after with a trace, one with an empty trace, and one never
    // read before it (`unread`). Oracle: ftrace's lines of
    // `mm_vmscan_direct_reclaim_begin` and `_end`, `mm_vmscan_throttled`
    // and `mm_compaction_begin` and `_end` (Linux 6.12, include/trace/events).
    let directory = tempfile::tempdir().expect("a directory");
    let asked = directory.path().join("asked");
    std::fs::create_dir_all(&asked).expect("the attack's directory");
    let before = "psi.machine.some 1000\npsi.machine.full 500\npsi.base.slice.some 100\n\
                  psi.base.slice.full 50\npsi.base.slice/base-network.slice.some 100\n\
                  vmstat.allocstall_dma32 10\nvmstat.pgscan_direct 100\nmeminfo.MemFree 400000\n\
                  meminfo.MemAvailable 800000\nmeminfo.Cached 500000\n";
    let after = "psi.machine.some 251000\npsi.machine.full 100500\npsi.base.slice.some 300100\n\
                 psi.base.slice.full 200050\npsi.base.slice/base-network.slice.some 250100\n\
                 psi.base.slice/base-agent.slice.some 50000\nvmstat.allocstall_dma32 15\n\
                 vmstat.allocstall_normal 2\nvmstat.pgscan_direct 400\n\
                 stat.base.workingset_refault_file 3\nmeminfo.MemFree 400000\n\
                 meminfo.MemAvailable 800000\nmeminfo.Cached 500000\n";
    for (file, content) in [
        ("first.before", before),
        ("first.after", after),
        ("first.free", "52000\n47000\n60000\n"),
        ("first.based", "4194305\n"),
        ("first.traced", TRACED),
        ("broken.before", before),
        ("broken.after", before),
        ("broken.free", "61000\n"),
        ("broken.based", ""),
        ("broken.trace", ""),
        ("again.after", after),
    ] {
        std::fs::write(asked.join(file), content).expect("a reading written");
    }
    let said = memory_ran(
        directory.path(),
        "sed \"s/SELF/$$/\" \"$dir/first.traced\" > \"$dir/first.trace\"; read -r line < \
         /proc/$$/cgroup; group=${line#0::}; group=${group#/}; echo \"self $$ ${group:--}\"; \
         memory_said first; memory_said broken; memory_said again",
    )
    .unwrap_or_else(|why| panic!("bash failed: {why}"));
    let mut lines = said.lines();
    let (pid, group) = lines
        .next()
        .and_then(|line| line.strip_prefix("self "))
        .and_then(|line| line.split_once(' '))
        .expect("the shell's own process and its group");
    let none = "compacted 0 times 0.0 ms throttled 0 times 0.0 ms";
    let first = format!(
        "MEASURED memory first: stalled base some 300000 full 200000 machine some 250000 full \
         100000 us; its groups base-network.slice 250000, base-agent.slice 50000, ; base \
         reclaimed 1 times 250.0 ms {none}; gone reclaimed 0 times 0.0 ms {none}; rest reclaimed \
         1 times 100.0 ms compacted 1 times 10.0 ms throttled 1 times 20.0 ms; allocstall 7 \
         compact_stall 0 pgscan_direct 300 pgscan_kswapd 0 pswpout 0 pswpin 0 oom_kill 0; the \
         base refaulted 3 majfaults 0 events low 0 high 0 max 0; the workload's events high 0 \
         max 0 oom_kill 0; least free 47000 kB of 3 readings, before it free 400000 available \
         800000 cached 500000 kB; traced 7 events of 9"
    );
    let broken = format!(
        "MEASURED memory broken: stalled base some 0 full 0 machine some 0 full 0 us; its \
         groups ; base reclaimed 0 times 0.0 ms {none}; gone reclaimed 0 times 0.0 ms {none}; \
         rest reclaimed 0 times 0.0 ms {none}; allocstall 0 compact_stall 0 pgscan_direct 0 \
         pgscan_kswapd 0 pswpout 0 pswpin 0 oom_kill 0; the base refaulted 0 majfaults 0 events \
         low 0 high 0 max 0; the workload's events high 0 max 0 oom_kill 0; least free 61000 kB \
         of 1 readings, before it free 400000 available 800000 cached 500000 kB; traced no \
         events of no"
    );
    let by_task = "memory by task (pid comm group, reclaims ms most, compactions ms, throttles ms \
                   reason):";
    let expected = [
        first,
        by_task.to_owned(),
        "4194305 atomos-time base.slice/gone 1 250.0 250.0 0 0.0 0 0.0 -".to_owned(),
        format!("{pid} bash {group} 1 100.0 100.0 1 10.0 1 20.0 VMSCAN_THROTTLE_NOPROGRESS"),
        "4194306 systemd-journal gone 0 0.0 0.0 0 0.0 0 0.0 -".to_owned(),
        "memory changed: psi.machine.some 250000 psi.machine.full 100000 psi.base.slice.some \
         300000 psi.base.slice.full 200000 psi.base.slice/base-network.slice.some 250000 \
         psi.base.slice/base-agent.slice.some 50000 vmstat.allocstall_dma32 5 \
         vmstat.allocstall_normal 2 vmstat.pgscan_direct 300 stat.base.workingset_refault_file 3"
            .to_owned(),
        broken,
        by_task.to_owned(),
        "memory changed: ".to_owned(),
        "MEASURED memory again: unread".to_owned(),
    ];
    assert_eq!(lines.collect::<Vec<_>>(), expected);
}

#[test]
fn the_ask_s_trace_is_copied_before_its_buffer_is_given_back_its_size() {
    // A ring buffer made smaller drops the pages that hold its oldest
    // events (`ring_buffer_resize`), so the ask's trace is copied first;
    // and a buffer never expanded says the size it expands to beside its
    // own, which is the one given back. The kernel's dropping stood in for:
    // the trace emptied as the buffer is given back its size.
    for (sized, given_back) in [("7 (expanded: 1408)", "1408"), ("2048", "2048")] {
        let directory = tempfile::tempdir().expect("a directory");
        let tracing = directory.path().join("tracing");
        for event in [
            "vmscan/mm_vmscan_direct_reclaim_begin",
            "vmscan/mm_vmscan_direct_reclaim_end",
            "vmscan/mm_vmscan_throttled",
            "compaction/mm_compaction_begin",
            "compaction/mm_compaction_end",
        ] {
            std::fs::create_dir_all(tracing.join("events").join(event)).expect("an event");
            std::fs::write(tracing.join("events").join(event).join("enable"), "0\n")
                .expect("an event's switch");
        }
        for (file, content) in [
            ("tracing_on", "0\n".to_owned()),
            ("buffer_size_kb", format!("{sized}\n")),
            ("trace", String::new()),
        ] {
            std::fs::write(tracing.join(file), content).expect("a file of the tracer's");
        }
        let said = memory_ran(
            directory.path(),
            "mkfifo \"$dir/pause\"; eval \"$(declare -f tracing | sed '1s/^tracing /kernel_tracing \
             /')\"; tracing() { kernel_tracing \"$@\"; [ \"$1\" = 1 ] || : > \"$t/trace\"; }; \
             memory_began first; echo 'an event of the ask' >> \"$t/trace\"; read -r during < \
             \"$t/buffer_size_kb\"; memory_ended first; read -r after < \"$t/buffer_size_kb\"; \
             read -r on < \"$t/tracing_on\"; echo \"during $during after $after on $on enabled \
             $(cat \"$t\"/events/*/*/enable | paste -sd ' ') kept $(grep -c 'an event of the \
             ask' \"$dir/first.trace\")\"",
        )
        .unwrap_or_else(|why| panic!("bash failed: {why}"));
        assert_eq!(
            said,
            format!("during 4096 after {given_back} on 0 enabled 0 0 0 0 0 kept 1\n"),
            "a buffer of {sized}"
        );
    }
}

/// Why the step `step` of [`ASKED_AGAIN_STEP`], said as `said` -- its whole
/// output -- did not go as the breaking round's should, or none where it
/// did: its `MEASURED asked` line where the claim did not answer as it
/// should ([`as_it_should`]), and beside it a warming's own line where the
/// machine was not made ready ([`WARM`]).
fn not_as_it_should(said: &str, step: &str) -> Option<String> {
    let measured = said
        .lines()
        .find(|line| line.starts_with("MEASURED asked "))
        .unwrap_or_default();
    match said.lines().find(|line| line.starts_with("warmed: failed")) {
        Some(unwarmed) => Some(format!("{measured}; {unwarmed}")),
        None if as_it_should(measured, step) => None,
        None => Some(measured.to_owned()),
    }
}

#[test]
fn a_step_that_did_not_go_as_it_should_says_why() {
    // Partitions: held; not held; held on a machine its warming did not
    // make ready, which says why beside the claim's line; held or broken as
    // it should, its ask leaving processes running (QA's effect run of
    // 2026-12-31: a broken exhaustion:disk_fill left six, `left 6`).
    let held = "MEASURED asked exhaustion:memory_bomb round 0 spinning 0 first exit 0 took 9 \
                wall 9012 left 0 beside 0";
    assert_eq!(not_as_it_should(held, "first"), None);
    let failed = "MEASURED asked exhaustion:memory_bomb round 0 spinning 0 first exit 1 took 9 \
                  wall 9012 left 0 beside 0";
    assert_eq!(not_as_it_should(failed, "first").as_deref(), Some(failed));
    let broken = "MEASURED asked exhaustion:disk_fill round 0 spinning 0 breaks 0 broken exit 1 \
                  took 4 wall 4012 left 0 beside 0 mends 0";
    assert_eq!(not_as_it_should(broken, "broken"), None);
    for (step, left) in [
        ("first", held.replace("left 0", "left 6")),
        ("broken", broken.replace("left 0", "left 6")),
    ] {
        assert_eq!(
            not_as_it_should(&left, step).as_deref(),
            Some(left.as_str()),
            "{step}"
        );
    }
    let unwarmed = "warmed: failed: the swap on /dev/zram0 not taken back, at priority none: x";
    assert_eq!(
        not_as_it_should(&format!("{unwarmed}\n{held}"), "first"),
        Some(format!("{held}; {unwarmed}"))
    );
}

#[test]
fn the_swap_is_taken_back_at_its_priority_or_the_kernel_s() {
    // `swapon --priority` takes -1 to 32767 alone; a priority the kernel
    // gave (below -1) is given again by the kernel. Partitions: a priority
    // set, one the kernel gave, and no zram swap at all. swapoff, swapon and
    // the reading of /usr stood in for.
    for (swaps, called, said) in [
        (
            "/dev/zram0 partition 603136 0 100",
            "swapoff /dev/zram0\nswapon --priority 100 /dev/zram0\n",
            "warmed: the swap taken back at priority 100, ",
        ),
        (
            "/dev/zram0 partition 603136 0 -2",
            "swapoff /dev/zram0\nswapon /dev/zram0\n",
            "warmed: the swap taken back at priority the kernel gives, it was -2, ",
        ),
        (
            "/dev/sda2 partition 1048576 0 -2",
            "",
            "warmed: failed: the swap on /dev/zram0 not taken back, at priority none: \
             Filename Type Size Used Priority;/dev/sda2 partition 1048576 0 -2",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(
            directory.path().join("swaps"),
            format!("Filename Type Size Used Priority\n{swaps}\n"),
        )
        .expect("the swaps written");
        let ran = memory_ran(
            directory.path(),
            "swaps=${dir%/*}/swaps; : > \"$dir/called\"; swapoff() { echo \"swapoff $*\" >> \
             \"$dir/called\"; }; swapon() { echo \"swapon $*\" >> \"$dir/called\"; }; find() { \
             :; }; warmed; echo \"warmed $?\"; cat \"$dir/called\"",
        )
        .unwrap_or_else(|why| panic!("bash failed: {why}"));
        let (warming, rest) = ran.split_once('\n').expect("the warming's line");
        assert!(warming.starts_with(said), "{swaps}: {warming}");
        let ended = if called.is_empty() {
            "warmed 1\n"
        } else {
            "warmed 0\n"
        };
        assert_eq!(rest, format!("{ended}{called}"), "{swaps}");
    }
}

#[test]
fn the_base_s_tasks_are_read_by_thread_as_the_tracer_names_them() {
    // The tracer names a task by its thread; a thread of the base's gone
    // by the tracer's reading is filed the base's only where it was read so.
    // Partitions: a process's main thread and another of its threads, in a
    // group three deep below the base.
    let directory = tempfile::tempdir().expect("a directory");
    let service = directory
        .path()
        .join("base.slice/base-network.slice/atomos-time.service");
    std::fs::create_dir_all(&service).expect("a group of the base");
    std::fs::write(service.join("cgroup.procs"), "11\n").expect("its processes");
    std::fs::write(service.join("cgroup.threads"), "11\n12\n").expect("its threads");
    let said = memory_ran(
        directory.path(),
        "base=${dir%/*}/base.slice; mkfifo \"$dir/pause\" \"$dir/out\"; : > \"$dir/freeing\"; : \
         > \"$dir/first.based\"; freed first > \"$dir/out\" & exec {out}< \"$dir/out\"; read -r \
         free <&\"$out\"; rm \"$dir/freeing\"; while read -r _; do :; done <&\"$out\"; wait; \
         [ -n \"$free\" ] && echo \"based $(sort -nu \"$dir/first.based\" | paste -sd ' ')\"",
    )
    .unwrap_or_else(|why| panic!("bash failed: {why}"));
    assert_eq!(said, "based 11 12\n");
}

#[test]
fn the_page_tables_and_the_journal_s_memory_are_read_beside_zfs_s_cache() {
    // What the base's cost of memory holds besides ZFS's cache is read with
    // it and said at the least free memory and at its most. Partitions: a
    // journal's group of 50 MiB; the page tables as the kernel says them.
    let directory = tempfile::tempdir().expect("a directory");
    std::fs::write(
        directory.path().join("arcstats"),
        "13 1 0x01 3 144 0 0\nname type data\nsize 4 1073741824\nc 4 2147483648\nanon_size 4 \
         8388608\n",
    )
    .expect("ZFS's statistics");
    std::fs::write(directory.path().join("journald"), "52428800\n").expect("the journal's");
    let said = memory_ran(
        directory.path(),
        "arcstats=${dir%/*}/arcstats; journald=${dir%/*}/journald; base=${dir%/*}/base.slice; \
         mkfifo \"$dir/pause\" \"$dir/out\"; : > \"$dir/freeing\"; : > \"$dir/first.based\"; : \
         > \"$dir/first.arc\"; freed first > \"$dir/out\" & exec {out}< \"$dir/out\"; read -r \
         free <&\"$out\"; rm \"$dir/freeing\"; while read -r _; do :; done <&\"$out\"; wait; \
         echo x > \"$dir/first.changed\"; echo x > \"$dir/first.after\"; awk 'NR == 1 { print \
         NF, $7, ($6 > 0) }' \"$dir/first.arc\"; zfs_said first | sed -n 's/^MEASURED held \
         first: //p'",
    )
    .unwrap_or_else(|why| panic!("bash failed: {why}"));
    let mut lines = said.lines();
    assert_eq!(lines.next(), Some("7 52428800 1"), "{said}");
    let held = lines
        .next()
        .unwrap_or_else(|| panic!("nothing held said: {said}"));
    assert!(held.contains(", the journal 50.0 MiB;"), "{held}");
    assert!(held.ends_with("the journal at most 50.0 MiB"), "{held}");
    assert!(!held.contains("the page tables 0.0 MiB"), "{held}");
}

/// Whether a step of [`ASKED_AGAIN_STEP`], said as `measured`, went as the
/// breaking round's should: the claim asked, or asked again, held; broken,
/// its breaker and its mend ran and the claim did not hold; and, held or
/// not, the claim left no process of its ask's running to the asks after
/// it (`left 0`; roadmap M4.249: a broken `exhaustion:disk_fill` left its
/// writers, and one took the file of the ask after its mend).
fn as_it_should(measured: &str, step: &str) -> bool {
    let words: Vec<&str> = measured.split_whitespace().collect();
    let after = |key: &str, at: usize| {
        words
            .windows(at + 1)
            .find(|window| window[0] == key)
            .map(|window| window[at])
    };
    after("left", 1) == Some("0")
        && match step {
            "broken" => {
                after("breaks", 1) == Some("0")
                    && after("mends", 1) == Some("0")
                    && after("broken", 1) == Some("exit")
                    && after("broken", 2)
                        .and_then(|exit| exit.parse::<u8>().ok())
                        .is_some_and(|exit| exit != 0)
            }
            _ => after(step, 1) == Some("exit") && after(step, 2) == Some("0"),
        }
}
