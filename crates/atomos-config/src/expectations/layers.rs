// SPDX-License-Identifier: Apache-2.0

//! The claims about the layers every image stands its services in
//! (decision 0152): the base keeps its floor of memory, the workload is
//! bounded below what the machine has, and the upper layer killed, frozen
//! or stopped leaves the base serving.
//!
//! **The base keeps serving** is asked the same way here and by every
//! attack of the exhaustion catalogue ([`super::exhaustion`]), with
//! [`prelude`]'s words: every service running in the base before is the
//! same run after -- its invocation unchanged, and nothing it did failed --
//! the base started a process within twenty seconds of the time its
//! machine ran while the upper layer
//! was at its worst, the kernel killed nothing outside the workload for
//! want of memory, it stalled for memory no longer than a budget, and it
//! read back from disk no more pages than a budget, which a base whose
//! floor did not hold reads in thousands. A sentinel the claim starts in
//! the base stands for its services, so that a machine whose base runs
//! nothing of its own is asked too, and so that a breaker has one unit to
//! lay its drop-in over.

use std::sync::LazyLock;

use atomos_feeds::sets::TABLE;
use atomos_layer_memory::{
    BASE, DROP_IN, FLOOR_LEAST, FLOOR_MOST, FLOOR_PARTS, HEADROOM_LEAST, HEADROOM_PARTS,
    OWN_MEMORY_TEXT, PROCESS_COST, SWAP_PARTS, TASKS_OF_THE_THROTTLE, THROTTLE_PARTS, UNITS,
    WORKLOAD,
};
use atomos_test_world::answer::{HOSTED, Taken};

use super::delivery::the_command_line_saying;
use super::reading::TESTD;
use super::{
    Argv, Breaker, Check, Expectation, LaidSlice, LaidSlices, LayerNumber, Level, Origin, Scripted,
    Section, SliceUnits, StandIn, Takes, dropped_in,
};
use crate::layers::{
    BASE_CPU, BASE_OOM_SCORE_ADJUST, Layer, MANAGER, MANAGER_CPU, PID_MAX, PID_MAX_CONF,
    WORKLOAD_CPU, WORKLOAD_UNIT_CPU,
};

/// The unit the claims start in the base to stand for its services.
pub(super) const SENTINEL: &str = "atomos-layers-sentinel.service";

/// The unit the kill claim starts in the workload, so that a machine with
/// nothing above the base has something there to kill.
const UPPER: &str = "atomos-layers-upper.service";

/// How long the base may have stalled for memory while the upper layer was
/// at its worst, in microseconds of its pressure's `some` total: a hundredth
/// of the claim's twenty seconds. A base whose floor held stalled for none
/// (measurement 0140).
pub(super) const STALL_BUDGET: u64 = 200_000;

/// How many pages the base may have read back while the upper layer was at
/// its worst: a few, which reading a file it never read before costs. One
/// light server whose floor did not hold read back thousands a minute
/// (measurement 0140).
pub(super) const REFAULT_BUDGET: u64 = 256;

/// The words every claim about the base keeping serving is asked with, as
/// bash defines them:
///
/// - `cleanup` kills every attacker at once -- by its group, which a fork
///   bomb cannot outrun as it outruns a signal sent to each of its
///   processes -- thaws the workload first ([`freezing`]'s `thaw_unit`:
///   systemd refuses to stop a unit it holds frozen), stops what a claim
///   started, and takes away what an attack wrote in memory, and fails
///   where the workload's freeze is still written once it is done -- every
///   freeze has its thaw, whichever step of the claim failed; `fail` says
///   why and ends the
///   claim, and every end of it -- it held, it failed, or its time ran out
///   (`TERM` from its `timeout`) -- cleans up, once, on its exit (`fail` in
///   a subshell, which runs no trap of the claim's, cleans up itself), so
///   that no claim leaves what it started to the claims after it, and no
///   red one hides its cause behind theirs (the wlan's QEMU run of
///   2026-12-25: the stand-in a holding claim left running failed three
///   claims of hardening after it). The stand-in is stopped by `SIGKILL`:
///   under a hard throttle a `SIGTERM` waits out the stop's whole time -- a
///   unit at a page's `MemoryHigh` stopped in 60 s by `SIGTERM`, in 0.03 s
///   by `SIGKILL`, on build19 on 2026-12-27 -- and in two acceptance runs
///   of `layers:workload_unpressed` that day it outlived the cleanup by
///   some 50 s. Each of its asks of systemd is given five seconds -- but
///   the stop of an attack's units and of the claim's
///   own, `gone`, [`ENDING`]: a claim is over only once its attack's units
///   and its own (`atomos-layers-*`: its sentinel, stand-in, start and
///   marker) have left the manager and their groups are empty, and one
///   whose units are not gone so fails, naming what is left (QA's effect of
///   2026-12-26 on build22: `exhaustion:fork_bomb`'s stop returned after
///   its five seconds while its killed bombs took thirteen more to exit, and
///   the next attack's first unit could not take its name, "already
///   loaded"; measurement 0456: after a broken fork bomb in the base, PID 1
///   took nineteen seconds to stop the sentinel, the five-second stop ended
///   before the stand-in's was asked, and the next claim's stand-in could
///   not take its name) -- and a `TERM` that comes while it runs does not
///   cut it short ([`on_every_end`]), so that a stop systemd is slow to
///   finish leaves no attack running and a freeze left written is said. An attack's claim's own time holds its attack and [`ENDING`]
///   (`exhaustion`'s `claimed`), so that only a claim already out of its
///   time is killed in it ([`KILLED_AFTER`]); a claim of the layers alone,
///   whose time is not sized to hold [`ENDING`] beside its own work, may
///   have a wait for what a claim before it left cut by its `TERM`, and
///   then fails, as it failed at its stand-in's name before;
///   a `timeout` inside a claim runs in the claim's own process group
///   (`--foreground`), where the `TERM` of the claim's `timeout` reaches it
///   at once (pairwise v1 of 2026-12-25 on build11: `exhaustion:fork_bomb`'s
///   cleanup began twenty-three seconds after its `TERM`, and the test
///   daemon gave the claim up while it ran);
/// - `held` lists the base's running services by their invocation, and `kept`
///   names those of a list `held` gave that are not the same run,
///   ended well -- but for one made to end by itself, `ended_itself`: one
///   that has no `Restart=` of its own, is started by the bus or a timer,
///   whose newest run has not failed, none of whose runs since `$cursor`
///   failed or was asked to stop, and whose held run -- `$2`, by its
///   invocation -- ended well by systemd's own record of it. The records are
///   systemd's structured messages: no `SD_MESSAGE_UNIT_STOPPING`
///   (`de5b426a63be47a7b6ac3eaac82e2f6f`), which a stop asked of a unit
///   writes whatever its result, and no `SD_MESSAGE_UNIT_FAILURE_RESULT`
///   (`d9b373ed55a64feb8242e02dbe79a49c`, "Failed with result"), which every
///   failed run writes -- killed, by the kernel's OOM killer too, or ended
///   badly -- of the unit since `$cursor`, so that a run the bus started
///   after the held one and that failed is not hidden by a third run whose
///   result reads `success` again; and the held run's
///   `SD_MESSAGE_UNIT_SUCCESS` (`7ad2d189f7e94e70a38c781354912448`,
///   "Deactivated successfully"), waited for five seconds at most, since PID
///   1's line may reach the journal after the unit's state changed, and asked
///   last, so that a unit lost by a record waits for nothing; what that wait
///   read where it never held goes to standard error, beside the claim's own
///   words. All are read by the test daemon (`expectations::reading`), whole,
///   a read that fails excusing nothing. So the base's own run is named by
///   what systemd recorded of it, whether the bus started the unit again
///   since or not (the router's QEMU runs of 2026-12-25, before
///   NetworkManager's dispatcher left the image: the bus started it at each
///   renewal of a lease and it ended ten seconds later, once ended and once
///   ended and started again within the attack). The same run its own
///   `ExecCondition=` chose to skip (`exec-condition`, which systemd counts
///   no failure and reads so only while no stop is under way) ended well
///   too -- a condition that could not judge fails its unit instead, as
///   the raise's `atomos-update floor clocked` does with status 255. So is
///   the minimum's raise kept, listed while its condition waited for the
///   clock and then skipped by it (realuse-r11's and realuse-r20's file
///   server of 2026-12-30, where `exhaustion:log_flood` and
///   `exhaustion:disk_fill` said the raise lost).
///   A run killed or failed records no success and a failure, so it is lost,
///   whether or not the bus started it again; one with a `Restart=` that is
///   gone, or one stopped, is lost, whatever its result;
/// - `stalled` and `refaulted` say the base's stall for memory and its pages
///   read back;
/// - `stalls` says the stall of the base and of each of its groups, `kills`
///   the processes the kernel killed out of memory in each group beside the
///   workload -- counted where the process was, whoever's allocation found
///   the memory gone (`memory.events`'s `oom_kill`, of a top-level group,
///   which counts its own and its children's) -- each a line `<group>
///   <total>`, each file read by `grep`, which reads on past a group gone
///   since it was listed where awk would stop at it; and `grown` names, of
///   such lines on its input, each group that counts more than in the list
///   `$1` and by how much, as `<group> <more>`
///   in a row: which group stalled, and who was killed. So a red says where
///   (the lobby's kiosk of 2026-12-26, which said only the base's sum, and
///   whose Chromium the kernel killed in the next run while the base's
///   stall stayed within its budget: memorystall);
/// - `reclaims` says how often the machine's allocations reclaimed memory
///   and compacted it themselves (`/proc/vmstat`'s `allocstall_*` and
///   `compact_stall`): said beside the stall, and judged as measured. What
///   the machine's host took meanwhile -- its steal, which the stall counts
///   too, and the time every processor stood still -- the test daemon says
///   first in the claim's failed answer, of the whole of its asking
///   (roadmap M0.649), so that a stall the host's load lengthened reads as
///   such; the base stalled all the same;
/// - `run_time` reads the machine's clock and each processor's accounted
///   time into `run_at` (its uptime, then two figures for each processor,
///   its work and its steal, in milliseconds), and `ran_since`, given such
///   a reading, the clock's time since (`waited_ms`), the time the machine
///   stood still in it (`stood_ms`), the part of that taken off -- all of
///   it on a virtual machine, none on hardware (`taken_ms`) -- and the time
///   it ran (`ran_ms`, the clock's time less the time taken off), by bash's
///   own words. Whether the machine is a virtual one is the test daemon's
///   one judgement, by every sign the machine gives, which it hands each
///   command it runs as `ATOMOS_HOSTED` (decision 0152 as amended
///   2026-12-29 by hosttaken): a machine's own hardware has no host to stop
///   it, so there the clock counts, and only a virtual machine is given back the time
///   its host did not run it; a claim the daemon did not tell fails saying
///   so. A processor stood still for the clock's time the kernel's
///   accounting of it (`/proc/stat`: user, nice, system, idle, iowait, irq
///   and softirq, in `getconf CLK_TCK`'s ticks) did not grow by, and the
///   machine for the least of its processors' -- the hypervisor's steal time
///   among it, and the time a host stopped the machine without saying so,
///   which no steal time shows: a busy processor is accounted a tick for
///   each timer interrupt it takes, and a stopped one takes none (the
///   keeper's breaking run of 2026-12-29 on build18: its processor stood
///   still 40 seconds in PID 1's write to the serial line, the two machines
///   beside it, which ran no attack, 31 and 38 seconds in the same minute,
///   and the base's start failed with 19.6 of its 20 seconds gone so). A
///   processor idle when the host stopped it is accounted idle for the
///   time, so a standstill is counted only where every processor was kept
///   from work. A processor of a guest's own kept from its timer that long
///   -- its interrupts off, which the kernel says as a soft lockup -- would
///   be counted as well: the claim says the time it took off where it
///   reached a second, so that a red or a hold beside one can be read. It
///   says it in the daemon's own words for what the host took
///   (`host_took`, `Taken::said`): the steal of every processor together
///   (`stolen_ms`), and the least of the processors' time accounted to
///   nothing, steal among the accounted (`unaccounted_ms`) -- then how much
///   of that its time does not count;
/// - `spawns` starts a process in the base, and waits for it
///   [`STARTED_WITHIN`] seconds of the time the machine ran, which the
///   time its host did not run it does not use up; a standstill taken off
///   of a second or more is noted, with how long it was
///   (`standstill_noted`), whether the start ended in time or not. Its
///   start's end is the event it waits on, a pipe of the starting process
///   that ends with it, the remaining time its bound: it asks nothing again,
///   and no process but the start itself is started for it. While it
///   waits, `spawning` is set, and a claim whose own time ends then (its
///   `TERM`) reads what the start waits on first (`start_unended`, which
///   runs `stuck`): the loaded run of measurement 0520 lost that reading to
///   a claim out of its time with 202 seconds stood still. `sentinel` is
///   the unit that stands for its services, and `stand_in` the one that
///   stands for the workload's;
/// - `stuck`, where a start in the base did not end within its
///   [`STARTED_WITHIN`] seconds, notes once what it waited on: the
///   processors' pressure, the
///   workload's tasks, memory and throttle, and the name, kernel wait
///   channel and kernel stack of PID 1, of the journal's and of the start's
///   own processes, four of a group at most, 8 KiB at most in all -- read by
///   bash's own words alone (`read`, `slurp`), which start no program, since
///   a program's start is what waits: an mmap, a fork and an exit each
///   take the write lock of the C library's mapping (`i_mmap_rwsem`), on
///   which a fork bomb's tasks queue beside every start (V's effect of
///   2026-12-26 failed by that wait, and its record held no stack to say
///   so);
/// - `attack` starts `$1` units in the workload running the script `$3`,
///   with `$PROPERTIES` -- kept once failed, so that one stopped by its time
///   is seen to have been -- after `ending` was set to end them `$2`
///   seconds on, each held at a FIFO of the claim's until every one has
///   started, and then releases them together, a line each -- the FIFO's
///   path kept until the cleanup, so that a unit whose shell opens it after
///   the release still finds it and its line (V's effect of 2026-12-26: the
///   fourth unit found no path and bombed at once) -- started one
///   after another, the first bomb of the lobby's kiosk at its least memory
///   filled the workload's 96 tasks before the third unit could start in
///   it, and the attack ran short of itself; a start refused is said by its
///   unit's number;
/// - `ending` starts, before any attacker, what ends the attack at its
///   bound however the claim fares: a subshell of bash's own words alone,
///   which waits `$1` seconds on a FIFO nobody writes to (`read -t`), then
///   kills every attack's group at once (`cgroup.kill`) and says so on the
///   FIFO, which `ended` reads (`read -t 0`). Nothing of it starts a
///   program, so it runs beside a fork bomb that holds every program's
///   start (`exhaustion:fork_bomb` in QA's effect of 2026-12-26 on build17:
///   the claim's shell started no program for 194 seconds, the units ran to
///   their `RuntimeMaxSec=`, and PID 1 then killed 45,890 processes one by
///   one, a line on the serial console each, for 228 seconds, the claim's
///   answer and the run's summary past the harness's wait). Each unit's own
///   end is the kernel's too: killed by `SIGKILL` at once and never by a
///   `SIGKILL` sent later to what is left (`KillSignal=SIGKILL`,
///   `SendSIGKILL=no`) -- systemd logs one line for each process its last
///   `SIGKILL` reaches and none for its first signal (257's
///   `unit_kill_context`) -- at [`ENDING`] seconds after `$2`, should the
///   claim and what ends it both be gone; `cleanup` stops what ends it;
/// - `pressed` says `workload.slice`'s events of its throttle, its bound and
///   the killer (`memory.events`' `high`, `max`, `oom`, `oom_kill`), which
///   `cleanup` writes to `/run/atomos-layers-pressed` where `attack` ran,
///   for `layers:workload_unpressed` to hold the workload to outside an
///   attack;
/// - `counted` says the value of the key `$2` in the file `$1`, `within`
///   runs the rest of its words every fifth of a second until they succeed,
///   for `$1` seconds at most, and `noted` writes what a claim measured to
///   the journal, where a run that failed is read back.
///
/// One line: the daemon says a failed claim's command on one, and what it
/// printed after it.
pub(super) fn prelude() -> String {
    format!(
        "{PRELUDE_BEGINS}{}; {PRELUDE_JUDGES}{}{PRELUDE_KEPT}{}{}{}{}{}{}{PRELUDE_ENDS}",
        on_every_end("cleanup", "start_unended; exit 124", "TERM"),
        ended_itself(),
        standing_in_words(),
        pressed_words(),
        starting_words(),
        attack_words(),
        gone_words(),
        freezing()
    )
}

/// `systemd-run`'s words that place a unit it starts in the workload
/// ([`Layer::properties`]): the claims' stand-in, their attacks and their
/// probes stand there as an operator's service does.
pub(super) fn in_the_workload() -> String {
    Layer::Workload.properties()
}

/// The prelude's `stand_in`, the unit that stands for the workload's,
/// placed there as every unit of the workload is ([`in_the_workload`]).
fn standing_in_words() -> String {
    format!(
        "stand_in() {{ systemd-run --quiet --collect {} --unit=atomos-layers-upper \
         --property=KillSignal=SIGKILL sleep infinity; }}; ",
        in_the_workload()
    )
}

/// What `pressed` says of a group's `memory.events`, the file its words
/// end with: its events of its throttle, its bound and the killer, `high`,
/// `max`, `oom` and `oom_kill`, each its name and its count, and a comma.
const PRESSED: &str = "awk '$1 ~ /^(high|max|oom|oom_kill)$/ { printf \"%s %s, \", $1, $2 }'";

/// The prelude's `pressed`: [`PRESSED`] of the workload's `memory.events`.
fn pressed_words() -> String {
    format!("pressed() {{ {PRESSED} \"$work/memory.events\"; }}; ")
}

/// [`prelude`]'s words up to its end on exit.
const PRELUDE_BEGINS: &str = "set -u; \
    base=/sys/fs/cgroup/base.slice; work=/sys/fs/cgroup/workload.slice; PROPERTIES=; \
    killed() { for group in /sys/fs/cgroup/*/atomos-attack-*.service \
    /sys/fs/cgroup/*/*/atomos-attack-*.service; do [ ! -e \"$group/cgroup.kill\" ] || echo 1 > \
    \"$group/cgroup.kill\"; done; }; \
    cleanup() { [ -z \"${ender:-}\" ] || kill \"$ender\" 2>/dev/null; ender=; killed; \
    unthawed=$(thaw_unit workload.slice); \
    timeout --foreground 5 systemctl stop atomos-layers-sentinel atomos-layers-upper \
    atomos-layers-spawn atomos-layers-weighed >/dev/null 2>&1; timeout --foreground 5 systemctl \
    reset-failed atomos-layers-sentinel atomos-layers-upper atomos-layers-spawn \
    atomos-layers-weighed >/dev/null 2>&1; rm -f \
    /tmp/atomos-attack-* /dev/shm/atomos-attack-* /run/atomos-attack-release.$$; [ -z \
    \"${pressing:-}\" ] || pressed > /run/atomos-layers-pressed; gone || { trap - EXIT; echo \
    \"$unended\"; noted \"failed: $unended\"; exit 1; }; [ -z \"$unthawed\" ] \
    || { trap - EXIT; echo \"$unthawed\"; noted \"failed: $unthawed\"; exit 1; }; }; \
    remaining() { { systemctl list-units --all --plain --no-legend --full 'atomos-attack-*' \
    'atomos-layers-*' 2>/dev/null | awk '{ print $1 \" (\" $3 \"/\" $4 \")\" }'; for group in \
    /sys/fs/cgroup/*/atomos-attack-*.service /sys/fs/cgroup/*/*/atomos-attack-*.service \
    /sys/fs/cgroup/*/atomos-layers-*.service /sys/fs/cgroup/*/*/atomos-layers-*.service; do [ ! \
    -e \"$group\" ] || echo \"${group##*/}'s group ($(wc -l < \"$group/cgroup.procs\") \
    processes)\"; done; } | paste -sd ',' | sed 's/,/, /g'; }; \
    fail() { echo \"$*\"; noted \"failed: $*\"; [ \"$BASHPID\" = \"$$\" ] || cleanup; exit 1; }; ";

/// [`prelude`]'s words after its end on exit, up to `ended_itself`.
const PRELUDE_JUDGES: &str = "running() { find \"$base\" -name '*.service' -type d -printf '%f\\n' | sort -u; }; \
    held() { for unit in $(running); do printf '%s %s\\n' \"$unit\" \"$(systemctl show -P \
    InvocationID \"$unit\")\"; done; }; ";

/// [`prelude`]'s `ended_itself`: systemd's own records of a unit's run,
/// read by their foreign entries of the one catalogue
/// ([`atomos_catalogue::journal::systemd`]), never by identifiers written
/// here.
fn ended_itself() -> String {
    use atomos_catalogue::journal::systemd::{UNIT_FAILED, UNIT_STOPPING, UNIT_SUCCEEDED};
    let id = atomos_journal::message::id;
    let (stopping, failed, succeeded) = (id(&UNIT_STOPPING), id(&UNIT_FAILED), id(&UNIT_SUCCEEDED));
    format!(
        "ended_itself() {{ [ -n \"$cursor\" ] && [ \"$(systemctl show -P Restart \
         \"$1\")\" = no ] && [ \"$(systemctl show -P Result \"$1\")\" = success ] && {{ [ -n \
         \"$(systemctl show -P TriggeredBy \"$1\")\" ] || [ -n \"$(systemctl show -P BusName \
         \"$1\")\" ]; }} && ended=$(/usr/lib/atomos/atomos-testd read-journal -- --no-pager \
         --quiet -o cat --output-fields=MESSAGE_ID --after-cursor=\"$cursor\" UNIT=\"$1\" \
         MESSAGE_ID={stopping} MESSAGE_ID={failed}) && \
         [ -z \"$ended\" ] && /usr/lib/atomos/atomos-testd journal-says --within 5 --line \
         {succeeded} -- --after-cursor=\"$cursor\" -o cat --output-fields=MESSAGE_ID \
         INVOCATION_ID=\"$2\" MESSAGE_ID={succeeded} >&2; }}; "
    )
}

/// [`prelude`]'s words from `kept` up to `run_time`.
const PRELUDE_KEPT: &str = "kept() { echo \"$1\" | while read -r unit id; do [ -n \"$unit\" ] || continue; \
    now=$(systemctl show -P InvocationID \"$unit\"); result=$(systemctl show -P Result \
    \"$unit\"); { [ \"$now\" = \"$id\" ] && { [ \"$result\" = success ] || [ \"$result\" = \
    exec-condition ]; }; } || ended_itself \
    \"$unit\" \"$id\" || echo \"$unit (run $id, now ${now:-none}, $result)\"; done; }; \
    stalled() { sed -n 's/^some .*total=\\([0-9]*\\)$/\\1/p' \"$base/memory.pressure\"; }; \
    stalls() { find \"$base\" -name memory.pressure -exec grep -H '^some ' {} + 2>/dev/null | awk \
    -v at=\"${base%/*}/\" '{ group = substr($0, length(at) + 1, match($0, /:some /) - length(at) - \
    1); sub(/\\/memory.pressure$/, \"\", group); sub(/.*total=/, \"\"); print group, $0 }'; }; \
    kills() { grep -H '^oom_kill ' \"${base%/*}\"/*/memory.events 2>/dev/null | awk -v \
    at=\"${base%/*}/\" -v work=\"${work##*/}\" '{ group = substr($0, length(at) + 1, match($0, \
    /:oom_kill /) - length(at) - 1); sub(/\\/memory.events$/, \"\", group); if (group != work) \
    print group, $NF }'; }; \
    grown() { was=\"$1\" awk 'BEGIN { n = split(ENVIRON[\"was\"], line, \"\\n\"); for (i = 1; i <= \
    n; i++) { split(line[i], word, \" \"); before[word[1]] = word[2] } } $2 > before[$1] { print \
    $1, $2 - before[$1] }' | sort | paste -sd ',' | sed 's/,/, /g'; }; \
    reclaims() { awk '$1 ~ /^allocstall_/ { direct += $2 } $1 == \"compact_stall\" { compacted += \
    $2 } END { print direct + 0, compacted + 0 }' /proc/vmstat; }; \
    refaulted() { awk '$1 == \"workingset_refault_file\" || $1 == \"workingset_refault_anon\" { \
    sum += $2 } END { print sum + 0 }' \"$base/memory.stat\"; }; \
    counted() { awk -v key=\"$2\" '$1 == key { print $2 }' \"$1\"; }; \
    slurp() { slurped=; IFS= read -r -d '' slurped 2>/dev/null < \"$1\"; \
    slurped=${slurped%$'\\n'}; slurped=${slurped//$'\\n'/; }; }; \
    tasked() { slurp \"/proc/$1/comm\"; local comm=$slurped; slurp \"/proc/$1/wchan\"; local \
    wchan=$slurped; slurp \"/proc/$1/stack\"; waited+=\" | $1 $comm, waiting in ${wchan:-nothing}: \
    ${slurped:-no stack}\"; }; \
    stuck() { local at procs pid n; slurp /proc/pressure/cpu; waited=\"the processors' pressure: \
    $slurped\"; for at in pids.current memory.current memory.high; do slurp \"$work/$at\"; \
    waited+=\" | the workload's $at: $slurped\"; done; tasked 1; for procs in \
    /sys/fs/cgroup/*/systemd-journald.service/cgroup.procs \
    /sys/fs/cgroup/*/*/systemd-journald.service/cgroup.procs \
    \"$base\"/*/atomos-layers-spawn.service/cgroup.procs; do [ -e \"$procs\" ] || continue; n=0; \
    while [ \"$n\" -lt 4 ] && read -r pid; do n=$((n + 1)); tasked \"$pid\"; done < \"$procs\"; \
    done; noted \"the base's start waited: ${waited:0:8192}\"; }; \
    sentinel() { systemd-run --quiet --collect --slice=base-agent.slice \
    --unit=atomos-layers-sentinel sleep infinity; }; \
    ending() { local fifo=/run/atomos-attack-ending.$$; rm -f \"$fifo\"; mkfifo -m 600 \"$fifo\" \
    && exec {ending}<>\"$fifo\" && rm -f \"$fifo\" || fail \"the attack's end could not be set: no \
    FIFO at $fifo\"; { exec >/dev/null 2>&1; read -t \"$1\" -u \"$ending\" && exit; killed; echo \
    ended >&\"$ending\"; } & ender=$!; }; \
    ended_at_bound() { [ -n \"${ending:-}\" ] && read -t 0 -u \"$ending\"; }; ";

/// How long the base is given to start a process, in seconds of the time
/// its machine ran: `spawns`'s bound, the span the claims judge the base
/// by while its upper layer is at its worst.
pub(super) const STARTED_WITHIN: u32 = 20;

/// [`prelude`]'s `run_time` and `spawns`, which judge the base's start by
/// the time its machine ran ([`STARTED_WITHIN`]), never by the time a host
/// that did not run it took away.
fn starting_words() -> String {
    format!(
        "per_second=$(getconf CLK_TCK); proc_root=/proc; started_within={STARTED_WITHIN}; \
         run_time() {{ local uptime stat line; read -r uptime _ < \"$proc_root/uptime\"; IFS= \
         read -r -d '' stat < \"$proc_root/stat\"; run_at=$(( 10#${{uptime/./}} * 10 )); while \
         read -r -a line; do case ${{line[0]:-}} in cpu[0-9]*) run_at+=\" $(( (line[1] + line[2] \
         + line[3] + line[4] + line[5] + line[6] + line[7]) * 1000 / per_second )) $(( line[8] * \
         1000 / per_second ))\" ;; esac; done <<< \"$stat\"; }}; ran_since() {{ local now was i \
         lost least= unaccounted=; run_time; read -r -a now <<< \"$run_at\"; read -r -a was <<< \
         \"$1\"; stolen_ms=0; for (( i = 1; i + 1 < ${{#now[@]}}; i += 2 )); do [ -n \
         \"${{was[i + 1]:-}}\" ] || continue; lost=$(( now[0] - was[0] - now[i] + was[i] )); \
         stolen_ms=$(( stolen_ms + now[i + 1] - was[i + 1] )); [ -n \"$least\" ] && [ \"$least\" \
         -le \"$lost\" ] || least=$lost; lost=$(( lost - now[i + 1] + was[i + 1] )); [ -n \
         \"$unaccounted\" ] && [ \"$unaccounted\" -le \"$lost\" ] || unaccounted=$lost; done; \
         stood_ms=${{least:-0}}; [ \"$stood_ms\" -gt 0 ] || stood_ms=0; \
         unaccounted_ms=${{unaccounted:-0}}; [ \"$unaccounted_ms\" -gt 0 ] || unaccounted_ms=0; \
         case ${{{hosted}:-}} in 1) taken_ms=$stood_ms ;; 0) taken_ms=0 ;; *) fail \"the test \
         daemon did not say whether the machine is a virtual one: {hosted} is \
         '${{{hosted}:-}}', not 1 or 0\" ;; esac; waited_ms=$(( now[0] - was[0] )); ran_ms=$(( \
         waited_ms - taken_ms )); host_took=\"{host_took}\"; }}; \
         standstill_noted() {{ [ \"$taken_ms\" -lt 1000 ] || noted \"$host_took; of that, the \
         base's start's $started_within seconds do not count $taken_ms ms\"; }}; start_unended() {{ [ -z \"${{spawning:-}}\" ] \
         || {{ spawning=; stuck; }}; }}; spawns() {{ local pid said left=$started_within asked_at; \
         run_time; asked_at=$run_at; exec {{spawned}}< <(exec systemd-run --quiet --wait \
         --collect --slice=base-agent.slice --unit=atomos-layers-spawn /bin/true); pid=$!; \
         spawning=1; while :; do read -r -t \"$left\" -u \"$spawned\" _; said=$?; [ \"$said\" != 0 \
         ] || continue; [ \"$said\" -gt 128 ] || break; ran_since \"$asked_at\"; [ \"$ran_ms\" -lt \
         $(( started_within * 1000 )) ] || {{ spawning=; standstill_noted; stuck; kill \"$pid\" \
         2>/dev/null; exec {{spawned}}<&-; return 1; }}; printf -v left '%d.%03d' $(( \
         (started_within * 1000 - ran_ms) / 1000 )) $(( (started_within * 1000 - ran_ms) % 1000 \
         )); done; spawning=; exec {{spawned}}<&-; ran_since \"$asked_at\"; standstill_noted; wait \
         \"$pid\" || {{ stuck; return 1; }}; }}; ",
        hosted = HOSTED,
        host_took = Taken::said_of("$stolen_ms", "$unaccounted_ms"),
    )
}

/// [`prelude`]'s `attack`, its units ended [`ENDING`] seconds after their
/// bound at the latest. It begins by taking away what any attack before it
/// left in `/tmp` and `/dev/shm`: a claim's `cleanup` does at its end, but a
/// claim's shell the kernel killed runs none, and the files outlive their
/// writers, holding the memory they took -- the next attack, the re-ask of
/// a mended claim among them, would meet the machine short of it (the
/// flagship's breaking run of 2026-12-27).
fn attack_words() -> String {
    format!(
        "attack() {{ pressing=1; ending \"$2\"; rm -f /tmp/atomos-attack-* \
         /dev/shm/atomos-attack-*; local release=/run/atomos-attack-release.$$; rm -f \
         \"$release\"; mkfifo -m 600 \"$release\" && exec {{released}}<>\"$release\" || fail \"the \
         attack's release could not be set: no FIFO at $release\"; for i in $(seq 1 \"$1\"); do \
         systemd-run --quiet {placed} --unit=\"atomos-attack-$i\" \
         --expand-environment=no -p RuntimeMaxSec=\"$(($2 + {ENDING}))\" -p KillSignal=SIGKILL -p \
         SendSIGKILL=no $PROPERTIES bash -c \"read -r _ < $release; $3\" || fail \"the attack's \
         unit $i did not start\"; done; for i in $(seq 1 \"$1\"); do echo go >&\"$released\"; \
         done; }}; ",
        placed = in_the_workload()
    )
}

/// [`prelude`]'s `gone`: where `remaining` names any unit of an attack's or
/// of a claim's own -- its sentinel, stand-in, start or marker -- that the manager
/// holds, or such a unit's group the kernel has, every one of them stopped
/// -- systemd's stop job, waited for as it ends, which it does once the
/// unit's group is empty, [`ENDING`] seconds at most -- and only then their
/// failed runs forgotten, so that the next claim's units may take their
/// names; and whatever of them is left named in `$unended`, by the unit and
/// its state and by the group and its processes: a stop that did not end
/// within [`ENDING`], a group left after it, and after it what was left:
/// each process still in such a group, four of a group at most, by its
/// number, name, state (`/proc/<pid>/status`) and kernel stack, 4 KiB at
/// most in all, read by bash's own words (`left_read`) -- the stopped runs
/// of measurement 0520 saw an attack unit's last process outlive the sixty
/// seconds, and nothing then read what it was. A claim out of its time has
/// this wait cut by its kill ([`KILLED_AFTER`]), its attack killed all the
/// same; the next claim's first `cleanup` then waits for what is left.
fn gone_words() -> String {
    format!(
        "left_task() {{ local comm state= key value; slurp \"/proc/$1/comm\"; comm=$slurped; {{ \
         while read -r key value; do [ \"$key\" != State: ] || {{ state=$value; break; }}; done < \
         \"/proc/$1/status\"; }} 2>/dev/null; slurp \"/proc/$1/stack\"; left+=\" | \
         $1${{comm:+ $comm}} [${{state:-gone}}]: ${{slurped:-no stack}}\"; }}; left_read() {{ local group pid n; left=; \
         for group in /sys/fs/cgroup/*/atomos-attack-*.service \
         /sys/fs/cgroup/*/*/atomos-attack-*.service /sys/fs/cgroup/*/atomos-layers-*.service \
         /sys/fs/cgroup/*/*/atomos-layers-*.service; do [ -e \"$group/cgroup.procs\" ] || \
         continue; n=0; while [ \"$n\" -lt 4 ] && read -r pid; do n=$((n + 1)); left_task \
         \"$pid\"; done < \"$group/cgroup.procs\"; done; }}; gone() {{ unended=$(remaining); [ -n \
         \"$unended\" ] || return 0; timeout --foreground {ENDING} systemctl stop 'atomos-attack-*' \
         'atomos-layers-*' >/dev/null 2>&1; timeout --foreground 5 systemctl reset-failed \
         'atomos-attack-*' 'atomos-layers-*' >/dev/null 2>&1; unended=$(remaining); [ -z \
         \"$unended\" ] || {{ left_read; unended=\"the attack's units and the claim's own were left \
         after their stop, given {ENDING} seconds: $unended${{left:+; what was left: \
         ${{left:3:4096}}}}\"; }}; [ -z \"$unended\" ]; }}; "
    )
}

/// How often a unit is asked to freeze before a claim gives it up: what
/// `k3s:below_the_base` gave k3s since the QEMU test of 2026-12-21.
const FREEZE_TRIES: u32 = 10;

/// Where the kernel's control groups are mounted, which [`freezing`]'s
/// `freezer_root` holds: a value its functions are given, so that a test
/// gives them a directory of its own.
const CONTROL_GROUPS: &str = "/sys/fs/cgroup";

/// The one way a claim freezes a unit and thaws it again, shell functions
/// any shell reads -- bash's claims of the layers and the catalogue, `sh`'s
/// of k3s -- each ask of systemd given five seconds:
///
/// - `freezer_of` reads what systemd says of the unit `$1`'s freezer
///   (`FreezerState=`) and what the kernel holds written for its group
///   (`cgroup.freeze` beneath `freezer_root`, [`CONTROL_GROUPS`]; none
///   where the unit has no group), and says both;
/// - `freeze_unit` asks systemd to freeze `$1` until it says the unit
///   `frozen`, [`FREEZE_TRIES`] times a second apart, and otherwise says the
///   last of both it read and fails. systemd 257 cancels a freeze when the
///   group's events are signalled while it is under way and the kernel says
///   the group not frozen yet: it says the unit thawed -- `systemctl freeze`
///   fails, "Freeze operation aborted" -- yet the group's freeze stays
///   written, and the kernel freezes the unit's processes with no unit
///   frozen in systemd's eyes (`unit_freezer_complete`,
///   `unit_check_cgroup_events`; the QEMU test, 2026-12-21, twice, and the
///   cluster's of 2026-12-25 on `workload.slice`). Asked again, systemd
///   reads the kernel's state and is done at once;
/// - `thaw_unit` asks systemd to thaw `$1`, and where the kernel then still
///   holds the group's freeze written while systemd says the unit running --
///   the cancelled freeze, which a thaw of a unit systemd thinks running
///   leaves as it is -- asks it to freeze the unit and then thaw it, so that
///   systemd thaws what the kernel froze; and fails saying both where the
///   freeze is still written. Through systemd alone: the groups are
///   systemd's, and nothing writes them but it.
///
/// A unit left frozen by a claim that ended early froze every claim after
/// it: QA's effect of a474931de2 on 2026-12-27, whose cluster member's
/// `layers:lower_layers_serve` met the cancelled freeze of `workload.slice`
/// in the breaking boot, failed, and thawed nothing, so that k3s stood
/// frozen for twelve minutes -- its etcd took connections and answered
/// none, and every claim that takes its voter could not be broken.
pub(super) fn freezing() -> String {
    format!(
        "freezer_root={CONTROL_GROUPS}; \
         freezer_of() {{ frozen_group=$(systemctl show -P ControlGroup \"$1\" 2>/dev/null); \
         frozen_written=none; [ -z \"$frozen_group\" ] || frozen_written=$(cat \
         \"$freezer_root$frozen_group/cgroup.freeze\" 2>/dev/null) || frozen_written=none; \
         frozen_state=$(systemctl show -P FreezerState \"$1\" 2>/dev/null); \
         frozen_said=\"FreezerState ${{frozen_state:-none}}, cgroup.freeze \
         ${{frozen_written:-none}}\"; }}; \
         freeze_unit() {{ frozen_tries=0; while [ \"$frozen_tries\" -lt {FREEZE_TRIES} ]; do \
         frozen_tries=$((frozen_tries + 1)); timeout --foreground 5 systemctl freeze \"$1\" \
         >/dev/null 2>&1; freezer_of \"$1\"; [ \"$frozen_state\" != frozen ] || return 0; sleep 1; \
         done; echo \"$1 was not frozen in {FREEZE_TRIES} tries: $frozen_said\"; return 1; }}; \
         thaw_unit() {{ timeout --foreground 5 systemctl thaw \"$1\" >/dev/null 2>&1; freezer_of \
         \"$1\"; if [ \"$frozen_written\" = 1 ] && [ \"$frozen_state\" = running ]; then timeout \
         --foreground 5 systemctl freeze \"$1\" >/dev/null 2>&1; timeout --foreground 5 \
         systemctl thaw \"$1\" >/dev/null 2>&1; freezer_of \"$1\"; fi; [ \"$frozen_written\" != 1 ] \
         || {{ echo \"$1 was not thawed: $frozen_said\"; return 1; }}; }}; "
    )
}

/// The one way a claim's script takes away what it made on its every end
/// -- it held, it failed, or one of the `signals` ended it, a `timeout`'s
/// `TERM` its time out, which `ended` answers (`exit 124`) -- the shell
/// function or the words `cleanup` run on its exit, and those signals
/// ignored while they run: words any shell reads, bash's claims and `sh`'s.
/// Ignored, not caught: a shell gives a subshell its ignored signals and
/// takes back its caught ones (`trap : TERM`), so that a `TERM` that came
/// while the cleanup read a command's answer (`$(thaw_unit ...)`) killed
/// that subshell alone, and the thaw it asked and the check of it were
/// lost without a word -- a workload left frozen, and its claim ended as
/// if its time alone had run out (finding foldtrainmends36-layers-1, 3 of
/// 3 by a `TERM` a second in, on build3, 2026-12-30; ESC-23). What bounds
/// the cleanup is the claim's kill after its `TERM`: 30 seconds for the
/// claims of the layers and of an attack ([`KILLED_AFTER`]), 20 for k3s's,
/// 10 for the resolver's count. A `timeout` inside it catches the `TERM` all the same and hands
/// it to the program it runs, ending that one ask at once as before, and a
/// program that catches it of its own (Go's, `kubectl`) ends by it too;
/// the rest runs on to its end or to the kill. `cleanup` and `ended` hold
/// no single quote, for they stand in one.
pub(super) fn on_every_end(cleanup: &str, ended: &str, signals: &str) -> String {
    assert!(
        !cleanup.contains('\'') && !ended.contains('\''),
        "a claim's end on exit in single quotes holds none: {cleanup}, {ended}"
    );
    format!("trap 'trap \"\" {signals}; {cleanup}' EXIT; trap '{ended}' {signals}")
}

/// [`prelude`]'s words after `attack`.
const PRELUDE_ENDS: &str = "within() { local end=$((SECONDS + $1)); shift; until \"$@\"; do [ \"$SECONDS\" -lt \
    \"$end\" ] || return 1; sleep 0.2; done; }; \
    noted() { echo \"$*\" | systemd-cat -t atomos-layers; }; ";

/// What [`prelude`]'s words judge once the upper layer was at its worst:
/// no process outside the workload killed out of memory, the base's
/// services the same runs, its stall and its pages read back within their
/// budgets, and the sentinel still there -- measured from `$kills_were`,
/// `$held`, `$stall` and `$refaults`, all of it taken and noted before
/// anything is judged, the stall said with each group of the base that
/// stalled (`$stalls_were`), and the machine's own reclaim beside it
/// (`$direct_was`, `$compacted_was`). A
/// kill outside the workload fails first, whatever the base's stall: the
/// workload's bound held its attacker no more than the machine's memory,
/// and the kernel's killer, which picks by size and not by layer, took what
/// is not the attacker's -- a base service among them, which the kill names
/// before its lost run does (the lobby's kiosk of 2026-12-26: its Chromium,
/// in `user.slice`, measurement 0412).
pub(super) fn judged(while_what: &str) -> String {
    format!(
        "stall=$(( $(stalled) - stall )); refaults=$(( $(refaulted) - refaults )); \
         where=$(stalls | grown \"$stalls_were\"); killed=$(kills | grown \"$kills_were\"); \
         read -r direct compacted <<< \"$(reclaims)\"; \
         direct=$((direct - direct_was)); compacted=$((compacted - compacted_was)); \
         beside=\"the machine's allocations reclaimed memory directly $direct times and \
         compacted it $compacted times\"; \
         noted \"while {while_what}, the base stalled for memory $stall microseconds \
         (${{where:-in none of its groups}}) and read $refaults pages back; the kernel's \
         kills out of memory outside the workload, by group: ${{killed:-none}}; $beside\"; \
         [ -z \"$killed\" ] || fail \"the kernel killed processes out of memory outside the \
         workload while {while_what}, by group: $killed; $beside\"; \
         lost=$(kept \"$held\"); [ -z \"$lost\" ] || fail \"the base did not keep serving \
         while {while_what}: $lost\"; \
         [ \"$stall\" -le {STALL_BUDGET} ] || fail \"the base \
         stalled for memory $stall microseconds while {while_what}, more than {STALL_BUDGET}: \
         ${{where:-in none of its groups}}; $beside\"; \
         [ \"$refaults\" -le {REFAULT_BUDGET} ] || fail \
         \"the base read $refaults pages back while {while_what}, more than {REFAULT_BUDGET}: \
         its floor did not hold\"; \
         [ \"$(systemctl show -P ActiveState {SENTINEL})\" = active ] || fail \"the base's \
         sentinel did not keep running while {while_what}\"; "
    )
}

/// What fails a claim where the kernel killed a process out of memory
/// outside the workload since the claim measured, while `while_what`, and
/// `when` -- said as the failure says it, with `then`, words that say more
/// -- by group: asked in every round of an attack's wait, and again once
/// the base was judged, before the claim cleans up, as the judgement had not
/// seen what came after it (measurement 0412: of eighteen kills of the
/// kiosk's Chromium, eleven came after the judgement).
pub(super) fn none_killed(while_what: &str, when: &str, then: &str) -> String {
    format!(
        "killed=$(kills | grown \"$kills_were\"); [ -z \"$killed\" ] || fail \"the kernel killed \
         processes out of memory outside the workload while {while_what}, {when}, by group: \
         $killed{then}\"; "
    )
}

/// What [`prelude`]'s words measure before the upper layer is set upon:
/// where the journal stands, `$cursor`, the sentinel started, and the
/// stand-in in the workload -- systemd makes a
/// slice's group only while something runs in it, and an image with nothing
/// above its base has none to read until then -- the base's running services, its stall -- which a
/// kernel without pressure stall information cannot say, and the claim
/// fails rather than reading none -- its pages read back, each of its
/// groups' stall, the kills outside the workload, and the machine's own
/// reclaim.
pub(super) const MEASURED: &str = "cleanup; sentinel || fail \"the base's sentinel did not start\"; \
                                   stand_in || fail \"the workload's stand-in did not start\"; \
                                   cursor=$(/usr/lib/atomos/atomos-testd journal-cursor); \
                                   held=$(held); stall=$(stalled); refaults=$(refaulted); \
                                   stalls_were=$(stalls); kills_were=$(kills); \
                                   read -r direct_was compacted_was <<< \"$(reclaims)\"; \
                                   [ -n \"$stall\" ] || fail \"the base's stall for memory \
                                   could not be read: no pressure stall information\"; ";

/// How long after the `TERM` of its `timeout` a claim's script, and every
/// process of its group, is killed: what its cleanup -- run once, on its
/// exit -- may take, its asks of systemd five seconds each, and five
/// seconds besides for the rest; the wait for an attack's units to be gone,
/// given [`ENDING`], is over within the claim's own time, which holds it,
/// but for a claim already out of its time, whose wait this cuts short.
/// `timeout(1)` sends both to the whole group it made, so a process
/// that outlived the `TERM` -- one that ignores it, or one the machine
/// could not run in time -- is ended all the same, and the claim answers
/// within the time the test daemon gives it (`patience_of`, which counts
/// this as well). Five asks: the thaw, and the freeze and the thaw again
/// where the kernel still holds the workload frozen ([`freezing`]), the
/// stop and the forgetting of its failed runs.
pub(super) const KILLED_AFTER: u32 = 30;

/// How long an attack's processes, its group killed at once, may take to
/// be gone and the claim's shell to start programs again, in seconds:
/// twice the longest seen -- 60,001 processes of a fork bomb at 16 GiB
/// gone 29.6 s after their stop began, with nothing written for each
/// (breakwaits' storm-4 of 2026-12-26, "quiet"). Every process of a bomb
/// that exits unmaps the C library, and does so in turn with every other
/// (the rwsem of the library's mappings, breakwaits' report section 6), so
/// that killing them at once makes their end no shorter than this. What an
/// attack's units are given past their bound before systemd ends them, and
/// what an attack's claim is given past the most its units run
/// ([`super::exhaustion`]).
pub(super) const ENDING: u32 = 60;

/// [`prelude`], made once: every claim's script begins with the same
/// words, which need not be made anew for each claim of each machine.
static PRELUDE: LazyLock<String> = LazyLock::new(prelude);

/// The id of the claim of `family` and `variable` ([`Scripted::claim`]),
/// and the argument vector its script runs as, under a timeout of `seconds`
/// of its own, killed [`KILLED_AFTER`] seconds after that.
pub(super) fn bash(family: Scripted, variable: &str, seconds: u32, script: &str) -> (String, Argv) {
    family.claim(
        variable,
        [
            "timeout".to_owned(),
            format!("--kill-after={KILLED_AFTER}"),
            seconds.to_string(),
            "bash".to_owned(),
            "-c".to_owned(),
            [PRELUDE.as_str(), script].concat(),
        ],
    )
}

/// The base's floor and the workload's bounds as the machine works them
/// out -- `floor`, `most`, `high` and `swap` of the memory as `total`, the
/// workload's bound leaving the greater of what the floor, the room and the
/// other slices keep together and what the machine holds of its own
/// ([`OWNED`]), and
/// `tasks`, as many processes as half of `high` holds and one at the least
/// (`TasksMax=0` is no bound to systemd), the
/// image's slices beside the base and the workload keeping `kept` percent
/// of it as their drop-ins under `units` say, and `page` rounding a number
/// of bytes down to a page as the kernel keeps it: what `atomos-layers-generator`
/// laid over the slices. A floor or a protection said other than as a share
/// of the memory fails: the generator laid nothing then. The arithmetic is
/// the claim's own, the shell's, worked out apart from the generator's as
/// its oracle; the constants are the one rule's (`atomos_layer_memory`).
/// A claim is an independent oracle, so this second arithmetic stays -- a
/// departure from archreview-r64 R64-11's "the claims use that one",
/// accepted by the coordinator on 2026-12-27 -- and the modules' test
/// `the_claims_work_out_on_any_machine_what_the_generator_lays_over_the_slices`
/// holds it to the generator's to the byte.
fn worked_out() -> String {
    format!(
        "total=$(awk '/^MemTotal:/ {{ print $2 * 1024 }}' /proc/meminfo) units={UNITS} \
         own_memory={OWN_MEMORY_TEXT}; \
         LC_COLLATE=C; kept=0; for slice in \"$units\"/*.slice.d; do name=${{slice##*/}}; \
         case ${{name%.slice.d}} in *-*|base|workload|'*') continue ;; esac; \
         least=0; protected=0; for conf in \"$slice\"/*.conf; do [ -f \"$conf\" ] || continue; \
         while IFS= read -r line || [ -n \"$line\" ]; do line=${{line//[[:space:]]/}}; \
         case $line in MemoryMin=*|MemoryLow=*) ;; *) continue ;; esac; \
         directive=${{line%%=*}}; value=${{line#*=}}; \
         case $value in 0|[0-9]%|[1-9][0-9]%|100%) ;; *) fail \"$conf says \
         $directive=$value, which is no share of the memory\" ;; esac; \
         [ \"$directive\" = MemoryMin ] && least=${{value%\\%}} || protected=${{value%\\%}}; \
         done < \"$conf\"; done; \
         [ \"$least\" -ge \"$protected\" ] || least=$protected; kept=$((kept + least)); done; \
         [ \"$kept\" -le 100 ] || fail \"the slices beside the base and the workload keep \
         $kept% of the memory\"; \
         quarter=$((total / 4)); floor=$((total / {FLOOR_PARTS})); \
         [ \"$floor\" -ge {FLOOR_LEAST} ] || floor={FLOOR_LEAST}; \
         [ \"$floor\" -le {FLOOR_MOST} ] || floor={FLOOR_MOST}; \
         [ \"$floor\" -le \"$quarter\" ] || floor=$quarter; \
         room=$((total / {HEADROOM_PARTS})); least={HEADROOM_LEAST}; \
         [ \"$least\" -le \"$quarter\" ] || least=$quarter; \
         [ \"$room\" -ge \"$least\" ] || room=$least; \
         swap=$((total / {SWAP_PARTS})); \
         keep=$((total / 100 * kept + total % 100 * kept / 100)); \
         {OWNED}reserve=$((floor + room + keep)); [ \"$reserve\" -ge \"$own\" ] || reserve=$own; \
         most=$((total - reserve - swap)); [ \"$most\" -ge 0 ] || most=0; \
         high=$((most - total / {THROTTLE_PARTS})); [ \"$high\" -ge 0 ] || high=0; \
         tasks=$((high / {TASKS_OF_THE_THROTTLE} / {PROCESS_COST})); \
         [ \"$tasks\" -ge 1 ] || tasks=1; \
         page() {{ size=$(getconf PAGESIZE); echo $(( $1 / size * size )); }}; "
    )
}

/// What the machine holds of its own within its memory, `$own`, as
/// `atomos_layer_memory::Own::within` reckons it from what the image carries
/// at `$own_memory` ([`OWN_MEMORY_TEXT`]) -- its words read by bash's own `read`, a share's
/// part rounded up, the installed memory found as the least size whose
/// `MemTotal` is `$total`, above the size `above` names where that is one --
/// and nothing where the machine holds less than the kernel keeps before
/// `MemTotal`. A text that says no `held`, `above` or `before` fails: then
/// the generator laid nothing.
const OWNED: &str = "held=; kepts=; above_at=; before_bytes=; while read -r word first second third; \
                     do case $word in held) held=$first ;; kept) kepts+=\" $first:$second\" ;; \
                     above) above_at=$first; above_held=$second ;; before) \
                     before_bytes=$first; before_parts=$second; bounced=$third ;; esac; done < \
                     \"$own_memory\"; [ -n \"$held\" ] && [ -n \"$above_at\" ] && [ -n \
                     \"$before_bytes\" ] || fail \"$own_memory does not say what the machine holds of \
                     its own\"; counted=$((2048 - before_parts)); \
                     back() { local whole=$((total + before_bytes + $1)); blocks=$((whole / \
                     counted)); full=$((blocks * 2048 + whole % counted)); fewer=; [ $((whole % \
                     counted)) -ge \"$before_parts\" ] || [ \"$blocks\" -eq 0 ] || \
                     fewer=$((full - before_parts)); }; \
                     back \"$bounced\"; if [ -n \"$fewer\" ] && [ \"$fewer\" -gt \"$above_at\" ]; \
                     then installed=$fewer; elif [ \"$full\" -gt \"$above_at\" ]; then \
                     installed=$full; else back 0; installed=${fewer:-$full}; fi; \
                     own=$held; for share in $kepts; do parts=${share%%:*}; \
                     part=$(((installed + parts - 1) / parts)); [ \"$part\" -ge \"${share#*:}\" ] || \
                     part=${share#*:}; own=$((own + part)); done; [ \"$installed\" -le \
                     \"$above_at\" ] || own=$((own + above_held)); [ \"$installed\" -le \"$total\" ] \
                     || own=$((own - (installed - total))); [ \"$own\" -ge 0 ] || own=0; ";

/// The claim that the workload was not killed for its memory outside an
/// attack (decision 0152 §5 as amended 2026-12-27): a workload bounded at
/// what the machine's own leave it is no pass where its own services are
/// killed there. With the stand-in started, so that an empty workload
/// holds a process too, `workload.slice`'s `memory.events` `oom` and
/// `oom_kill` are what the last attack left them at as it ended (`cleanup`
/// records them, an attack having run, at `/run/atomos-layers-pressed`),
/// or nothing before the first -- neither more, as a slice stopped and made
/// again counts from nothing. Its `high` and `max` more are said with their
/// figures and not judged: a workload that meets its throttle is reclaimed,
/// as it is meant to be, and one that meets its bound and is not killed
/// was refused a page it could do without -- a file server reading a few
/// hundred megabytes crosses its throttle with its page cache alone (the
/// coordinator's ruling of 2026-12-27). Broken by a unit of the workload
/// bounded at a page, whose start the kernel refuses for its memory --
/// `oom` one more in the slice's events, which count what happens below it
/// too (build18, 2026-12-27: 0.14 s, `oom` 1 more each time) -- and which
/// leaves nothing running; as the breaker is taken away, what was counted
/// is recorded, as an attack's is, so that the claim holds again.
fn workload_unpressed() -> Expectation {
    let (id, argv) = bash(
        Scripted::LayersWorkloadUnpressed,
        "",
        30,
        "cleanup; stand_in || fail \"the workload's stand-in did not start\"; was=; [ ! -e \
         /run/atomos-layers-pressed ] || was=$(cat /run/atomos-layers-pressed); \
         now=$(pressed); noted \"the workload's memory events: $now against \
         ${was:-none}\"; more() { awk -v was=\"$was\" -v now=\"$now\" -v keys=\" $1 \" \
         'BEGIN { n = split(was, w, \", \"); for (i = 1; i <= n; i++) { split(w[i], kv, \
         \" \"); before[kv[1]] = kv[2] } m = split(now, x, \", \"); for (i = 1; i <= m; \
         i++) { split(x[i], kv, \" \"); if (kv[1] != \"\" && index(keys, \" \" kv[1] \" \") \
         && kv[2] + 0 > before[kv[1]] + 0) printf \"%s %d more, \", kv[1], kv[2] - \
         before[kv[1]] } }'; }; met=$(more \"high max\"); [ -z \"$met\" ] || noted \"the \
         workload met its throttle or its bound outside an attack, said and not judged: \
         $met\"; oomed=$(more \"oom oom_kill\"); [ -z \"$oomed\" ] || fail \"the workload \
         was killed for its memory outside an attack: its memory.events says $now where \
         the last attack left ${was:-nothing}: $oomed\"",
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "! timeout 20 systemd-run --quiet --wait --collect {} \
                 --unit=atomos-layers-pressing --property=MemoryMax=4096 true",
                in_the_workload()
            ),
            mends: format!(
                "{PRESSED} /sys/fs/cgroup/workload.slice/memory.events > /run/atomos-layers-pressed"
            ),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::defaulted("layers"),
        check: Check::CommandSucceeds { argv },
    }
}

/// Where the claim `layers:killed_in_order`'s breaker keeps the process of
/// the base it made heavier, for its mend to make it light again.
const WEIGHED: &str = "/run/atomos-layers-weighed";

/// The claim that the kernel, picking what to kill for the memory of the
/// whole machine, takes the workload's first and the base's last (decision
/// 0152 §5 as amended 2026-12-27): the sum of what the machine holds is the
/// first wall, this order the second. The kernel scores a process by its
/// size and its weight, each step of weight a thousandth of the memory:
/// the weights are read off the processes running, every process of a
/// service of the base's at [`BASE_OOM_SCORE_ADJUST`] or less -- sshd sets
/// its own listener lower, and a console's holder is out of the killer's
/// reach (decision 0293) -- and every process in the workload's slice, a
/// cluster's pods and its agent too, above it, each within 5 s, so that a
/// unit starting as it is read is not taken for one at its manager's
/// weight. Then the kernel's own pick of what to kill in a shortage of the
/// whole machine (`sysrq`'s `f`, the global `out_of_memory` with no
/// allocation behind it, so that no shortage the test makes kills on past
/// its first pick) is made with a stand-in of the workload's running at
/// the most weight there is, 1000 -- started as `Type=exec`, so that it
/// carries its weight before it is read -- and takes the stand-in itself,
/// as the kernel's line `Killed process <pid> (` since the journal's place
/// before the pick names it, counted in the workload's `oom_kill` and
/// nothing in the base's. It proves the pick among the processes there,
/// the kernel weighing each as said; not that the memory a real shortage
/// needs comes free in time, nor that a second pick follows the same order
/// -- those the sum of what the machine holds carries. The stand-in at
/// 1000, not the workload's 500, so that the kernel's pick takes nothing
/// the machine runs; a process elsewhere at 1000 and larger -- a pod of
/// Kubernetes' best-effort class -- would be taken before it, which roadmap
/// M4.253 meets once a test's cluster runs pods. The workload's `oom_kill`
/// recorded once the stand-in starts, as an attack's is, for
/// `layers:workload_unpressed`. Broken by a process of the base's made the
/// heaviest there is, which the claim finds before it asks the kernel, and
/// mended by its own weight, which the breaker recorded, given back to
/// every process of its group that carries the breaker's.
fn killed_in_order(takes: Takes) -> Expectation {
    let script = format!(
        "cleanup; weighs() {{ find \"$1\" -path \"$2\" ! -path '*/atomos-layers-*' -exec grep -H . \
         {{}} + | while IFS= read -r line; do pid=${{line##*:}}; procs=${{line%:*}}; \
         weight=$(cat \"/proc/$pid/oom_score_adj\" 2>/dev/null) && echo \"$pid \
         ${{procs%/cgroup.procs}} $weight $(cat \"/proc/$pid/comm\" 2>/dev/null)\"; done; }}; \
         listed() {{ awk \"$1\"' {{ printf \"%s (%s) of %s weighs %s, \", $1, $4, $2, $3 }}'; \
         }}; heavier() {{ weighs \"$base\" '*.service*/cgroup.procs' | listed '$3 > \
         {BASE_OOM_SCORE_ADJUST}'; }}; lighter() {{ weighs \"$work\" '*/cgroup.procs' | listed \
         '$3 <= {BASE_OOM_SCORE_ADJUST}'; }}; within 5 eval '[ -z \"$(heavier)\" ]' || {{ \
         heavy=$(heavier); fail \"the base's processes do not all weigh {BASE_OOM_SCORE_ADJUST} \
         or less to the kernel's killer: ${{heavy%, }}\"; }}; spread=$(weighs \"$work\" \
         '*/cgroup.procs' | awk '{{ key = $3 \" \" $4; n[key]++; if (!(key in at)) at[key] = $2 \
         }} END {{ for (key in n) printf \"%s: %d, the first in %s; \", key, n[key], at[key] \
         }}'); within 5 eval '[ -z \"$(lighter)\" ]' || {{ light=$(lighter); fail \"the \
         workload's processes do not all weigh more than the base's {BASE_OOM_SCORE_ADJUST} to \
         the kernel's killer: ${{light%, }}; the workload's processes weigh ${{spread%; }}\"; \
         }}; pressing=1; timeout --foreground 20 systemd-run --quiet --collect \
         {in_the_workload} \
         --unit=atomos-layers-weighed --property=Type=exec --property=OOMScoreAdjust=1000 \
         --property=KillSignal=SIGKILL sleep infinity || fail \"the workload's stand-in did not \
         start within 20 s\"; pid=$(systemctl show -P MainPID atomos-layers-weighed); [ \"$(cat \
         \"/proc/$pid/oom_score_adj\" 2>/dev/null)\" = 1000 ] || fail \"the workload's stand-in \
         was not running at the weight 1000 when the kernel was to be asked: its process \
         '$pid'\"; struck() {{ counted \"$1/memory.events\" oom_kill; }}; cursor=$({TESTD} \
         journal-cursor) || fail \"the journal's place before the kernel was asked could not be \
         read\"; victim() {{ {TESTD} read-journal -- -k -o cat --no-pager \
         --after-cursor=\"$cursor\" 2>/dev/null | grep -F \"Killed process ${{1-}}\" | tail -n \
         1; }}; work_was=$(struck \"$work\"); base_was=$(struck \"$base\"); echo f > \
         /proc/sysrq-trigger || fail \"the kernel was not asked to kill for the machine's \
         memory\"; within 10 eval '[ -n \"$(victim \"$pid (\")\" ]' || fail \"the kernel's pick \
         of what to kill for the machine's memory did not take the workload's stand-in, process \
         $pid, within 10 s: the workload's oom_kill $(struck \"$work\") from $work_was, the \
         base's $(struck \"$base\") from $base_was; the kernel's last word since it was asked: \
         $(victim)\"; [ \"$(struck \"$work\")\" -gt \"$work_was\" ] || fail \"the kernel took \
         the workload's stand-in, process $pid, and the workload's oom_kill did not count it: \
         $(struck \"$work\") from $work_was\"; [ \"$(struck \"$base\")\" = \"$base_was\" ] || \
         fail \"the kernel killed a process of the base's for the machine's memory: its oom_kill \
         $(struck \"$base\") from $base_was; the kernel's last word since it was asked: \
         $(victim)\"; noted \"the kernel's pick of what to kill for the machine's memory took \
         the workload's stand-in, process $pid, and nothing of the base's: the workload's \
         oom_kill $(struck \"$work\") from $work_was, the base's $base_was; the workload's \
         processes weigh ${{spread%; }}\"; cleanup",
        in_the_workload = in_the_workload()
    );
    let (id, argv) = bash(Scripted::LayersKilledInOrder, "", 60, &script);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "line=$(find /sys/fs/cgroup/base.slice -path '*.service/cgroup.procs' ! -path \
                 '*/atomos-layers-*' -exec grep -H . {{}} + | head -n 1) && pid=${{line##*:}} && \
                 group=${{line%:*}} && [ -n \"$pid\" ] && echo \"$pid $(cat \
                 \"/proc/$pid/oom_score_adj\") ${{group%/cgroup.procs}}\" > {WEIGHED} && echo 1000 \
                 > \"/proc/$pid/oom_score_adj\""
            ),
            // Every process of its group the weight came to -- a child it
            // forked meanwhile inherits it -- given back the one recorded.
            mends: format!(
                "read -r _ weight group < {WEIGHED} && for pid in $(cat \"$group/cgroup.procs\" \
                 2>/dev/null); do [ \"$(cat \"/proc/$pid/oom_score_adj\" 2>/dev/null)\" != 1000 ] \
                 || echo \"$weight\" > \"/proc/$pid/oom_score_adj\"; done; rm {WEIGHED}"
            ),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: Origin::defaulted("layers"),
        check: Check::Attack { takes, argv },
    }
}

/// What every image claims about its layers: the kill claim taking what an
/// attack on the machine takes, `takes` -- a member's voter with k3s.
pub(super) fn derive(takes: Takes) -> Vec<Expectation> {
    let origin = || Origin::defaulted("layers");
    let (floor_id, floor) = bash(
        Scripted::LayersFloor,
        "",
        30,
        &format!(
            "cleanup; sentinel || fail \"the base's sentinel did not start\"; {}\
             held=$(cat $base/memory.min); [ \"$held\" = \"$(page \"$floor\")\" ] \
             || fail \"the base keeps $held bytes of memory, not $(page \"$floor\") \
             of $total\"; [ \"$(cat $base/cpu.weight)\" = {BASE_CPU} ] || fail \"the \
             base's share of a busy processor is $(cat $base/cpu.weight), not \
             {BASE_CPU}\"",
            worked_out()
        ),
    );
    let (bounded_id, bounded) = bash(
        Scripted::LayersWorkloadBounded,
        "",
        30,
        &format!(
            "cleanup; stand_in || fail \"the workload's stand-in did not start\"; {}\
             [ \"$(cat $work/memory.high)\" = \"$(page \"$high\")\" ] || fail \"the \
             workload is throttled at $(cat $work/memory.high), not $(page \
             \"$high\") of $total\"; \
             [ \"$(cat $work/memory.max)\" = \"$(page \"$most\")\" ] || fail \"the \
             workload is stopped at $(cat $work/memory.max), not $(page \"$most\") of \
             $total\"; \
             [ \"$(cat $work/memory.swap.max)\" = \"$(page \"$swap\")\" ] || fail \
             \"the workload may swap $(cat $work/memory.swap.max) bytes, not $(page \
             \"$swap\") of $total\"; \
             [ \"$(cat $work/pids.max)\" = \"$tasks\" ] || fail \"the workload's \
             processes are bounded at $(cat $work/pids.max), not the $tasks half \
             of its throttle holds of $total\"; \
             [ \"$(cat $work/cpu.weight)\" = {WORKLOAD_CPU} ] || fail \"the \
             workload's share of a busy processor is $(cat $work/cpu.weight), not \
             {WORKLOAD_CPU}\"",
            worked_out()
        ),
    );
    vec![
        Expectation {
            // Broken by a drop-in read after the generator's, which keeps none.
            breaker: dropped_in(BASE, Section::Slice, "MemoryMin=0\n"),
            id: floor_id,
            level: Level::Two,
            origin: origin(),
            check: Check::CommandSucceeds { argv: floor },
        },
        Expectation {
            // Broken by a drop-in read after the generator's, which throttles
            // nothing.
            breaker: dropped_in(WORKLOAD, Section::Slice, "MemoryHigh=infinity\n"),
            id: bounded_id,
            level: Level::Two,
            origin: origin(),
            check: Check::CommandSucceeds { argv: bounded },
        },
        laid_at_every_reload(),
        manager_share(),
        workload_units_weighed(),
        tasks_from_the_start(),
        workload_unpressed(),
        killed_in_order(takes),
        lower_layers_serve(takes),
    ]
}

/// `layers:workload_units_weighed`: every unit of the workload weighed by
/// the processor's controller in a group of its own (decision 0152 §2 as
/// amended 2026-12-31, measurement 0500) -- `cpu` among the controllers
/// `workload.slice` enables below it, and, of the claim's stand-in, placed
/// as every unit of the workload is ([`Layer::placement`]) so that an empty
/// workload is asked too, and of every service of a unit file in the
/// workload's slice or a slice beneath it that runs, starts or waits for its
/// restart (a transient unit is none), its share the one systemd holds for
/// it ([`WORKLOAD_UNIT_CPU`]) and, where it has a group, its group's
/// `cpu.weight` the same. On a cluster's member k3s's unit is one of them:
/// its delegated group's children are the kubelet's to weigh, below k3s's
/// one share, as they were. Asked by the daemon itself, of systemd's
/// manager and the control groups' files ([`Check::SliceUnitsHold`]),
/// never a shell's words (D-20261227-1526-3). Broken by a drop-in over
/// every service, read after each unit's own, that says no share
/// (`CPUWeight=` empty): no unit of the slice then weighs, so that systemd
/// enables no `cpu` below it -- the answer the daemon gives first, before
/// the stand-in's and each service's "not set" -- another answer.
fn workload_units_weighed() -> Expectation {
    Expectation {
        breaker: dropped_in("service", Section::Service, "CPUWeight=\n"),
        id: "layers:workload_units_weighed".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("layers"),
        check: Check::SliceUnitsHold(SliceUnits {
            slice: WORKLOAD.to_owned(),
            controller: "cpu".to_owned(),
            property: "CPUWeight".to_owned(),
            value: u64::from(WORKLOAD_UNIT_CPU),
            file: "cpu.weight".to_owned(),
            stand_in: Some(StandIn {
                unit: UPPER.to_owned(),
                placement: Layer::Workload
                    .placement()
                    .into_iter()
                    .map(|(directive, value)| (directive.to_owned(), value))
                    .collect(),
            }),
        }),
    }
}

/// Where systemd looks for a generator before the image's own link under
/// `/etc/systemd/system-generators`: a link to `/dev/null` of the same name
/// there masks it (systemd.generator(7)).
const GENERATORS_AT_RUN_TIME: &str = "/run/systemd/system-generators";

/// Where systemd hands its generators their first directory, which it
/// empties and asks them to fill again at every reload
/// (systemd.generator(7)).
const GENERATED: &str = "/run/systemd/generator";

/// `layers:laid_at_every_reload`: a reload of systemd's units empties the
/// generators' directory and runs `atomos-layers-generator` again, which
/// lays the base's floor and the workload's bounds as at the start -- in
/// the drop-ins under [`GENERATED`] that systemd reads, loaded by systemd
/// from there with the numbers the layers' one arithmetic works out for
/// the machine. Where the generator did not run, a reload would leave the
/// slices unbounded until the next start (decision 0152 §5, amended
/// 2026-12-30). The kind `slices-laid-at-reload` ([`LaidSlices`]): the
/// test daemon asks the reload of systemd's manager, reads each slice's
/// drop-ins and properties of it and works the numbers out of the
/// machine's `MemTotal` and the image's own texts, as the generator reads
/// them, never a shell's words (D-20261227-1526-3); that the numbers are
/// decision 0152's, worked out apart, `layers:floor` and
/// `layers:workload_bounded` hold ([`worked_out`]). Broken by the
/// generator masked for the reload the claim asks, by a link to
/// `/dev/null` under [`GENERATORS_AT_RUN_TIME`]; mended by the link taken
/// away and a reload, which lays them again.
fn laid_at_every_reload() -> Expectation {
    let mask = format!(
        "{GENERATORS_AT_RUN_TIME}/{}",
        atomos_programs::LAYERS_GENERATOR.name
    );
    let laid = |slice: &str, properties: &[(&str, LayerNumber)]| LaidSlice {
        slice: slice.to_owned(),
        properties: properties
            .iter()
            .map(|(property, number)| ((*property).to_owned(), *number))
            .collect(),
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mkdir -p {GENERATORS_AT_RUN_TIME} && ln -s /dev/null {mask}"),
            mends: format!("rm {mask} && systemctl daemon-reload"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id: "layers:laid_at_every_reload".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("layers"),
        check: Check::SlicesLaidAtReload(LaidSlices {
            directory: GENERATED.to_owned(),
            drop_in: DROP_IN.to_owned(),
            slices: vec![
                laid(BASE, &[("MemoryMin", LayerNumber::Floor)]),
                laid(
                    WORKLOAD,
                    &[
                        ("MemoryHigh", LayerNumber::High),
                        ("MemoryMax", LayerNumber::Most),
                        ("MemorySwapMax", LayerNumber::Swap),
                        ("TasksMax", LayerNumber::Tasks),
                    ],
                ),
            ],
        }),
    }
}

/// `layers:manager_share`: the service manager, PID 1, has the base's share
/// of a busy processor, its scope's `cpu.weight` the base's -- what the
/// image's drop-in over `init.scope` says (`atomos_modules`' slices). Every
/// unit's start goes through PID 1, and a fork bomb above leaves it every
/// orphan to reap (measurement 0491). Broken by a drop-in read after the
/// image's, which gives the scope systemd's default, the workload's share.
fn manager_share() -> Expectation {
    let (id, argv) = bash(
        Scripted::LayersManagerShare,
        "",
        30,
        &format!(
            "held=$(cat /sys/fs/cgroup/{MANAGER}/cpu.weight); [ \"$held\" = \
             {MANAGER_CPU} ] || fail \"the service manager's share of a busy processor \
             is $held, not the base's {MANAGER_CPU}\""
        ),
    );
    Expectation {
        breaker: dropped_in(
            MANAGER,
            Section::Scope,
            &format!("CPUWeight={WORKLOAD_CPU}\n"),
        ),
        id,
        level: Level::Two,
        origin: Origin::defaulted("layers"),
        check: Check::CommandSucceeds { argv },
    }
}

/// What the kernel says, in every line it writes when it could not set a
/// parameter of `sysctl.` from its command line (`process_sysctl_arg`,
/// `fs/proc/proc_sysctl.c`, 6.12): the parameter's name and the word.
const REFUSED: &str = "sysctl parameter 'kernel.pid_max=";

/// What the kernel says when it could not reach `/proc/sys` to set any of
/// them (the same function).
const UNREACHED: &str = "to set sysctl from command line";

/// `layers:tasks_from_the_start`: the kernel took the most process IDs from
/// its command line -- its lines of this boot say no refusal of the word --
/// and holds them, and the one file that sets them again, systemd's own,
/// sets the same value: what lasts the whole boot, and proves the start.
/// The kernel applies the word before it starts the first program
/// (`do_sysctl_args` in `kernel_init`), and systemd works out every share
/// of tasks anew from `pid_max` and `threads-max` each time it applies a
/// unit's group (`system_tasks_max`, src/basic/limits-util.c:113-160, read
/// at every apply by `cgroup_tasks_max_resolve`, src/core/cgroup.c:59 and
/// :2316, systemd v257.13), so that its first unit's share is of the one
/// figure. No unit's own bound is the claim's witness: any claim may
/// start the journal again, and its bound then proves nothing of the
/// start (A's effect of 2026-12-26 on da2d046caf, every round after one
/// that did). The claim does not prove that an early unit really had the
/// bound: it holds the figures it is worked out of, never a group's
/// `pids.max`. No round could read one early enough -- the test daemon's
/// own reloads come first, and after a reload the next unit started in a
/// slice makes its siblings' bounds anew (src/core/cgroup.c:5245, :5323
/// and :3445-3465, systemd v257.13) -- so that the journal's group holds
/// the later figure by then with the word or without it (the breakwaits
/// breaker of 2026-12-26 on 8 GiB). The daemon reads the early bound as it
/// starts, before any reload, on a line of its own
/// (`atomos_test_world::early`), which the QEMU test `plane_floor` holds
/// (roadmap M4.231). On about 4 GiB and
/// less the kernel's `threads-max` is below its first `pid_max`, and both
/// figures are one.
fn tasks_from_the_start() -> Expectation {
    let (id, argv) = bash(
        Scripted::LayersTasksFromTheStart,
        "",
        30,
        &format!(
            "word=; for said in $(< /proc/cmdline); do case $said in \
             sysctl.kernel.pid_max=*) word=${{said#*=}} ;; esac; done; \
             [ \"$word\" = {PID_MAX} ] || fail \"the kernel was started with \
             pid_max '$word', not {PID_MAX}\"; \
             kernel=$(/usr/lib/atomos/atomos-testd read-journal -- -k -b -o \
             cat --no-pager) || fail \"the kernel's lines of this boot could not be read \
             whole\"; refused=$(grep -F -e \"{REFUSED}\" -e \"{UNREACHED}\" <<< \
             \"$kernel\"); [ -z \"$refused\" ] || fail \"the kernel did not take the \
             command line's pid_max: $refused\"; \
             [ \"$(cat /proc/sys/kernel/pid_max)\" = {PID_MAX} ] || fail \"the kernel \
             holds pid_max at $(cat /proc/sys/kernel/pid_max), not {PID_MAX}\"; \
             conf=; while IFS= read -r line || [ -n \"$line\" ]; do \
             line=${{line//[[:space:]]/}}; case $line in kernel.pid_max=*) \
             conf=${{line#*=}} ;; esac; done < {PID_MAX_CONF}; \
             [ \"$conf\" = {PID_MAX} ] || fail \"{PID_MAX_CONF} sets pid_max to \
             '$conf', not the command line's {PID_MAX}\""
        ),
    );
    Expectation {
        // Broken by the command line read with the kernel's first pid_max.
        breaker: the_command_line_saying("sysctl.kernel.pid_max=", "32768"),
        id,
        level: Level::Two,
        origin: Origin::defaulted("layers"),
        check: Check::CommandSucceeds { argv },
    }
}

/// The shell function `workload_units`: every service of the workload's slice and
/// the slices beneath it that runs, starts or waits for its restart, a name
/// a line, as systemd says it -- each a unit of a file, which a start finds
/// again. What [`lower_layers_serve`] starts again once it stopped the
/// workload: a unit waiting for its restart as the claim began has no
/// cgroup of its own then, and is started all the same (the cluster's QEMU
/// run of 2026-12-25, k3s killed by `k3s:below_the_base` and stopped with
/// the workload before its restart came).
const WORKLOAD_UNITS: &str = "workload_units() { systemctl list-units --all --type=service --no-legend \
     --plain | awk '{ print $1 }' | xargs -r systemctl show \
     --property=Id,Slice,ActiveState,SubState,Transient | awk -v RS= -F '\\n' '{ split(\"\", p); \
     for (i = 1; i <= NF; i++) { at = index($i, \"=\"); p[substr($i, 1, at - 1)] = substr($i, at + \
     1) } } (p[\"Slice\"] == \"workload.slice\" || p[\"Slice\"] ~ /^workload-.*\\.slice$/) && \
     (p[\"ActiveState\"] ~ /^(active|reloading|activating|refreshing)$/ || p[\"SubState\"] ~ \
     /^auto-restart/) && p[\"Transient\"] != \"yes\" { print p[\"Id\"] }'; }; ";

/// Where NetworkManager, the base's one writer of its links (decision
/// D-31), keeps the profiles a build or a person wrote: the base's own
/// declaration of its links, as `/etc/nftables.conf` is of its table.
const PROFILES: &str = "/etc/NetworkManager/system-connections";

/// The shell function `network`: what the base set of the network, named by
/// the base itself and never by a list of what is foreign -- its table of
/// the ruleset ([`TABLE`], the one table the firewall's one file declares,
/// read as `k3s:below_the_base` reads it, decision 0148); the policy rules
/// its profiles declare (`routing-rule<n>=priority <n> ...`) and the
/// kernel's own (`fib_default_rules`: 0, 32766 and 32767), of both
/// families; and of each link a profile of [`PROFILES`] names
/// (`interface-name=`, or `parent=` for the link a VLAN or a PPPoE session
/// rides on), its state, its addresses and its routes of every table, of
/// both families. A lifetime the kernel counts down is left out, which time
/// moves. The workload's own -- k3s's tables, flannel's link and its
/// routes -- are the workload's to make and take away: k3s's network
/// policy controller deletes its tables at each start, and flannel its
/// link (the cluster's QEMU runs of 2026-12-25: the claim, asked three
/// seconds into k3s's start, read `kube-router-filter-ipv4` before the kill
/// and none after on one line, and `flannel-wg` with its routes on another,
/// which k3s, not the attack, had taken away).
fn network() -> String {
    format!(
        "network() {{ links=$(sed -n 's/^\\(interface-name\\|parent\\)=//p' \
         {PROFILES}/*.nmconnection 2>/dev/null | sort -u); preferences=$({{ echo 0; echo 32766; \
         echo 32767; sed -n 's/^routing-rule[0-9]*=priority \\([0-9]*\\) .*/\\1/p' \
         {PROFILES}/*.nmconnection 2>/dev/null; }} | sort -nu); {{ command -v nft >/dev/null && \
         nft -s -t list table {TABLE}; for preference in $preferences; do ip -o rule show pref \
         \"$preference\"; ip -o -6 rule show pref \"$preference\"; done; for link in $links; do \
         ip -o link show dev \"$link\" | awk '{{ print $2, $9 }}'; ip -o address show dev \
         \"$link\"; ip -o route show table all dev \"$link\"; ip -o -6 route show table all dev \
         \"$link\"; done; }} 2>&1 | sed -E 's/ (expires|valid_lft|preferred_lft) [0-9]+sec//g'; }}; "
    )
}

/// `layers:lower_layers_serve`: the upper layer frozen, killed and stopped,
/// and started again, and the base kept serving throughout -- the same runs
/// of its services, a process started in it each time, its stall within
/// its budget -- and what it set of the network the same after
/// ([`network`]). The workload is frozen and thawed the one way
/// ([`freezing`]), and thawed again by the cleanup whichever step failed.
/// Each service of the workload that ran, started or waited for its restart as the claim
/// began ([`WORKLOAD_UNITS`]) is started again however the claim ends, each seen
/// leaving its inactive state within ten seconds and not waited for to be
/// up -- the attack round waits for that before its next attack:
/// k3s's start ends once its cluster answers, past the claim's time (the
/// cluster's QEMU run of 2026-12-23). Broken by its sentinel made part of
/// the workload, which stops it with the workload. It kills a person's
/// session where one runs -- an attack, asked only in the attack round
/// (decision 0152) -- and runs only where `atomos-testd` answers claims,
/// which is in no image built to ship: a build is handed it for a
/// test alone (atomos-cli's `testable`), refuses it as a shipped program
/// (`program::tests::a_program_the_table_does_not_have_is_refused_naming_it`)
/// and lists it in no image
/// (`build::tests::every_program_an_image_takes_is_recorded_with_the_list_beside_it`).
/// It takes what `takes` says besides: on a member of a site's cluster, its
/// voter with k3s, which is stopped with the workload (decision 0148).
fn lower_layers_serve(takes: Takes) -> Expectation {
    let script = format!(
        "{network}\
         {MEASURED}\
         {WORKLOAD_UNITS}\
         upper=$(workload_units | grep -vx {UPPER} | sort -u); \
         restarted() {{ cleanup; for unit in $upper; do systemctl start --no-block \"$unit\" \
         >/dev/null 2>&1; done; }}; {restarted}; \
         was=$(network); \
         froze=$(freeze_unit workload.slice) || fail \"the workload could not be frozen: \
         $froze\"; \
         spawns || fail \"the base could not start a process while the workload was frozen\"; \
         thawed=$(thaw_unit workload.slice) || fail \"the workload could not be thawed: \
         $thawed\"; \
         systemctl kill --signal=SIGKILL workload.slice; \
         within 10 eval '! systemctl -q is-active {UPPER}' || fail \"the upper layer's \
         stand-in outlived being killed\"; \
         spawns || fail \"the base could not start a process once the workload was killed\"; \
         systemctl stop workload.slice; \
         spawns || fail \"the base could not start a process once the workload was stopped\"; \
         {judged}\
         now=$(network); [ \"$now\" = \"$was\" ] || fail \"what the base set of the network \
         changed with the workload: $(diff <(echo \"$was\") <(echo \"$now\") | head -20)\"; \
         left() {{ systemctl show -P InactiveExitTimestampMonotonic \"$1\"; }}; \
         starting() {{ [ \"$(left \"$1\")\" != \"$2\" ] || systemctl -q is-active \"$1\"; }}; \
         for unit in $upper; do before=$(left \"$unit\"); systemctl start --no-block \
         \"$unit\" || fail \"$unit was not started again\"; within 10 starting \"$unit\" \
         \"$before\" || fail \"$unit did not start again: $(systemctl show -P ActiveState \
         \"$unit\")\"; done; cleanup",
        network = network(),
        restarted = on_every_end("restarted", "exit 124", "TERM"),
        judged = judged("the upper layer was frozen, killed and stopped"),
    );
    let (id, argv) = bash(Scripted::LayersLowerLayersServe, "", 120, &script);
    Expectation {
        breaker: dropped_in(SENTINEL, Section::Unit, "PartOf=workload.slice\n"),
        id,
        level: Level::Three,
        origin: Origin::defaulted("layers"),
        check: Check::Attack { takes, argv },
    }
}

#[cfg(test)]
mod tests {
    use super::super::Check;
    use crate::expectations::reading::tests::{daemon_words_in, held_by_the_daemon};

    /// Verifies: REQ-ARG-17. Technique: partition -- the claim's own read
    /// of the kernel's lines, and the prelude's reads of the journal every
    /// claim of the layers runs. Oracle: specification (the words the claim
    /// writes; atomos-testd's own tests read the golden by its tree).
    #[test]
    fn the_journal_is_read_as_held_for_the_daemon_s_tree() {
        let Check::CommandSucceeds { argv } = super::tasks_from_the_start().check else {
            panic!("a command's check");
        };
        let read: Vec<_> = argv
            .iter()
            .flat_map(|word| daemon_words_in(word, &[]))
            .collect();
        let kernel = ["read-journal", "--", "-k", "-b", "-o", "cat", "--no-pager"];
        assert!(
            read.iter().any(|words| words == &kernel),
            "the kernel's lines among {read:?}"
        );
        assert!(
            read.iter().any(|words| words.starts_with(&[
                "read-journal".to_owned(),
                "--".to_owned(),
                "--no-pager".to_owned()
            ])),
            "the prelude's read of a unit's end among {read:?}"
        );
        held_by_the_daemon("layers", &read);
    }
}
