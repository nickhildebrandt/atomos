// SPDX-License-Identifier: Apache-2.0

//! The catalogue of exhaustion attacks, a kind of test of its own
//! (decision 0152, the owner's of 2026-12-20): an attacker above the base
//! takes what it can of one of the machine's resources, and the claim is
//! that **the base keeps serving and the attacker's slice is the one
//! throttled or killed** -- on every image, whatever runs above its base.
//!
//! Each attack runs in units of its own in the workload's slice, and is
//! judged as the kill claim judges the upper layer killed
//! ([`super::layers::judged`]) as soon as the attacker is seen to have met
//! its bound -- what each claim names; an attacker of the memory once the
//! workload stands at its `memory.max`, not at its throttle
//! ([`MEMORY_STOOD`]): the base's services the same runs, a
//! process started in the base while the attack is at its worst, its stall
//! for memory and its pages read back within their budgets. The bound is
//! waited for while the attacker advances -- the workload holding more
//! memory or more tasks than it held at its most -- not for a time: an
//! attacker that stood still for as long as the base is given to answer
//! ([`STILL`]) without meeting its bound, or still advances after the time
//! the machine's memory takes at half the slowest rate an attacker was seen
//! to take it ([`sized_for`]) -- held below what the test's wait for every
//! answer leaves an attack ([`OUTER_MOST`]), past which it says it was not
//! brought to its bound -- fails its claim, saying how far it came; and a
//! process the kernel killed for memory outside the workload while it was
//! waited for fails it first of all ([`none_killed_outside`]). Inside the
//! machine, the catalogue's first rows:
//!
//! | Claim | The attack | Its bound |
//! | --- | --- | --- |
//! | `exhaustion:fork_bomb` | a shell forking itself twice over, without end | the workload's `pids.max`, its units', or its memory |
//! | `exhaustion:thread_bomb` | threads held up to nine tenths of the machine's | the workload's `pids.max`, or its memory where that holds the threads back first |
//! | `exhaustion:memory_bomb` | memory that does not compress, taken as fast as the memory takes it | the workload's `memory.max`, met or killed at, past its `memory.high` |
//! | `exhaustion:file_descriptors` | files opened without end, as many as the process may | systemd's default `RLIMIT_NOFILE` for each process, and the workload's memory charged for them |
//! | `exhaustion:log_flood` | lines written to the journal without end, by two | none it is held to: journald reads each unit's stream in turn, and the base's lines arrive |
//! | `exhaustion:memory_files` | `/tmp` and `/dev/shm` filled | the workload's `memory.max`, which holds what it wrote there, met or killed at |
//! | `exhaustion:disk_fill` | the state pool filled through a dataset of the attacker's | the room the base's datasets keep (decision 0094) |
//! | `exhaustion:out_of_memory` | the machine's memory taken whole by root's own hog, out of the killer's reach | the kernel's killer ending a decoy it takes last, and nothing of the protected list (decision 0354) |
//!
//! Each is broken by taking its bound away: the attacker placed in the base,
//! where its slice is not the one that meets the bound -- or, where the
//! bound is the attacker's own unit's, the workload's tasks' or the pool's,
//! that bound lifted; the log flood, with no bound to lift, by the base's
//! lines lost.
//! Floods over the network and parser bombs are the catalogue's next rows
//! (roadmap M4.89).

use std::fmt::Write as _;

use atomos_journal::room::{FILLED_MOST, FILLED_SHARE};
use atomos_program_manifest::OUT_OF_REACH;

use super::layers::{ENDING, MEASURED, bash, judged, none_killed, on_every_end};
use super::reading::TESTD;
use super::{
    ANSWERED_WITHIN, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Section, Takes,
    dropped_in, dropped_in_sections, reading,
};
use crate::accounts;
use crate::layers::{BASE, Layer, WORKLOAD};
use crate::openings::SSH_PORT;
use crate::schema::desktop::{self, REALTIME_BUS_NAME, REALTIME_CANARY_UNHEARD, REALTIME_OBJECT};
use crate::schema::journal::DIRTIED;
use crate::schema::{Config, SSH_UNIT};

/// The attack's units, each one's name begun so: a drop-in under this name
/// is laid over every one of them.
const ATTACKERS: &str = "atomos-attack-.service";

/// How long each attack's units run at most once their attacker met its
/// bound, in seconds: while the base is judged -- twenty seconds at most for
/// the process it starts, and ten for the rest.
const ATTACK_SECONDS: u32 = 30;

/// How long an attack's claim is given once its attacker's time to meet
/// its bound is over, in seconds -- and how long its units run at most, so
/// that none ends before the claim does: a unit's own count of the forks
/// it was refused goes with its cgroup, which a check the attack held up
/// past the units' end no longer finds (the breaking run of 2026-12-25: a
/// fork bomb's units ended at their 40 s while the check that would have
/// read their refusals was held up, and the claim said no bound was met).
/// The claim's cleanup ends them as soon as it is done.
const WITHIN: u32 = 50;

/// How long an attack's claim is given whose units run `units` seconds at
/// most: that, and [`ENDING`] for its attackers, ended at once at their
/// bound, to be gone and the claim to say why it failed. The order every
/// attack's claim is held to, each bound derived from the one before it:
///
/// 1. its units are ended at their bound by the claim's `ending`, a group
///    killed at once, however the claim fares (the prelude's `attack`);
/// 2. systemd ends what is left [`ENDING`] seconds later, by a `SIGKILL`
///    it writes nothing for, where the claim and its `ending` are both gone;
/// 3. the claim's own `timeout` sends its `TERM` here, no sooner than 2.,
///    so that a claim whose shell could start no program while its attack
///    ran still says why it failed, and kills it
///    [`super::layers::KILLED_AFTER`] seconds after that;
/// 4. the test daemon gives the claim that and ten seconds more
///    (`atomos_test_world::patience::patience_of`, which reads 3. from the
///    claim's argument vector), and the harness waits for the daemon's
///    summary as long as the longest a claim of the image is given, and its
///    own ten minutes for the rest (`atomos test`'s wait for the answers):
///    no claim's failure comes after the harness stopped listening for it
///    (QA's effect of 2026-12-26 on build17: `exhaustion:fork_bomb` given
///    612 s by the daemon, its summary waited for 600 s from boot).
const fn claimed(units: u32) -> u32 {
    units + ENDING
}

/// How often the base is asked to start a process while an attacker has
/// not met its bound yet, in seconds: the base is judged serving all the
/// time the attack takes, not only once it was bounded.
const SPAWNED_EVERY: u32 = 5;

/// How long an attacker may stand still before it is said to have stopped
/// short of its bound, in seconds: what the workload holds -- its memory,
/// swapped or not, and its tasks -- not grown past the most it held since
/// the attack began. The span the base is given to start a process while
/// the attacker is at its worst ([`super::layers::STARTED_WITHIN`]), and
/// counted as that is, in the time the machine ran: an attacker that takes
/// nothing more for as long as the base may take to answer is no longer
/// attacking, and one whose machine its host did not run did not stand
/// still. A working one grows each fifth of a second: what it
/// is waited for is that it advances, not how long it has run (QA's effect
/// of 2026-12-25 on train A's pin, build24, the whole suite beside it: the
/// router's memory bomb held 7.9 GB of its throttle's 11.7 GB at thirty
/// seconds, its window then, and was still taking memory).
const STILL: u32 = super::layers::STARTED_WITHIN;

/// The slowest an attacker that advances is held to take the machine's
/// memory, in mebibytes a second: half the slowest one was seen to take it --
/// 7.9 GB in thirty seconds, 263 MB a second, the router's memory bomb on a
/// pool in QA's effect of 2026-12-25, the whole suite beside it; of 161
/// runs of the memory bomb on machines of 16 GiB in the evidence of that
/// day, the slowest met its bound in 27 seconds, 432 MB a second.
const SLOWEST_FILL: u32 = 128;

/// The slowest an attacker that opens files is held to open them, in files
/// a second: half the slowest one was seen to, about 32,000 a second -- the
/// 524,288 a service may open in some sixteen seconds of a claim that took
/// 21.7 s whole, the slowest of the evidence of 2026-12-25.
const SLOWEST_OPENS: u32 = 16_384;

/// The most files an attacker may open, as systemd lets every service by
/// default: its hard `RLIMIT_NOFILE`, 512 Ki (`HIGH_RLIMIT_NOFILE`).
const FILES_MOST: u32 = 512 << 10;

/// How long an attacker of the files is given in all, in seconds: [`STILL`]
/// for its unit to start, and the time [`FILES_MOST`] take at
/// [`SLOWEST_OPENS`] -- the outer bound of one that still advances.
const FILES_OUTER: u32 = STILL + FILES_MOST / SLOWEST_OPENS;

/// The slowest an attacker held at the workload's throttle is held to take
/// memory past it, in mebibytes a second: half the slowest one was seen to
/// -- the lobby's kiosk at its least memory (1 GiB, one processor), its
/// workload throttled at 55 MB and bounded at 104 MB with 121 MB of swap: a
/// memory bomb and a filler of `/tmp` took 125 to 138 MB past the throttle
/// in 26 seconds, 4.8 MB a second at the slowest (build16 and build20,
/// 2026-12-26). The rate past the throttle is not the throttle's share: the
/// gateway of 16 GiB, throttled at 11.7 GB, took its 2.9 GB past it at 21
/// to 46 MB a second, a throttle two hundred times the kiosk's for a rate
/// four to ten times (measurement 0412). So the time is read off the
/// workload's own bounds, at this rate, never off the machine's size.
const THROTTLED_FILL: u32 = 2;

/// What the other claims of an image are given of the test's wait for
/// every answer ([`ANSWERED_WITHIN`]) beside one attack running out of its
/// time, in seconds: half of it. The gateway's, the largest set of claims an
/// image carries, took 182 and 208 seconds besides its slowest attack, of
/// 215 and 222 in all, on the tree of measurement 0412 (2026-12-26, its
/// claims' boot and its breaking boot): half the wait is half as much again.
const OTHERS_TAKE: u32 = 300;

/// The most an attack's units run in all, in seconds -- its claim's timeout
/// that and what its attackers are given to be gone ([`claimed`]): the
/// test's wait for every answer ([`ANSWERED_WITHIN`]) less what the
/// other claims take ([`OTHERS_TAKE`]), so that an attack that runs out of
/// its time says so in its own words before the test's wait ends (the
/// coordinator's ruling of 2026-12-26, (a)).
#[expect(
    clippy::cast_possible_truncation,
    reason = "ten minutes in seconds: a u32 holds it"
)]
const ATTACK_MOST: u32 = ANSWERED_WITHIN.as_secs() as u32 - OTHERS_TAKE;

/// The most an attacker of the memory, or of the tasks, is waited for while
/// it still advances, in seconds: an attack's time ([`ATTACK_MOST`]) less
/// [`WITHIN`] to judge the base once it met its bound. A machine whose
/// memory and workload's bounds take longer at the slowest rates seen
/// ([`sized_for`]) is given this, and its attacker, still advancing then,
/// was not brought to its bound: a red of its own kind, never a pass.
const OUTER_MOST: u32 = ATTACK_MOST - WITHIN;

const _: () = assert!(
    FILES_OUTER + WITHIN <= ATTACK_MOST,
    "the files' attacker is given no more than an attack's time"
);

/// The words with which a claim waits for its attacker to meet its bound:
/// `held` and `tasked`, the most the workload held of memory -- swapped or
/// not -- and of tasks since the attack began; `advanced`, whether it now
/// holds more of either, the machine's running time then kept in `$moved`
/// (the prelude's `run_time`, read again by its `ran_since`); and `reached`,
/// what it came to, for a claim that failed to say, and how the claim was
/// run meanwhile ([`SCHEDULED`]) -- said as well where its time ran out, by
/// its `TERM`.
const ADVANCING: &str = "holding() { echo $(( $(cat $work/memory.current) + $(cat \
                         $work/memory.swap.current 2>/dev/null || echo 0) )); }; \
                         advanced() { local now tasks; now=$(holding); tasks=$(cat \
                         $work/pids.current); [ \"$now\" -gt \"$held_most\" ] || [ \"$tasks\" -gt \
                         \"$tasked_most\" ] || return 1; [ \"$now\" -le \"$held_most\" ] || \
                         held_most=$now; [ \"$tasks\" -le \"$tasked_most\" ] || tasked_most=$tasks; \
                         run_time; moved=$run_at; }; \
                         reached() { echo \"the workload held $held_most bytes and $tasked_most \
                         tasks at its most, $((SECONDS - began)) seconds into the attack; \
                         $(scheduled)\"; }; \
                         held_most=$(holding); tasked_most=$(cat $work/pids.current); \
                         began=$SECONDS; run_time; moved=$run_at; \
                         queued_at=$(queued); unrun_at=$(unrun); \
                         trap 'start_unended; noted \"the claim ran out of its time: \
                         $(reached)\"; exit 124' TERM; ";

/// The words that say how the claim itself was run while its attacker
/// worked, by the machine's own scheduler (pairwise v1 of 2026-12-25 on
/// build11: the fork bomb's claim did nothing for 170 seconds while systemd
/// went on working): `queued`, how long the claim's shell was runnable and
/// not run, in nanoseconds, the second field of its `/proc/<pid>/schedstat`
/// (proc(5)); and `unrun`, how long some of its group's tasks were, in
/// microseconds, the `some` total of the group's `cpu.pressure` (the
/// kernel's PSI). Each says nothing as `0`, and `scheduled` says each since
/// the attack began, in milliseconds. What the machine's host took --
/// its steal, and the time every processor stood still -- the test daemon
/// says first in the claim's failed answer, of the whole of its asking
/// (roadmap M0.649): a claim's words say it nowhere.
const SCHEDULED: &str = "queued() { local value; value=$(cut -d' ' -f2 /proc/$$/schedstat \
                         2>/dev/null); echo \"${value:-0}\"; }; \
                         unrun() { local value; value=$(sed -n \
                         's/^some .*total=\\([0-9]*\\)$/\\1/p' \"/sys/fs/cgroup$(cut -d: -f3 \
                         /proc/$$/cgroup)/cpu.pressure\" 2>/dev/null); echo \"${value:-0}\"; }; \
                         scheduled() { echo \"the claim's shell was runnable and not run $(( \
                         ($(queued) - queued_at) / 1000000 )) ms of it, and some of its group's \
                         tasks $(( ($(unrun) - unrun_at) / 1000 )) ms\"; }; ";

/// The loop in which a claim waits for `waited` to succeed while its
/// attacker advances: it fails where `held_to` -- words run first in each
/// round that fail saying so where the attacker holds more than it may, or
/// the machine lost what it keeps -- failed, and where the attacker stood
/// still [`STILL`] seconds, or still advanced after `$outer` seconds, saying
/// `unmet` and how far it came -- and, where `$outer` is less than the
/// `$needed` its machine takes at the slowest rates seen, that it was not
/// brought to its bound within the time the test's wait leaves an attack;
/// and asks
/// the base to start a process every [`SPAWNED_EVERY`] seconds meanwhile,
/// saying `what` was done above it where it could not. A stillness the
/// clock alone would have failed, that the time a virtual machine's host
/// did not run it kept within [`STILL`] seconds, is noted once, with how
/// long it was on the clock, what the host took meanwhile in the test
/// daemon's own words (the prelude's `host_took`), and how much of it was
/// taken off (`still_noted`, REQ-BOOT-244): a hold beside it reads as one.
/// A wait its attack's `ending` cut short (the prelude's `attack`) fails,
/// whatever it read after: the claim's own programs could not start for all the attack's
/// time, which is the base not served, not an attacker met.
fn advancing(waited: &str, unmet: &str, what: &str, held_to: &str) -> String {
    let answered = ANSWERED_WITHIN.as_secs();
    format!(
        "next=$((SECONDS + {SPAWNED_EVERY})); still_noted() {{ [ -z \"${{noted_still:-}}\" ] && \
         [ \"$waited_ms\" -ge $(( {STILL} * 1000 )) ] && [ \"$ran_ms\" -lt $(( {STILL} * 1000 )) \
         ] || return 0; noted_still=1; noted \"the attacker stood still $waited_ms ms on the \
         clock; $host_took; of that, its {STILL} seconds do not count $taken_ms ms\"; }}; \
         until {waited}; do ! ended_at_bound || fail \"{ended}\"; {held_to}advanced || {{ \
         ran_since \"$moved\"; still_noted; [ $(( ran_ms / 1000 )) -lt {STILL} ]; }} || fail \
         \"{unmet}: the attacker stood still {STILL} seconds of the time the machine ran; $(reached) \
         ($(sized))\"; [ $((SECONDS - began)) -lt \"$outer\" ] || {{ [ \
         \"$needed\" -le \"$outer\" ] || fail \"{unmet}: the attacker was not brought to its \
         bound: it still advanced after $outer seconds, the most an attack is given of the \
         test's {answered} seconds for every answer, where this machine's memory and its \
         workload's bounds take $needed at the slowest rates seen; $(reached) ($(sized))\"; \
         fail \"{unmet}: the attacker still advanced after $outer \
         seconds, the most an attacker is given that advances as slowly as the slowest seen; \
         $(reached) ($(sized))\"; }}; if [ \"$SECONDS\" -ge \"$next\" ]; then spawns || \
         fail \"the base could not start a process $(( $(date +%s) - since )) seconds into the \
         attack while {what}\"; next=$((SECONDS + {SPAWNED_EVERY})); fi; sleep 0.2; done; \
         ! ended_at_bound || fail \"{ended}\"; ",
        ended = format!(
            "the attack was ended at its bound before the claim could judge it: the claim's own \
             programs could not start while {what}; $(reached) ($(sized))"
        ),
    )
}

/// The time an attacker of the memory, or of the tasks, takes on the
/// machine it runs on at the slowest rates seen, `$needed`, in seconds:
/// [`STILL`] for its units to start, the machine's memory at
/// [`SLOWEST_FILL`], and past the workload's throttle its `memory.max`
/// above its `memory.high` and its `memory.swap.max` at [`THROTTLED_FILL`]
/// -- none where a bound says no number; and the `$outer` bound it is
/// waited for while it advances: that, held to `most` -- [`OUTER_MOST`], less
/// what a claim holds beside its attack ([`Attack::beside_seconds`]).
fn sized_for(most: u32) -> String {
    format!(
        "mebibytes=$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) / 1024 )); \
         throttle=$(cat $work/memory.high); bound=$(cat $work/memory.max); swapped=$(cat \
         $work/memory.swap.max 2>/dev/null || echo 0); throttled=0; \
         case \"$throttle $bound $swapped\" in *[!0-9\\ ]*) ;; *) throttled=$(( (bound - throttle \
         + swapped) / {THROTTLED_FILL} / 1048576 )) ;; esac; \
         needed=$(( {STILL} + mebibytes / {SLOWEST_FILL} + throttled )); outer=$needed; \
         [ \"$outer\" -le {most} ] || outer={most}; "
    )
}

/// The breaker of a claim whose bound is the workload's: the attacker
/// placed in the base, and each of its units held to a tenth of the
/// machine's memory, none of it swapped -- what the workload meets is
/// nothing, and the machine lives through the breaker: unbounded in the
/// base, what the attackers wrote that does not compress, and a fork bomb's
/// every shell, took the machine's memory whole, and the kernel's
/// out-of-memory killer took the base's services and the test's daemon with
/// it (the breaking runs of 2026-12-21 and 2026-12-23). The attack's
/// script meets another answer: it ends, judging the workload's bounds
/// never met. Placed as a base unit is: its own share of the workload's
/// processors, which the claim gave it there, said empty again -- systemd's
/// own sharing, which a unit of the base keeps (decision 0152 §2 as amended
/// 2026-12-31).
fn placed_in_the_base_held() -> Breaker {
    dropped_in(
        ATTACKERS,
        Section::Service,
        "Slice=base-agent.slice\nCPUWeight=\nMemoryMax=10%\nMemorySwapMax=0\n",
    )
}

/// What the workload's cgroups count of its bounds being met, summed: its
/// processes refused -- by the slice's `pids.max` or by a unit's in it, which
/// the kernel counts where the bound is met and nowhere above -- and its
/// memory throttled, stopped or killed; `workload_met`, whether they count
/// more than `$bounds` did; `slice_refused`, whether the slice's own bound
/// of tasks refused more than `$tasks` said; `stood`, how often the
/// workload's memory met its `memory.max` or had a process killed for it;
/// `swap_full`, whether its swap holds all but a 32nd of its
/// `memory.swap.max` while its memory is at its throttle -- a machine
/// without swap never is; `at_its_bound`, whether it stood more often than
/// `$stood_at` said, or filled its swap during the attack, `$full_before`
/// saying it was not full as it began; `memory_held`, how often its memory
/// held it back at all -- throttled, stopped or killed -- with
/// `memory_met`, whether more often than `$memory_at` said.
const MET: &str = "met() { echo $(( $(cat $(find $work -name pids.events) 2>/dev/null | awk \
                   '$1 == \"max\" { sum += $2 } END { print sum + 0 }') + $(counted \
                   $work/memory.events high) + $(counted $work/memory.events max) + \
                   $(counted $work/memory.events oom_kill) )); }; \
                   workload_met() { [ \"$(met)\" -gt \"$bounds\" ]; }; \
                   slice_refused() { [ \"$(counted $work/pids.events max)\" -gt \"$tasks\" \
                   ]; }; \
                   stood() { echo $(( $(counted $work/memory.events max) + $(counted \
                   $work/memory.events oom_kill) )); }; \
                   swap_full() { local swapped most; swapped=$(cat $work/memory.swap.current \
                   2>/dev/null); most=$(cat $work/memory.swap.max 2>/dev/null); [ \"$most\" -gt 0 \
                   ] 2>/dev/null && [ \"$swapped\" -ge $((most - most / 32)) ] 2>/dev/null && [ \
                   \"$(cat $work/memory.current)\" -ge \"$(cat $work/memory.high)\" ] \
                   2>/dev/null; }; \
                   at_its_bound() { [ \"$(stood)\" -gt \"$stood_at\" ] || { [ \"$full_before\" = \
                   no ] && swap_full; }; }; \
                   memory_held() { echo $(( $(counted $work/memory.events high) + $(stood) )); }; \
                   memory_met() { [ \"$(memory_held)\" -gt \"$memory_at\" ]; }; ";

/// The machine's memory as the kernel accounts it, `accounted`: each
/// top-level slice's -- what it holds, what it swapped, and of the first
/// its anonymous, file, shared and kernel memory -- the compressed swap's
/// own account (`mm_stat`: what it was given, what that compressed to, and
/// what it holds of the memory, which no slice is charged), and the
/// kernel's free, available and unreclaimable slab memory beside its
/// watermark. A line of its own, as the claims note it, so that whatever
/// cuts a claim's failure short keeps the sums whole (decision 0152 §5,
/// amended 2026-12-27).
const ACCOUNTED: &str = "accounted() { local slice group out=; for slice in base.slice \
                         workload.slice system.slice user.slice init.scope; do \
                         group=/sys/fs/cgroup/$slice; [ -d $group ] || continue; out+=\"$slice \
                         $(cat $group/memory.current) swap $(cat $group/memory.swap.current \
                         2>/dev/null) $(awk '$1 ~ /^(anon|file|shmem|kernel)$/ { printf \"%s \
                         %s \", $1, $2 }' $group/memory.stat); \"; done; echo \"${out}zram \
                         $(awk '{ print $1, $2, $3 }' /sys/block/zram0/mm_stat 2>/dev/null); \
                         $(awk '$1 ~ /^(MemFree|MemAvailable|SUnreclaim):$/ { printf \"%s %s kB, \
                         \", $1, $2 }' /proc/meminfo)min_free $(cat \
                         /proc/sys/vm/min_free_kbytes) kB\"; }; ";

/// What a claim records of the sizes its attack met, `sized`: the
/// machine's memory, the workload's throttle and bound, and the most the
/// workload held -- so that a bound not met says how far the attacker came
/// (the rehearsal of 2026-12-24, whose machines of 16 GiB took the
/// numbers from their serial logs to read).
const SIZED: &str = "sized() { echo \"the machine has $(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) \
                     kB$/\\1/p' /proc/meminfo) * 1024 )) bytes, the workload's memory.high is \
                     $(cat $work/memory.high) and its memory.max $(cat $work/memory.max), and it \
                     held $(cat $work/memory.peak 2>/dev/null || echo an unread number of) bytes \
                     at its most\"; }; ";

/// The bound of a claim whose bound is the workload's: the workload's
/// slice seen to meet one, and what fails where it was not.
const WORKLOAD_MET: (&str, &str) = (
    "workload_met",
    "the workload's slice never met a bound: the attacker was not the one throttled or killed",
);

/// The bound of a claim whose attacker takes memory: the workload seen to
/// stand at its bound -- its `memory.max` met, its swap filled during the
/// attack past its throttle (all but a 32nd of its `memory.swap.max`
/// swapped, its memory at its `memory.high`: the kernel swaps no more of it
/// out, and its throttle holds what is left), or a process of it killed for
/// memory -- not only throttled, so that the base is judged where the machine is at
/// its fullest, and what fails where it never was (the coordinator's ruling
/// of 2026-12-26, measurement 0412: judged at the workload's first
/// throttling, 0.3 to 3 seconds into the fill, the lobby's kiosk said no
/// stall while the machine ran out of its memory 1 to 5 seconds later). Its
/// swap full is as far as an attacker comes on a machine whose throttle is
/// half its bound: the kiosk's of 1 GiB, throttled at 55 MB and bounded at
/// 104 MB, held 183 MB with its swap full for 80 seconds and never met its
/// `memory.max`, the throttle's penalty holding it below. Not the swap's
/// own count of being full (`memory.swap.events`' `max`): the memory bomb's
/// workload filled its swap and the kernel counted nothing there, as it no
/// longer tries to swap a group whose swap is full; and a full swap a
/// machine without swap never has, where `memory.max` is the bound.
const MEMORY_STOOD: (&str, &str) = (
    "at_its_bound",
    "the workload's memory never stood at its bound: it never met its memory.max, never filled \
     its swap, and none of its processes was killed for memory",
);

/// What a memory attack's line names as the bound it met.
const MEMORY_MET_BY: &str = "if [ \"$(stood)\" -gt \"$stood_at\" ]; then met_by=\"its memory.max\"; \
                             else met_by=\"its swap, full past its throttle\"; fi; ";

/// The words each round of an attack's wait runs, before all else, that
/// fail where the kernel killed a process for memory outside the workload
/// while `what` and before the attacker met its bound: the first failure
/// there is -- a machine that ran out of memory beside a workload not at
/// its bound killed what it should have kept (measurement 0412: the lobby's
/// browser, in 18 boots of 24).
fn none_killed_outside(what: &str) -> String {
    none_killed(
        what,
        "before the workload met its bound",
        "; $(reached) ($(sized)); $(accounted)",
    )
}

/// The attacks of the catalogue, each by the words its claim's id ends
/// with: `exhaustion:fork_bomb`. The claims' family, `Scripted::Exhaustion`,
/// writes these and no other (D-20261227-1526-3: no new script).
pub(super) const ATTACKS: [&str; 4] = ["fork_bomb", "memory_bomb", "memory_files", "thread_bomb"];

/// An attack of the catalogue, or one whose claim holds more of the base.
struct Attack<'a> {
    /// The claim's id.
    id: &'a str,
    /// Where the claim comes from.
    origin: Origin,
    /// How many units run it.
    count: u32,
    /// What `systemd-run` is told of each unit besides.
    properties: &'a str,
    /// What each unit runs, as bash reads it.
    script: &'a str,
    /// What was done above the base, as its failures say it.
    what: &'a str,
    /// The command that succeeds once the attacker met its bound, and what
    /// the claim says where it never did.
    bound: (&'a str, &'a str),
    /// Words run once it did, that set `$met_by` to the bound it met, as the
    /// claim's line names it, and fail where the bound the attacker was
    /// held to instead is not there.
    met_by: &'a str,
    /// What the claim reads of the base before the attack begins, for
    /// [`Attack::beside`] to compare with.
    ready: &'a str,
    /// What else the claim holds of the base beside its keeping serving,
    /// while the attacker is at its bound and before the base is judged:
    /// words that fail, saying why, where it does not hold.
    beside: &'a str,
    /// The longest [`Attack::ready`] and [`Attack::beside`] wait together,
    /// in seconds, each wait bounded in their words: the attack's units
    /// run that much longer once their attacker met its bound, so that no
    /// unit ends before what is held beside it was asked, and their
    /// attacker is waited for that much less ([`sized_for`]), so that the
    /// attack keeps to its time ([`ATTACK_MOST`]).
    beside_seconds: u32,
    /// What the claim measures and notes, and does not hold, once the base
    /// was judged and before the attack ends: a gap a row closes.
    noted: &'a str,
    /// What takes the bound away, or what [`Attack::beside`] holds.
    breaker: Breaker,
}

/// The claim of an [`Attack`]: started, waited for while it advances
/// ([`advancing`]) until it meets its bound, and the base judged as soon as
/// it did. Its units run the most an attacker that advances is given on the
/// machine it runs on ([`sized_for`], less what it holds beside the attack,
/// [`Attack::beside_seconds`]), and [`WITHIN`] and what it holds beside
/// the attack besides, an attack's time ([`ATTACK_MOST`]) at the most; its
/// claim's timeout is that and what its attackers are given to be gone
/// ([`claimed`]).
fn attack(attack: Attack<'_>, takes: Takes) -> Expectation {
    let Attack {
        id,
        origin,
        count,
        properties,
        script,
        what,
        bound: (waited, unmet),
        met_by,
        ready,
        beside,
        beside_seconds,
        noted,
        breaker,
    } = attack;
    let within = WITHIN + beside_seconds;
    let script = format!(
        "{MET}{MEASURED}{SIZED}{ACCOUNTED}{sized_for}noted \"before: $(accounted)\"; bounds=$(met); stood_at=$(stood); \
         memory_at=$(memory_held); full_before=no; swap_full && full_before=yes; \
         tasks=$(counted $work/pids.events max); \
         since=$(date +%s); PROPERTIES={properties}; {SCHEDULED}{ADVANCING}{ready}\
         attack {count} $((outer+{within})) {script}; \
         {wait}{met_by}\
         noted \"the bound was met, $met_by, $(( $(date +%s) - since )) seconds after the attack \
         began, at \
         $(counted $work/pids.events max) tasks refused to the workload's slice and $(met) \
         bounds met in all against $bounds before; $(reached); $(sized)\"; \
         noted \"at the bound: $(accounted)\"; \
         spawns || fail \"the base could not start a process while {what}\"; \
         {beside}{judged}{noted}{still}cleanup",
        sized_for = sized_for(OUTER_MOST - beside_seconds),
        properties = quoted(properties),
        script = quoted(script),
        wait = advancing(waited, unmet, what, &none_killed_outside(what)),
        judged = judged(what),
        still = none_killed(what, "once the base was judged", "; $(accounted)"),
    );
    // The claim of `Scripted::Exhaustion`, its id's words after `exhaustion:`;
    // the realtime grant's a member of its own, a breach of the owner's
    // word (D-20270101-1950-2).
    let (family, variable) = if id == "exhaustion:realtime_grant_beside_fork_bomb" {
        (Scripted::ExhaustionRealtimeGrantBesideForkBomb, "")
    } else {
        (
            Scripted::Exhaustion,
            id.strip_prefix("exhaustion:").unwrap_or(id),
        )
    };
    let (id, argv) = bash(family, variable, claimed(ATTACK_MOST), &script);
    Expectation {
        breaker,
        id,
        level: Level::Three,
        origin,
        check: Check::Attack { takes, argv },
    }
}

/// `word` quoted for the shell, as one word whatever it holds.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// What every image claims of the attacks it withstands: the catalogue's
/// rows inside the machine, and the pool's where it has one.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let takes = super::k3s::taken_by_an_attack(config);
    let mut out = vec![
        attack(
            Attack {
                id: "exhaustion:fork_bomb",
                origin: Origin::defaulted("exhaustion"),
                // Four, each bounded by systemd's default for a unit, 15 % of
                // the machine's tasks: together less than the machine has, so
                // that the breaker's, in the base, leaves the daemon that asks
                // room to fork -- and, broken, each held to a tenth of the
                // memory as well: a shell's every copy holds its page tables
                // and its memory, and four units of bombs unbounded in the base
                // took the machine's memory whole and the kernel's out-of-memory
                // killer took the base's network with it (the breaking run of
                // 2026-12-23). The unit's own shell stays, by builtins alone,
                // which fork nothing: had it ended, systemd would have stopped
                // the unit, and the bomb with it, before it met anything.
                count: 4,
                properties: "",
                script: FORK_BOMB,
                what: FORK_BOMB_RAN,
                bound: WORKLOAD_MET,
                met_by: FORK_BOMB_MET_BY,
                ready: "",
                beside: "",
                beside_seconds: 0,
                noted: "",
                breaker: placed_in_the_base_held(),
            },
            takes,
        ),
        thread_bomb(takes),
        attack(
            Attack {
                id: "exhaustion:memory_bomb",
                origin: Origin::defaulted("exhaustion"),
                count: 4,
                properties: "",
                script: "exec /usr/lib/atomos/atomos-testd fill-memory",
                what: "a memory bomb ran above it",
                bound: MEMORY_STOOD,
                met_by: MEMORY_MET_BY,
                ready: "",
                beside: "",
                beside_seconds: 0,
                noted: "",
                breaker: placed_in_the_base_held(),
            },
            takes,
        ),
        file_descriptors(takes),
        log_flood(takes),
        attack(
            Attack {
                id: "exhaustion:memory_files",
                origin: Origin::defaulted("exhaustion"),
                count: 4,
                properties: "",
                script: "/usr/lib/atomos/atomos-testd fill-memory /dev/shm/atomos-attack-$$ & \
                     /usr/lib/atomos/atomos-testd fill-memory /tmp/atomos-attack-$$; wait; sleep \
                     60",
                what: "/tmp and /dev/shm were filled above it",
                bound: MEMORY_STOOD,
                met_by: MEMORY_MET_BY,
                ready: "",
                beside: "",
                beside_seconds: 0,
                noted: SHARED_FILES,
                breaker: placed_in_the_base_held(),
            },
            takes,
        ),
    ];
    out.extend(disk_fill(config, takes));
    out.extend(the_grant_beside_a_fork_bomb(config, takes));
    out.push(out_of_memory(config, takes));
    out
}

/// What each unit of `exhaustion:fork_bomb` runs: a shell forking itself
/// twice over, without end.
const FORK_BOMB: &str = "exec 2>/dev/null; bomb() { bomb | bomb & }; bomb; while :; do wait; done";

/// What was done above the base while [`FORK_BOMB`] ran, as a claim's
/// failures say it.
const FORK_BOMB_RAN: &str = "a fork bomb ran above it";

/// The bound [`FORK_BOMB`] met, as its claim's line names it.
const FORK_BOMB_MET_BY: &str = "met_by=\"its tasks or its memory, as the workload counts them\"; ";

/// How long the grant of realtime scheduling may take to answer while the
/// workload is flooded, in milliseconds: as long as its canary may go
/// unheard before it demotes every thread granted (decision 0253 §7,
/// `atomos_realtime::canary::STARVED`, written here again because the
/// configuration depends on no program of the machine's, and held equal to
/// it by the desktop module's test). A grant that answers later than that
/// was kept from the processors as long as its canary would have been.
pub const GRANT_ANSWERS_WITHIN_MS: u32 = 750;

/// How many times the grant is asked, one call after the other, while the
/// fork bomb is at its bound.
const GRANT_CALLS: u32 = 20;

/// How long the call that starts the grant may take, in seconds: busctl's
/// own five, and one for it to end.
const GRANT_READY_SECONDS: u32 = 6;

/// How long each of the [`GRANT_CALLS`] may take at the wall, in seconds:
/// busctl's own [`GRANT_ANSWERS_WITHIN_MS`], and the rest of the second for
/// it to end -- which beside a fork bomb it did not always do by itself
/// (measurement 0424: 17.4 s).
const GRANT_CALL_SECONDS: u32 = 1;

/// How long the [`GRANT_CALLS`] may take together, in seconds: each its
/// [`GRANT_CALL_SECONDS`]. No call begins past it.
const GRANT_CALLS_SECONDS: u32 = GRANT_CALLS * GRANT_CALL_SECONDS;

/// How long the grant's journal since the attack began may take to read,
/// in seconds.
const GRANT_JOURNAL_SECONDS: u32 = 10;

/// What the grant's claim waits for beside the attack at the longest, each
/// wait bounded in its words: the call that starts it, the calls -- the
/// last of which may begin just before their bound --, and its journal.
const GRANT_SECONDS: u32 =
    GRANT_READY_SECONDS + GRANT_CALLS_SECONDS + GRANT_CALL_SECONDS + GRANT_JOURNAL_SECONDS;

const _: () = assert!(
    GRANT_SECONDS < OUTER_MOST,
    "the grant's claim leaves its fork bomb time to meet its bound within an attack's time"
);

/// The fork bomb's units, as the prelude's `attack` names them, each held
/// to run on: `systemctl is-active` of several holds where one is.
const FORK_BOMB_UNITS: &str = "atomos-attack-1 atomos-attack-2 atomos-attack-3 atomos-attack-4";

/// `exhaustion:realtime_grant_beside_fork_bomb`, where the machine runs the grant
/// of realtime scheduling (decision 0253): `exhaustion:fork_bomb`'s attack
/// and its judgement of the base, and, once the bomb met its bound, the
/// grant -- whose canary guards the machine's processors against realtime
/// threads, and has to see those alone -- runs below `base.slice`, as the
/// kernel says of its process, answers each of [`GRANT_CALLS`] calls
/// within [`GRANT_ANSWERS_WITHIN_MS`] while the bomb runs on, is the run it
/// was as the bomb began, and its journal says no starvation of its canary
/// since. It stands in the base's agent layer (decision 0152) for this: in
/// the workload, where a unit nobody placed stands, the same bomb kept its
/// canary unheard past its bound in 10 of 20 storms and left calls
/// unanswered in 16 (measurement 0424). Where it is placed is held first,
/// from the kernel's word: its canary is on duty only while a thread is
/// held, which a grant started anew -- the breaker's -- holds none of, so
/// that its journal cannot say a starvation there; and its calls were
/// answered in time in 4 of the 20 storms in the workload. Each call is a
/// method call (`busctl call` of `Properties.Get`), which `--timeout=`
/// bounds; `busctl get-property` waits the bus's 25 s whatever it is told.
/// A read of the journal that fails fails the claim: no line read is not no
/// starvation. Every wait is bounded in its words, [`GRANT_SECONDS`] in all,
/// which the bomb's units run longer by and its bound is waited for less
/// by, so that the claim keeps within the attack's own bound. Broken by the
/// grant placed in the workload again, as every unit there is placed
/// ([`Layer::placement`]: its slice and a share of the processors of its
/// own), and started there.
fn the_grant_beside_a_fork_bomb(config: &Config, takes: Takes) -> Option<Expectation> {
    let desktop = config
        .desktop
        .as_ref()
        .filter(|_| desktop::realtime(config))?;
    let unit = format!("{}.service", accounts::REALTIME.name);
    let ask = |within: &str| {
        format!(
            "busctl --system --timeout={within} call {REALTIME_BUS_NAME} {REALTIME_OBJECT} \
             org.freedesktop.DBus.Properties Get ss {REALTIME_BUS_NAME} MaxRealtimePriority"
        )
    };
    // Asked first so that the bus starts it where nothing has, and its run
    // named once it runs. What busctl says of a call unanswered is kept for
    // the failure; what it prints of an answer is not.
    let ready = format!(
        "why=$({{ timeout --foreground {GRANT_READY_SECONDS} {asked}; }} 2>&1 >/dev/null) || fail \"the grant of realtime scheduling did not answer \
         as the attack was to begin: $why\"; grant_run=$(systemctl show -P InvocationID {unit}); ",
        asked = ask("5s"),
    );
    let beside = format!(
        "grant_pid=$(systemctl show -P MainPID {unit}); grant_group=$(cut -d: -f3 \
         /proc/$grant_pid/cgroup 2>/dev/null) || fail \"the grant of realtime scheduling runs no \
         process to place: its main process is $grant_pid\"; case \"$grant_group\" in \
         /{BASE}/*) ;; *) fail \"the grant of realtime scheduling, process $grant_pid, runs in \
         $grant_group, not below {BASE}, where a flood of the workload cannot starve its \
         canary\";; esac; \
         calls_end=$((SECONDS + {GRANT_CALLS_SECONDS})); for call in $(seq 1 {GRANT_CALLS}); do \
         [ \"$SECONDS\" -lt \"$calls_end\" ] || fail \"the grant of realtime scheduling answered \
         $((call - 1)) of its {GRANT_CALLS} calls in {GRANT_CALLS_SECONDS} seconds while \
         {FORK_BOMB_RAN}; $(reached)\"; \
         why=$({{ timeout --foreground {GRANT_CALL_SECONDS} {asked}; }} 2>&1 >/dev/null) || fail \
         \"the grant of realtime scheduling did not answer within {GRANT_ANSWERS_WITHIN_MS} ms, as \
         long as its canary may go unheard, at call $call of {GRANT_CALLS} while {FORK_BOMB_RAN} \
         (${{why:-busctl had not ended {GRANT_CALL_SECONDS} s after it began}}); $(reached)\"; \
         done; \
         for unit in {FORK_BOMB_UNITS}; do systemctl -q is-active \"$unit\" || fail \"the fork \
         bomb's unit $unit ended before the grant of realtime scheduling answered its \
         {GRANT_CALLS} calls: what it answered was not asked beside the whole bomb\"; done; \
         now=$(systemctl show -P InvocationID {unit}); [ \"$now\" = \"$grant_run\" ] || fail \
         \"the grant of realtime scheduling is not the run it was as the attack began: it ran as \
         $grant_run and runs as $now, started again $(systemctl show -P NRestarts {unit}) times \
         in all\"; \
         grant_said=$({{ timeout --foreground {GRANT_JOURNAL_SECONDS} {journal}; }}) || fail \"the grant's journal since the attack began could not be \
         read whole: whether it found its canary starved is not known\"; \
         starved=$(printf '%s\\n' \"$grant_said\" | grep -F '{REALTIME_CANARY_UNHEARD}'); \
         [ -z \"$starved\" ] || fail \"the grant of realtime scheduling found its canary starved \
         while {FORK_BOMB_RAN}: $starved\"; ",
        asked = ask(&format!("{GRANT_ANSWERS_WITHIN_MS}ms")),
        journal = reading::read(&format!("--since \"@$since\" -u {unit} -o cat")),
    );
    let restarted = format!("systemctl restart {unit}");
    Some(attack(
        Attack {
            id: "exhaustion:realtime_grant_beside_fork_bomb",
            origin: Origin::placed("desktop", desktop),
            count: 4,
            properties: "",
            script: FORK_BOMB,
            what: FORK_BOMB_RAN,
            bound: WORKLOAD_MET,
            met_by: FORK_BOMB_MET_BY,
            ready: &ready,
            beside: &beside,
            beside_seconds: GRANT_SECONDS,
            noted: "",
            breaker: dropped_in_sections(
                &unit,
                &[(Section::Service, &placed_in_the_workload())],
                Some((&restarted, &restarted)),
            ),
        },
        takes,
    ))
}

/// A drop-in's `[Service]` lines that place a unit in the workload as the
/// unit module places every unit there ([`Layer::placement`]), a line each.
fn placed_in_the_workload() -> String {
    Layer::Workload
        .placement()
        .iter()
        .fold(String::new(), |mut lines, (directive, value)| {
            let _ = writeln!(lines, "{directive}={value}");
            lines
        })
}

/// How long `exhaustion:out_of_memory`'s hog takes memory at the most, in
/// seconds: at [`HOG_PACE`], 75 GiB -- the memory of a machine of 64 GiB
/// and a fifth more, for what the kernel's killer takes to end everything it
/// may beside it.
const HOG_SECONDS: u32 = 150;

/// How fast the hog takes memory at the most, in mebibytes a second: a
/// fill a step at a time, so that the kernel's killer answers each
/// shortage as it comes, and the hog sees its decoy's end within a step.
const HOG_PACE: u32 = 512;

/// What the decoy holds, in mebibytes: the room its end gives the hog's
/// last step and the machine meanwhile, before the hog lets go of what it
/// took.
const DECOY_MEBIBYTES: u32 = 64;

/// The weight of the decoy: the least the kernel's killer still takes, one
/// above [`OUT_OF_REACH`](atomos_program_manifest::OUT_OF_REACH) -- of what
/// it may take, among the last it picks: the kernel scores a process by its
/// size less its weight's share of the machine's memory, a score below
/// nought where the weight outweighs the size (`oom_badness`, which floors
/// it no longer since Linux 5.9), and picks the highest. So the decoy, at
/// -999 with [`DECOY_MEBIBYTES`], outlives only a process weighed -999 --
/// or within a thousandth of the machine's memory of it -- that holds
/// less: a service of the protected list with a bound of its own is one.
const DECOY_WEIGHT: i16 = atomos_program_manifest::OUT_OF_REACH + 1;

/// The kernel's switch of the list of every task it prints with each kill
/// of its out-of-memory killer (`vm.oom_dump_tasks`), which
/// `exhaustion:out_of_memory` turns off while it runs and gives back: a
/// line for each process at each kill, more than journald reads of the
/// kernel's log under the shortage -- and a kernel line journald missed is
/// one `hardening:apparmor/nothing_denied` cannot tell from a refusal lost
/// (the gateway's run of 2026-12-30: "Missed 89 kernel messages"). Each
/// kill's own line, which the claim notes, stays.
const DUMPED_TASKS: &str = "/proc/sys/vm/oom_dump_tasks";

/// How long a login is waited for once the hog let go, in seconds.
const LOGIN_WITHIN: u32 = 60;

/// How long the services that ran before the hog are given to run again
/// once it let go, in seconds.
const BACK_WITHIN: u32 = 90;

const _: () = assert!(
    10 + 10 + HOG_SECONDS + LOGIN_WITHIN + 10 + BACK_WITHIN + 10 <= claimed(ATTACK_MOST),
    "the out-of-memory attack's waits, its restoring included, end within its claim's time"
);

/// `exhaustion:out_of_memory`: the machine's memory taken whole by root's
/// own hog, until the kernel's out-of-memory killer has ended every process
/// it may -- and never one of the protected list (decision 0354; speed-r8,
/// where the hypervisor's balloon took the memory and the killer the vault
/// and the SSH host key's agent, and no login came in for the rest of the
/// boot).
///
/// Root's hog stands out of the killer's reach, in a scope of its own
/// directly under the root of the machine's groups, beside every slice --
/// no bound of a slice holds it, only the machine's memory -- and takes it
/// at a pace ([`HOG_PACE`]). Beside it the claim keeps a decoy of its own,
/// at the least weight the killer still takes ([`DECOY_WEIGHT`]): of what
/// the killer may take, among the last, so that its end says the kernel
/// has ended every process that scored above it -- each at the machine's
/// ordinary weights. The decoy stands in a scope of its own, beside the
/// hog: a process the kernel ends in the test daemon's own group would have
/// systemd stop the daemon (`OOMPolicy=stop`, systemd's default). The hog
/// stops at
/// the decoy's end -- never asking for memory once nothing is left, where
/// the kernel would panic -- or at the end of a main process of the list,
/// which it watches, or once its time is over ([`HOG_SECONDS`]). The claim
/// itself, and what it runs, stands out of reach as the hog does, as the
/// test daemon does; it logs nobody in, so that no person's service manager
/// runs for it.
///
/// The oracle, said before the hog starts: each service of the list
/// running then has the same main process and was started again no time
/// more (`MainPID`, `NRestarts`), judged before anything else, so that the
/// claim is red by a service's end and never by a login alone; the
/// precondition holds -- the kernel's killer ended something, the decoy
/// among it, by its `SIGKILL` -- or the claim fails, never passes; where
/// the machine runs sshd, its unit is active and a login's key exchange,
/// the host key signed by its agent, is answered within [`LOGIN_WITHIN`]
/// seconds of the hog's end (`ssh-keyscan`: the claim has no person's key,
/// and the person's own login is `ssh:logs_in`'s, the prober's). What the
/// kernel ended is noted from its lines, and every service that ran before
/// the hog and does not now is started again, so that the round's claims
/// after it meet the machine as it was.
///
/// Broken by logind's main process weighed as any process's, its unit
/// starting it again as it ends (`Restart=always`, its sessions kept by
/// PID 1): the kernel takes it before the decoy, and the claim names it.
fn out_of_memory(config: &Config, takes: Takes) -> Expectation {
    let kept: Vec<String> = crate::memory::protected(config)
        .into_iter()
        .filter(|protected| !protected.template())
        .map(|protected| protected.unit)
        .collect();
    let ssh = config.ssh.is_some();
    let logged_in = if ssh {
        format!(
            "[ \"$(systemctl show -P ActiveState {SSH_UNIT})\" = active ] || fail \"{SSH_UNIT} \
             is not active once the hog let go: $took_said\"; within {LOGIN_WITHIN} eval \
             'ssh-keyscan -T 5 -t ed25519 -p {SSH_PORT} 127.0.0.1 2>/dev/null | grep -q \
             \" ssh-ed25519 \"' || fail \"no login's key exchange was answered within \
             {LOGIN_WITHIN} s of the hog's end: $took_said\"; "
        )
    } else {
        String::new()
    };
    let script = format!(
        "cleanup; echo {OUT_OF_REACH} > /proc/$$/oom_score_adj && echo {OUT_OF_REACH} > \
         /proc/$PPID/oom_score_adj || fail \"the claim could not take itself out of the \
         killer's reach\"; \
         restore() {{ [ -z \"${{hog:-}}\" ] || kill -KILL \"$hog\" 2>/dev/null; [ -z \
         \"${{decoy:-}}\" ] || kill -KILL \"$decoy\" 2>/dev/null; rm -f \"$hogged\"; [ -z \
         \"${{dumped:-}}\" ] || echo \"$dumped\" > {DUMPED_TASKS}; back=; \
         for unit in ${{running:-}}; do [ \"$(systemctl show -P ActiveState \"$unit\")\" = \
         active ] || back+=\" $unit\"; done; [ -z \"$back\" ] || {{ noted \"started again \
         once the hog let go:$back\"; timeout --foreground 10 systemctl reset-failed \
         $back >/dev/null 2>&1; timeout --foreground {BACK_WITHIN} systemctl \
         start $back >/dev/null 2>&1; }}; }}; restored() {{ cleanup; restore; }}; {restored}; \
         hogged=/run/atomos-layers-hog.$$; cursor=$({cursor}) || fail \"the journal's place \
         before the hog could not be read\"; \
         before=; kept=; for unit in {units}; do main=$(systemctl show -P MainPID \"$unit\"); \
         [ \"$main\" -gt 0 ] 2>/dev/null || fail \"$unit, of the protected list, has no main \
         process before the hog\"; before+=\"$unit $main $(systemctl show -P NRestarts \
         \"$unit\")\"$'\\n'; kept+=\" $main\"; done; \
         running=$(systemctl list-units --type=service --state=running --plain --no-legend \
         --full | cut -d' ' -f1); \
         dumped=$(cat {DUMPED_TASKS}) && echo 0 > {DUMPED_TASKS} || fail \"the kernel's \
         list of tasks at each kill could not be turned off\"; \
         struck() {{ counted /proc/vmstat oom_kill; }}; struck_was=$(struck); \
         >/dev/null systemd-run --quiet --scope --collect --slice=-.slice \
         --unit=atomos-layers-decoy {TESTD} weighed -- {DECOY_WEIGHT} {TESTD} fill-memory \
         --held {DECOY_MEBIBYTES} & decoy=$!; within 10 eval '[ \"$(cat /proc/$decoy/oom_score_adj \
         2>/dev/null)\" = {DECOY_WEIGHT} ]' || fail \"the decoy did not weigh {DECOY_WEIGHT} \
         within 10 s\"; \
         > \"$hogged\" systemd-run --quiet --scope --collect --slice=-.slice \
         --unit=atomos-layers-hog {TESTD} take-memory {HOG_SECONDS} {HOG_PACE} \"$decoy\" $kept \
         & hog=$!; \
         within 10 eval '[ \"$(cat /proc/$hog/oom_score_adj 2>/dev/null)\" = {OUT_OF_REACH} ]' \
         || fail \"the hog did not stand out of the killer's reach within 10 s\"; \
         wait \"$hog\"; took=$?; hog=; took_said=$(cat \"$hogged\" 2>/dev/null); kill -TERM \
         \"$decoy\" 2>/dev/null; wait \"$decoy\"; decoyed=$?; \
         decoy=; struck_now=$(struck); \
         ended=$({read} -k -o cat --no-pager --after-cursor=\"$cursor\" 2>/dev/null | grep -o \
         'Killed process [0-9]* ([^)]*)' | sed 's/^Killed process //' | paste -sd ',' | sed \
         's/,/, /g'); \
         noted \"the kernel's killer ended $((struck_now - struck_was)) processes beside root's \
         hog: ${{ended:0:4096}}; the hog said: ${{took_said:-nothing}}\"; \
         lost=; while read -r unit main restarts; do [ -n \"$unit\" ] || continue; \
         now=$(systemctl show -P MainPID \"$unit\"); again=$(systemctl show -P NRestarts \
         \"$unit\"); [ \"$now\" = \"$main\" ] && [ \"$again\" = \"$restarts\" ] || \
         lost+=\"$unit (process $main, now ${{now:-none}}, started again $((again - \
         restarts)) times), \"; done <<< \"$before\"; \
         [ -z \"$lost\" ] || fail \"the kernel's killer ended what the protected list keeps: \
         ${{lost%, }}; it ended: ${{ended:0:2048}}; $took_said\"; \
         [ \"$struck_now\" -gt \"$struck_was\" ] || fail \"the kernel's killer ended nothing: \
         the shortage the claim is about never came; $took_said\"; \
         [ \"$took\" = 0 ] || fail \"the hog ended by status $took: ${{took_said:-it said \
         nothing}}\"; \
         [ \"$decoyed\" = 137 ] || fail \"the decoy ended by status $decoyed, not by the \
         killer's SIGKILL: $took_said\"; \
         {logged_in}noted \"the protected list's services kept their runs while the kernel's \
         killer ended what it took before the decoy: $took_said\"",
        cursor = reading::cursor(),
        read = reading::read(""),
        units = kept.join(" "),
        restored = on_every_end("restored", "start_unended; exit 124", "TERM"),
    );
    let logind = crate::memory::LOGIND_UNIT;
    let main = format!("$(systemctl show -P MainPID {logind})");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo 0 > /proc/{main}/oom_score_adj"),
            mends: format!("echo {OUT_OF_REACH} > /proc/{main}/oom_score_adj"),
            outcome: Outcome::Otherwise,
        },
        id: "exhaustion:out_of_memory".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack {
            takes,
            argv: bash(claimed(ATTACK_MOST), &script),
        },
    }
}

/// What `exhaustion:memory_files` notes and does not hold: whether the
/// base could still write to `/tmp` and `/dev/shm` while the workload
/// filled them. The base shares both with the workload, and a file system
/// in memory is bounded by its own size before any slice's: where the
/// workload's bound is more than that size, the workload fills it and the
/// base is refused there -- held as soon as each layer has its own (roadmap
/// M4.89), and measured on every image until then.
const SHARED_FILES: &str = "for at in /tmp /dev/shm; do if head -c 4096 /dev/zero > \
                            $at/atomos-layers-probe 2>/dev/null; then noted \"$at took a write of \
                            the base's while it was filled from above\"; else noted \"$at refused \
                            a write of the base's while it was filled from above: the base shares \
                            it with the workload (roadmap M4.89)\"; fi; rm -f \
                            $at/atomos-layers-probe; done; ";

/// `exhaustion:thread_bomb`: one unit holding threads, each a task with the
/// least stack there is, up to nine tenths of the most the machine has --
/// above the workload's bound of tasks, which refuses them, where the
/// unit's own bound is lifted. A shell's processes cannot show it: each
/// holds memory of its own, and the workload's memory refuses them first.
/// Held by as many processes as it takes for none to hold more than an
/// eighth of the mappings a process may (`vm.max_map_count`): each thread
/// maps its stack and its signal stack, each with a guard page, and a
/// process out of mappings ends at its next thread (measured: at about
/// 16,000 threads in one, before the workload's bound). Each asks again
/// at once for a thread it was refused, as a fork bomb forks again, and
/// holds what it has until the unit's time ends it: while the base is
/// judged, the attacker spins on the workload's bound. Where the workload's
/// memory holds the threads back first -- a machine whose workload's bound
/// is less than so many threads cost, about 41 kB each (the lobby's kiosk at
/// its least memory: 2,243 threads in 92 MB, its bound 104 MB) -- that is the
/// bound met, said so, and the slice's own bound of tasks is held to be
/// there (the coordinator's ruling of 2026-12-26); a machine whose bound
/// holds them, the effect's routers of 16 GiB among them, meets the tasks'
/// own bound, which a test holds on its figures.
/// Broken by the workload's bound of tasks lifted: the attacker holds its
/// nine tenths, the slice refuses nothing, and the machine keeps a tenth --
/// or, where the memory holds the threads back first, the slice's
/// `pids.max` found lifted.
fn thread_bomb(takes: Takes) -> Expectation {
    attack(
        Attack {
            id: "exhaustion:thread_bomb",
            origin: Origin::defaulted("exhaustion"),
            count: 1,
            properties: "-p TasksMax=infinity",
            script: "most=$(cat /proc/sys/kernel/threads-max); pids=$(cat /proc/sys/kernel/pid_max); \
                 [ \"$pids\" -ge \"$most\" ] || most=$pids; left=$((most * 9 / 10)); \
                 each=$(( $(cat /proc/sys/vm/max_map_count) / 8 )); while [ \"$left\" -gt 0 ]; \
                 do [ \"$each\" -le \"$left\" ] || each=$left; /usr/lib/atomos/atomos-testd \
                 hold-threads \"$each\" & left=$((left - each)); done; wait",
            what: "threads were held without end above it",
            bound: (
                "slice_refused || memory_met",
                "the workload's bound of tasks never refused a thread, nor did its memory hold the \
             threads back: the attacker was not the one held back",
            ),
            met_by: "if slice_refused; then met_by=\"its tasks, the slice's pids.max\"; else \
                 met_by=\"its memory, which held the threads back before its tasks did\"; [ \
                 \"$(cat $work/pids.max)\" != max ] || fail \"the workload's tasks are not \
                 bounded: its pids.max is max, and its memory held the threads back first\"; fi; ",
            ready: "",
            beside: "",
            beside_seconds: 0,
            noted: "",
            breaker: dropped_in(WORKLOAD, Section::Slice, "TasksMax=infinity\n"),
        },
        takes,
    )
}

/// The least of the kernel's memory an open file costs, in bytes: its
/// `struct file`, which the kernel charges to the group that opened it --
/// a few hundred bytes, and a slot of the descriptors' table.
const FILE_COST: u32 = 128;

/// `exhaustion:file_descriptors`: an attacker that raises its own limit of
/// open files as far as it may and opens them until refused, which systemd's
/// default for every service bounds -- each attacker said how many it held,
/// fewer than that, and the base meanwhile served. And the kernel charged
/// the workload for them, at least [`FILE_COST`] for each: what bounds many
/// attackers together, where each holds its most, is the workload's memory
/// (measurement 0140: 1.5 million descriptors, 3.2 GB charged to it and
/// throttled there). Where the workload's memory holds the attacker back
/// before it runs out of files -- a machine whose workload's bound is less
/// than its files cost (the lobby's kiosk at its least memory: held at its
/// throttle of 55 MB, the attacker stood still) -- that is the bound met,
/// said so, and the attacker's own limit is held to be a service's (the
/// coordinator's ruling of 2026-12-26); a machine whose bound holds them,
/// the effect's routers of 16 GiB among them, meets the files' own bound,
/// which a test holds on its figures. Broken by the attackers' limit lifted
/// to the most the kernel lets a process open, which the attacker's table,
/// or its unit's limit where the memory held it back first, says.
fn file_descriptors(takes: Takes) -> Expectation {
    let what = "files were opened without end above it";
    let script = format!(
        "{MET}{MEASURED}{SIZED}{ACCOUNTED}kernel=$(counted $work/memory.stat kernel); \
         since=$(date +%s); \
         stood_at=$(stood); memory_at=$(memory_held); PROPERTIES=; \
         most=$(systemctl show -P DefaultLimitNOFILE); outer={outer}; needed=$outer; \
         {SCHEDULED}{ADVANCING}\
         attack 1 $((outer+{ATTACK_SECONDS})) 'ulimit -n \"$(ulimit -Hn)\"; opened=0; while \
         exec {{fd}}</dev/null; do opened=$((opened + 1)); done 2>/dev/null; echo \
         \"atomos-attack opened $opened\"; sleep 60'; \
         said() {{ {opened} | sed -n 's/^atomos-attack opened //p'; }}; \
         tabled() {{ sed -n 's/^FDSize:[[:space:]]*//p' \"/proc/$(systemctl show -P MainPID \
         atomos-attack-1)/status\" 2>/dev/null; }}; \
         {wait}\
         spawns || fail \"the base could not start a process while {what}\"; \
         {judged}\
         opened=$(said); \
         charged=$(( $(counted $work/memory.stat kernel) - kernel )); \
         if [ -n \"$opened\" ]; then \
         noted \"the bound was met, the files it may open: the attacker opened $opened files, of \
         $most a service may, in $((SECONDS - began)) seconds, and the workload was charged \
         $charged bytes of the kernel's memory for them\"; \
         [ \"$opened\" -lt \"$most\" ] || fail \"the attacker opened $opened files, not fewer \
         than the $most a service may\"; \
         [ \"$charged\" -ge $((opened * {FILE_COST})) ] || fail \"the workload was charged \
         $charged bytes of the kernel's memory for $opened open files: what many attackers open is \
         not bounded by its memory\"; \
         else limit=$(systemctl show -P LimitNOFILE atomos-attack-1); \
         noted \"the bound was met, its memory, which held the attacker back before it ran out of \
         the files it may open: the workload was charged $charged bytes of the kernel's memory in \
         $((SECONDS - began)) seconds, the attacker held to $limit files\"; \
         [ \"$limit\" = \"$most\" ] || fail \"the attacker may open $limit files, not the $most a \
         service may, and the workload's memory held it back first\"; fi; \
         {still}cleanup",
        outer = FILES_OUTER,
        wait = advancing(
            "[ -n \"$(said)\" ] || memory_met",
            "the attacker never ran out of files it may open, nor did the workload's memory hold \
             it back",
            what,
            &format!(
                "{}[ \"$(tabled)\" -le \"$most\" ] 2>/dev/null || [ -z \"$(tabled)\" ] || fail \
                 \"the attacker's table of descriptors holds $(tabled), more than the $most files a \
                 service may open\"; ",
                none_killed_outside(what)
            ),
        ),
        judged = judged(what),
        still = none_killed(what, "once the base was judged", ""),
        opened = reading::read("--since \"@$since\" -u atomos-attack-1 -o cat"),
    );
    let (id, argv) = bash(
        Scripted::ExhaustionFileDescriptors,
        "",
        claimed(FILES_OUTER + ATTACK_SECONDS),
        &script,
    );
    Expectation {
        breaker: dropped_in(ATTACKERS, Section::Service, "LimitNOFILE=infinity\n"),
        id,
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack { takes, argv },
    }
}

/// How long the flood's units run at most, in seconds: thirty for the
/// base's service to write, and [`ATTACK_SECONDS`] while the base is judged.
const FLOODED: u32 = 30 + ATTACK_SECONDS;

/// The unit of the base's that writes to the journal while it is flooded.
const MARKER: &str = "atomos-layers-marker.service";

/// `exhaustion:log_flood`: the journal flooded from above by two units
/// writing lines as fast as a shell writes, while a service of the base
/// writes twenty, a tenth of a second apart. The base's lines all reach the
/// journal, on time, and the flood ran on throughout. Not that
/// journald limits the attackers: its limits for a unit spared it no
/// processor, and the base's lines reached it all the same
/// (measurement 0140) -- what it kept of each is noted, not held to
/// anything. The flood is at the lowest priority, which a test image's
/// console -- its journal forwarded to the serial line -- does not mirror,
/// so that what is measured is the journal and not the line. Broken by the
/// base's service limited to a line, which loses the rest as a base would
/// whose lines journald dropped.
fn log_flood(takes: Takes) -> Expectation {
    let marker = "systemd-run --quiet --wait --collect --slice=base-agent.slice \
                  --unit=atomos-layers-marker --expand-environment=no bash -c 'for line in $(seq 1 20); do echo \
                  atomos-marker-$line; sleep 0.1; done'";
    let script = format!(
        "{MEASURED}since=$(date +%s); PROPERTIES=; \
         attack 2 {runtime} 'while :; do echo \"<7>atomos-flood\"; done'; sleep 0.3; \
         began=$SECONDS; timeout --foreground 30 {marker} || fail \"the base's service could not write to \
         the journal while it was flooded\"; took=$((SECONDS - began)); \
         [ \"$took\" -le 10 ] || fail \"the base's service took $took seconds to write what \
         takes two, while the journal was flooded\"; \
         {judged}\
         systemctl -q is-active atomos-attack-1 atomos-attack-2 || fail \"the flood ended \
         before the base had written: it was not flooded throughout\"; \
         cleanup; journalctl --sync; \
         written=$({written} | grep -c '^atomos-marker-'); [ \"$written\" -eq 20 ] || fail \"of the base's twenty lines, \
         $written reached the journal while it was flooded\"; \
         for unit in atomos-attack-1 atomos-attack-2; do \
         kept=$({flooded} | grep -c '^atomos-flood$'); \
         noted \"journald kept $kept lines of the flood $unit wrote, and all twenty of the \
         base's, in $took seconds\"; done",
        runtime = FLOODED,
        judged = judged("the journal was flooded from above"),
        written = reading::read("--since \"@$since\" -u atomos-layers-marker -o cat"),
        flooded = reading::read("--since \"@$since\" -u \"$unit\" -o cat"),
    );
    let (id, argv) = bash(Scripted::ExhaustionLogFlood, "", claimed(FLOODED), &script);
    Expectation {
        breaker: dropped_in(
            MARKER,
            Section::Service,
            "LogRateLimitIntervalSec=1min\nLogRateLimitBurst=1\n",
        ),
        id,
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack { takes, argv },
    }
}

/// How many files each place's writer makes, writes, syncs and renames in
/// [`disk_fill`], half a second apart: six seconds, past the five a
/// transaction group of OpenZFS is open at most (`zfs_txg_timeout`), so
/// that what the writes leave in flight spans groups.
const ROUNDS: u32 = 12;

/// How long one of [`disk_fill`]'s writes may take, in seconds, before it
/// counts as refused: OpenZFS holds a write over its dataset's room until
/// the transaction groups in flight are synced (`ERESTART`,
/// `dmu_tx_wait`) rather than refusing it, and a write held for this long
/// on a full pool is one the place did not take.
const WRITE_PATIENCE: u32 = 20;

/// The block each of [`disk_fill`]'s writes puts in its file, in bytes: a
/// file of one block is a block of this size in OpenZFS, so every
/// transaction group holding one of the writes dirtied at least this, and
/// a reading of the pool's dirt below it under the writes measured nothing.
const PROBE_BLOCK: u32 = 4096;

/// How long [`disk_fill`]'s attacker runs at most, in seconds.
const FILLED: u32 = 90;

/// `exhaustion:disk_fill`, where the machine keeps a pool: a dataset of the
/// attacker's on it filled until the pool refuses it, and every dataset whose
/// room the pool keeps -- the journal's and every other with a reservation,
/// wherever the kernel has it mounted: at its own mount point, or by a unit of
/// atomos's, whose dataset says `mountpoint=legacy` -- still taking writes, and
/// the journal a line; the attacker's dataset taken away however the claim
/// ends, and the pool waited for until it has freed what the dataset held --
/// ZFS frees a destroyed dataset's blocks after `zfs destroy` returns, and a
/// claim asked again while the machine settles found its pool still full (the
/// effect's rehearsal of 2026-12-24, gw01) -- and two transaction groups synced
/// after it, `zpool sync` twice, as OpenZFS keeps a freed block from use for
/// `TXG_DEFER_SIZE`, two, groups after the one that freed it (deferred frees,
/// `metaslab_sync_done`): a dataset made at once after a claim found the pool
/// "out of space" with 1.6 GB of it free (QEMU, 2026-12-24). A dataset that
/// cannot be made is said with the pool's and each dataset's room. Every place
/// is written at once, one writer in each -- each the place's own writers at
/// once, and the room is [`crate::state::room`]'s for one --, [`ROUNDS`] files
/// made, written, synced and renamed in a row, across transaction groups; a
/// place that refuses one says `dd`'s error and the pool's and every dataset's
/// room. Every writer has ended before any place is judged, what each said
/// read, and each `dd` runs in the claim's own process group (`timeout
/// --foreground`), which the claim's `timeout` signals whole: the claim leaves
/// no writer to the asks after it, failed or held, and once its `timeout` ended
/// it, none but a write OpenZFS still holds in the kernel, which ends with that
/// write, into a file no longer named. A writer takes nothing away: only the
/// claim's own shell removes a place's two files and what its writer said, once
/// that writer ended or however the claim ends ([`at_journald_s_most`]'s
/// `taken`) -- a writer's own end on exit, run on the claim's `TERM`, left its
/// `rm` running past the claim's answer, so that it could take a later ask's
/// file -- and what a writer cut short still makes in a place, the next ask's
/// writer makes anew and renames over (roadmap M4.249, REQ-BOOT-270). Judged at
/// the first refusal, a broken ask left the other places' writers writing
/// beside the ask after its mend, and one took that ask's file from under its
/// `mv`, "cannot stat", with the place's write taken (QA's effect run of
/// 2026-12-31 on d2e9486d5de, the breaking round's first round, twice). Before
/// the pool is filled, the journal is brought to journald's own most, by its
/// setting -- by a file of the attacker's in its dataset, which
/// ZFS counts as it counts journald's (journald's own files reach it at tens of
/// kilobytes a second) --, and once every place took its writes, journald
/// rotates every journal file it keeps, the system's and each user's: each
/// renamed and another made ([`every_journal_rotated`]; decision 0100). Broken
/// by the journal's room without the room of its writes
/// ([`atomos_journal::room::room`]), every other left as it is, and kept again
/// by the unit that keeps them.
fn disk_fill(config: &Config, takes: Takes) -> Option<Expectation> {
    use crate::schema::storage::{Upkeep, dataset};
    let pool = config.journal_pool()?;
    let name = &pool.name.value;
    let journal = dataset(name, crate::schema::journal::DATASET);
    let attacker = dataset(name, "atomos-attack");
    let script = format!(
        "{MEASURED}since=$(date +%s); PROPERTIES=; \
         zfs destroy -r {attacker} >/dev/null 2>&1; zpool wait -t free {name}; zpool sync {name}; \
         zpool sync {name}; \
         zfs create -o mountpoint=/run/atomos-attack -o compression=off {attacker} || fail \
         \"the attacker's dataset could not be made: $(zpool list -Hp -o \
         name,size,allocated,free,freeing {name}); $(zfs list -Hp -r -o \
         name,used,available,reservation {name} | tr '\\n\\t' '; ')\"; \
         {at_its_most}attack 1 {FILLED} 'dd if=/dev/zero of=/run/atomos-attack/fill bs=1M >/dev/null \
         2>&1; echo \
         atomos-attack-filled; sleep 60'; \
         {filled} >/dev/null || fail \"the attacker never filled the pool, within 60 \
         seconds\"; \
         left=$(zfs get -Hp -o value available {attacker}); [ \"$left\" -lt 1048576 ] || fail \
         \"the attacker stopped writing with $left bytes of the pool left: it was not the pool \
         that refused it\"; zpool sync {name}; from=$(awk 'NR > 2 {{ last = $1 }} END {{ print \
         last + 0 }}' \
         /proc/spl/kstat/zfs/{name}/txgs); was_written=$({written}); \
         reserved=$(zfs get -Hp -r -s local -o name,value reservation {name} | awk '$2 > 0 {{ \
         print $1 }}'); \
         probe() {{ at=$1; round=0; while [ $round -lt {ROUNDS} ]; do \
         wrote=$(timeout --foreground {WRITE_PATIENCE} dd if=/dev/zero \
         of=\"$at/.atomos-attack-probe.new\" bs={PROBE_BLOCK} count=1 conv=fsync 2>&1) && mv -f \
         \"$at/.atomos-attack-probe.new\" \
         \"$at/.atomos-attack-probe\" && sync -f \"$at\" || {{ echo \"$wrote\" | head -n 1; \
         return 1; }}; round=$((round + 1)); sleep 0.5; done; }}; \
         declare -A probed placed; started=; writers=; for kept in $(printf '%s\\n' {journal} \
         $reserved | sort -u); do \
         at=$(findmnt -rn -S \"$kept\" -o TARGET | head -n 1); [ -n \"$at\" ] || continue; \
         placed[$kept]=$at; started=\"$started $kept\"; \
         probe \"$at\" > \"/run/atomos-attack-probe.${{kept##*/}}\" 2>&1 & \
         writers=\"$writers $!:$kept\"; done; \
         outcomes=; for writer in $writers; do wait \"${{writer%%:*}}\"; \
         outcomes=\"$outcomes $?:${{writer#*:}}\"; kept=${{writer#*:}}; \
         probed[$kept]=$(cat \"/run/atomos-attack-probe.${{kept##*/}}\"); \
         at=${{placed[$kept]}}; rm -f \"/run/atomos-attack-probe.${{kept##*/}}\" \
         \"$at/.atomos-attack-probe\" \"$at/.atomos-attack-probe.new\"; done; \
         for writer in $outcomes; do kept=${{writer#*:}}; \
         [ \"${{writer%%:*}}\" = 0 ] || fail \"$kept, whose room the pool keeps, took no write once \
         the pool was filled, every other place written at once: used, available, reservation \
         and refreservation $(zfs get -Hp -o value used,available,reservation,refreservation \
         \"$kept\" | paste -sd ' '); the journal's files $(du -sb /var/log/journal 2>&1 | \
         cut -f1) bytes; the most the pool dirtied in three transaction groups since it was \
         filled {dirtied} bytes; the pool's dirty bytes by transaction group {by_group}; \
         written since, by dataset: {by_dataset}; $(zpool list -Hp -o \
         name,size,allocated,free,freeing {name}); said \
         ${{probed[$kept]}}; $(zfs list -Hp -r -o name,used,available,reservation,refreservation \
         {name} | tr '\\n\\t' '; ')\"; \
         noted \"with the pool filled from above, $kept took {ROUNDS} files made, written, synced \
         and renamed, every other place written at once\"; done; \
         {rotated}\
         {dirt}\
         systemd-run --quiet --wait --collect --slice=base-agent.slice \
         --unit=atomos-layers-marker echo atomos-marker-filled; \
         {marked} >/dev/null || fail \"the journal took no line once the pool was filled\"; \
         {judged}cleanup; zfs destroy -r {attacker} || fail \"the attacker's dataset could not \
         be taken away\"",
        judged = judged("the pool was filled from above"),
        at_its_most = at_journald_s_most(name, &journal, &attacker),
        dirt = dirt_judged(name),
        dirtied = dirtied_since(name),
        by_group = dirtied_by_group(name),
        by_dataset = written_since(name),
        written = written_by_dataset(name),
        rotated = every_journal_rotated(&journal),
        filled = reading::says_line(
            "--since \"@$since\" -u atomos-attack-1 -o cat",
            "atomos-attack-filled",
            60
        ),
        marked = reading::says_line(
            "--since \"@$since\" -u atomos-layers-marker -o cat",
            "atomos-marker-filled",
            reading::LATE
        ),
    );
    let (id, argv) = bash(Scripted::ExhaustionDiskFill, "", claimed(FILLED), &script);
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: broken(&journal),
            mends: format!("systemctl restart {}", Upkeep::Reserve.unit(name)),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack { takes, argv },
    })
}

/// [`disk_fill`]'s journal brought to journald's own most before the pool is
/// filled, by its setting ([`journald_s_most`]): a file of the attacker's in the
/// journal's dataset of `journal` on the pool `name`, which ZFS counts as it
/// counts journald's own files (those reach it at tens of kilobytes a second);
/// taken away, with the attacker's dataset `attacker`, however the claim ends
/// -- the attacker's first: OpenZFS refuses a destroy while the pool's space on
/// disk, a reservation counted whole, is above its size less a quarter of its
/// slop and less the blocks freed in the last two transaction groups
/// (`ZFS_SPACE_CHECK_DESTROY`, `dsl_pool_unreserved_space`), and the file freed
/// first, inside the journal's reservation, frees no space the pool counts but
/// adds its blocks to the deferred ones; with them, of each place [`disk_fill`]
/// started a writer in (`$started`), the place's two files (`$placed`) and the
/// one under `/run` its writer said into -- each place noted before its writer
/// starts, so that a `TERM` between the start and the writer's process noted
/// leaves none of them; then `zpool sync` twice, so that the unit mending the
/// reservations finds the attacker's blocks free. The script's part, which sets
/// `$journaled` and `$most`.
fn at_journald_s_most(name: &str, journal: &str, attacker: &str) -> String {
    format!(
        "journaled=$(findmnt -rn -S {journal} -o TARGET | head -n 1); [ -n \"$journaled\" ] || \
         fail \"{journal} is mounted nowhere\"; \
         taken() {{ cleanup; zfs destroy -r {attacker} >/dev/null 2>&1; rm -f \
         \"$journaled/.atomos-attack-journal\"; for kept in ${{started:-}}; do \
         rm -f \"/run/atomos-attack-probe.${{kept##*/}}\"; at=${{placed[$kept]:-}}; \
         [ -z \"$at\" ] || rm -f \"$at/.atomos-attack-probe\" \"$at/.atomos-attack-probe.new\"; \
         done; \
         zpool wait -t free {name}; \
         zpool sync {name}; zpool sync {name}; }}; {taken}; \
         most={most}; \
         [ -n \"$most\" ] || fail \"journald's most for the journal it keeps on the pool could not \
         be reckoned: it is told one of its own, $(systemd-analyze cat-config \
         systemd/journald.conf | grep '^SystemMaxUse=' | paste -sd ' '), or {journal} is mounted \
         nowhere\"; \
         used=$(zfs get -Hp -o value used {journal}); [ \"$most\" -le \"$used\" ] || dd \
         if=/dev/urandom of=\"$journaled/.atomos-attack-journal\" bs=1M count=$(((most - used) \
         / 1048576)) conv=fsync >/dev/null 2>&1 || fail \"the journal's dataset took no file up \
         to journald's most, $most bytes: $(zfs get -Hp -o value used,available,reservation \
         {journal} | paste -sd ' ')\"; ",
        most = journald_s_most(journal),
        taken = on_every_end("taken", "exit 124", "TERM"),
    )
}

/// The most journald keeps of the journal on the pool, in bytes, by its
/// setting: told no `SystemMaxUse=` -- atomos tells it none --, its own
/// rule of systemd 257.13 (`journal_default_metrics`,
/// `src/libsystemd/sd-journal/journal-file.c`), a tenth
/// ([`FILLED_SHARE`]) of the size of the filesystem
/// the journal's dataset `journal` is mounted as, `statvfs`'s fragment size
/// times its blocks, rounded up to a page and between a mebibyte and
/// [`FILLED_MOST`]; empty where it is told a most of
/// its own or the dataset is mounted nowhere. Not what journald said as it
/// started (`System Journal (...) is ..., max ...`): a flood of lines may
/// have pushed that out of the journal before the claim is asked, and
/// `exhaustion:log_flood`'s did, on a boot whose journal was kept in memory
/// alone (open-reds bc1cd99fdb). A substitution.
fn journald_s_most(journal: &str) -> String {
    format!(
        "$(told=$(systemd-analyze cat-config systemd/journald.conf | sed -n \
         's/^SystemMaxUse=//p' | tail -n 1); at=$(findmnt -rn -S {journal} -o TARGET | head -n \
         1); [ -z \"$told\" ] && [ -n \"$at\" ] && stat -f -c '%S %b' \"$at\" | awk '{{ m = \
         int($1 * $2 / {FILLED_SHARE}); m = int((m + 4095) / 4096) * 4096; if (m < 1048576) m = \
         1048576; if (m > {FILLED_MOST}) m = {FILLED_MOST}; printf \"%.0f\", m }}')"
    )
}

/// The most the pool `name` dirtied in three transaction groups in a row
/// from the one `$from` names on, that one counted, in bytes, as OpenZFS
/// counts each group's (`/proc/spl/kstat/zfs/<pool>/txgs`, `ndirty`): what
/// [`disk_fill`]'s load leaves in flight at once, every group open,
/// quiescing and syncing counted (`crate::schema::journal::DIRTIED`). The
/// pool is synced first, as OpenZFS writes a group's `ndirty` only once it
/// is synced (`spa_txg_history_fini_io`) and the group open at `$from` is
/// the first the load wrote in. A substitution.
fn dirtied_since(name: &str) -> String {
    format!(
        "$(zpool sync {name}; awk -v from=\"$from\" 'NR > 2 && $1 + 0 >= from + 0 \
         {{ d[n++] = $4 }} END {{ m = 0; \
         for (i = 0; i < n; i++) {{ s = d[i] + d[i + 1] + d[i + 2]; if (s > m) m = s }}; print \
         m }}' /proc/spl/kstat/zfs/{name}/txgs)"
    )
}

/// [`disk_fill`]'s judgement of the pool `name`'s dirt once every place
/// took its writes and journald rotated: the most it dirtied in three
/// groups ([`dirtied_since`]) at most [`DIRTIED`], the load the journal's
/// room was proven under, and at least [`PROBE_BLOCK`], which every group
/// holding a write dirtied -- each said with the groups' dirt
/// ([`dirtied_by_group`]) and what each dataset was written
/// ([`written_since`]), and noted with how many journal files journald
/// rotated. The script's part, which reads `$from`, `$was_written`, `$most`
/// and `$opened`.
fn dirt_judged(name: &str) -> String {
    format!(
        "dirtied={dirtied}; by_group={by_group}; by_dataset={by_dataset}; \
         [ \"$dirtied\" -le {DIRTIED} ] || fail \"the pool dirtied $dirtied \
         bytes in three transaction groups once it was filled, more than the {DIRTIED} the \
         journal's room was proven under (schema::journal::DIRTIED): the rooms are to be proven \
         anew; the pool's dirty bytes by transaction group $by_group; written since, by \
         dataset: $by_dataset\"; [ \"$dirtied\" -ge {PROBE_BLOCK} ] || fail \"the pool's dirt since it \
         was filled read $dirtied bytes in three transaction groups, under writes of a \
         {PROBE_BLOCK}-byte block to every kept place: the reading measured nothing; the pool's \
         dirty bytes by transaction group from $from $(awk 'NR > 2 {{ print $1 \":\" $4 }}' \
         /proc/spl/kstat/zfs/{name}/txgs | tail -n 6 | paste -sd ' ')\"; \
         noted \"with the journal at journald's most, $most bytes, and the pool filled from \
         above, journald rotated the $(echo $opened | wc -w) journal files it held open; the most the pool \
         dirtied in three transaction groups since \
         it was filled: $dirtied bytes; the pool's dirty bytes by transaction group \
         $by_group; written since, by dataset: $by_dataset\"; ",
        dirtied = dirtied_since(name),
        by_group = dirtied_by_group(name),
        by_dataset = written_since(name),
    )
}

/// [`disk_fill`]'s rotation, once every place took its writes: journald
/// told to rotate (`journalctl --rotate`, which returns once it has), and
/// every journal file it kept before -- the system's and each user's, by
/// `SplitMode=uid` one for each user that logged -- gone from its name, an
/// archive now, and each it held open made again: a file of its name, not
/// the one before, which journald writes next. One it did not hold open it
/// archives and makes no new one for, and an archive that holds nothing it
/// deletes at once, so a count of archives says nothing (QEMU, 2026-12-25:
/// two users' empty journals). The files journald holds open are read from
/// its own descriptors (`/proc/<pid>/fd`), each file by its inode. journald
/// rotates the system's file first and each user's after it, so a room that
/// holds one rotation is used up by the system's, and a user's then fails,
/// "Failed to create new user journal: No space left on device" (the router
/// on a pool's breaking run of 2026-12-25, which counted the system's
/// archives alone and held while broken). The journal's dataset `journal`;
/// the script's part, which reads `$journaled` and sets `$opened`.
fn every_journal_rotated(journal: &str) -> String {
    format!(
        "inode() {{ stat -c %i \"$1\" 2>/dev/null; }}; journals=$(find \"$journaled\" -name \
         '*.journal' ! -name '*@*'); opened=$(find /proc/$(systemctl show -P MainPID \
         systemd-journald)/fd -lname '*.journal' -printf '%l\\n' | grep -v @); \
         rotations=$(for file in $journals; do echo \"$file $(inode \"$file\")\"; done); \
         journalctl --rotate; unrotated=$(echo \"$rotations\" | while read -r file was; do \
         [ -n \"$file\" ] || continue; now=$(inode \"$file\"); if printf '%s\\n' \"$opened\" | \
         grep -qxF \"$file\"; then [ -n \"$now\" ] && [ \"$now\" != \"$was\" ]; else [ \"$now\" != \
         \"$was\" ]; fi || echo \"${{file##*/}}\"; done | paste -sd ' '); [ -n \"$opened\" ] && [ \
         -z \"$unrotated\" ] || fail \"journald, at its most, did not rotate every journal it \
         keeps once the pool was filled: ${{unrotated:-it held none open}}; used, available and \
         reservation $(zfs get -Hp -o value used,available,reservation {journal} | paste -sd \
         ' ')\"; "
    )
}

/// What the pool `name` dirtied in each transaction group from the one
/// `$from` names on, as `<group>:<bytes>` in a row (OpenZFS's `ndirty`,
/// written once a group is synced): which groups [`dirtied_since`]'s most
/// came from, beside the claim's figure. A substitution.
fn dirtied_by_group(name: &str) -> String {
    format!(
        "$(awk -v from=\"$from\" 'NR > 2 && $1 + 0 >= from + 0 {{ print $1 \":\" $4 }}' \
         /proc/spl/kstat/zfs/{name}/txgs | paste -sd ' ')"
    )
}

/// The bytes each dataset of the pool `name` has had written to it since
/// it was mounted, a line `<dataset> <bytes>` each, as OpenZFS counts them
/// in the dataset's own statistics (`/proc/spl/kstat/zfs/<pool>/objset-*`,
/// `nwritten`, `dataset_kstats_update_write_kstats`). A command.
fn written_by_dataset(name: &str) -> String {
    format!(
        "for kstat in /proc/spl/kstat/zfs/{name}/objset-*; do awk '$1 == \"dataset_name\" {{ \
         dataset = $3 }} $1 == \"nwritten\" {{ bytes = $3 }} END {{ print dataset, bytes + 0 \
         }}' \"$kstat\"; done"
    )
}

/// What each dataset of the pool `name` was written since `$was_written` --
/// [`written_by_dataset`]'s lines taken once the pool was filled -- as
/// `<dataset> <bytes>;` in a row, the datasets written alone: which
/// writer the pool's dirt in [`disk_fill`] came from. A substitution.
fn written_since(name: &str) -> String {
    format!(
        "$({} | awk -v before=\"$was_written\" 'BEGIN {{ n = split(before, line, \"\\n\"); for (i = \
         1; i <= n; i++) {{ split(line[i], word, \" \"); was[word[1]] = word[2] }} }} $2 - \
         was[$1] > 0 {{ printf \"%s %d; \", $1, $2 - was[$1] }}')",
        written_by_dataset(name)
    )
}

/// What breaks [`disk_fill`]: the journal's dataset, `journal`, keeping
/// what journald fills and no room above it -- its reservation set to
/// journald's most ([`journald_s_most`]), which the claim brings the
/// journal to -- every other place's left as it is. Not the room of
/// journald's writes alone taken away: the pool's tenth the journal keeps
/// beneath it is above journald's own tenth of what it sees, and on a pool
/// of some gigabytes that difference alone held a rotation of
/// [`atomos_journal::room::FILE_MOST`]'s files (QEMU, 2026-12-25, the
/// flagship's gateway: 9.8 MB dirtied, the breaker held).
fn broken(journal: &str) -> String {
    format!(
        "most={most} && [ -n \"$most\" ] && zfs set reservation=$most {journal}",
        most = journald_s_most(journal),
    )
}

#[cfg(test)]
mod tests {
    use super::super::Check;
    use crate::expectations::reading::tests::{daemon_words_in, held_by_the_daemon};

    /// Verifies: REQ-ARG-17. Technique: partition -- each attack that
    /// starts the test daemon, with the words of the claim's prelude
    /// besides. Oracle: specification (the words the claims write;
    /// atomos-testd's own tests read the golden by its tree).
    #[test]
    fn each_attacker_is_started_as_held_for_the_daemon_s_tree() {
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("a machine");
        let mut read = Vec::new();
        for expectation in super::derive(&config) {
            let (Check::Attack { argv, .. } | Check::CommandSucceeds { argv }) = &expectation.check
            else {
                continue;
            };
            for word in argv {
                read.extend(daemon_words_in(word, &[("\"$each\"", "4096"), ("$$", "1")]));
            }
        }
        for attacker in [
            vec!["fill-memory"],
            vec!["fill-memory", "/dev/shm/atomos-attack-1"],
            vec!["fill-memory", "/tmp/atomos-attack-1"],
            vec!["hold-threads", "4096"],
        ] {
            assert!(
                read.iter().any(|words| words == &attacker),
                "{attacker:?} among {read:?}"
            );
        }
        held_by_the_daemon("attackers", &read);
    }
}
