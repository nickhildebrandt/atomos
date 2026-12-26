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
//! its bound -- what each claim names: the base's services the same runs, a
//! process started in the base while the attack is at its worst, its stall
//! for memory and its pages read back within their budgets. The bound is
//! waited for while the attacker advances -- the workload holding more
//! memory or more tasks than it held at its most -- not for a time: an
//! attacker that stood still for as long as the base is given to answer
//! ([`STILL`]) without meeting its bound, or still advances after the time
//! the machine's memory takes at half the slowest rate an attacker was seen
//! to take it ([`outer`]), fails its claim, saying how far it came. Inside
//! the machine, the catalogue's first rows:
//!
//! | Claim | The attack | Its bound |
//! | --- | --- | --- |
//! | `exhaustion:fork_bomb` | a shell forking itself twice over, without end | the workload's `pids.max`, its units', or its memory |
//! | `exhaustion:thread_bomb` | threads held up to nine tenths of the machine's | the workload's `pids.max` |
//! | `exhaustion:memory_bomb` | memory that does not compress, taken as fast as the memory takes it | the workload's `memory.high`, then its `memory.max` |
//! | `exhaustion:file_descriptors` | files opened without end, as many as the process may | systemd's default `RLIMIT_NOFILE` for each process, and the workload's memory charged for them |
//! | `exhaustion:log_flood` | lines written to the journal without end, by two | none it is held to: journald reads each unit's stream in turn, and the base's lines arrive |
//! | `exhaustion:memory_files` | `/tmp` and `/dev/shm` filled | the workload's memory, which holds what it wrote there |
//! | `exhaustion:disk_fill` | the state pool filled through a dataset of the attacker's | the room the base's datasets keep (decision 0094) |
//!
//! Each is broken by taking its bound away: the attacker placed in the base,
//! where its slice is not the one that meets the bound -- or, where the
//! bound is the attacker's own unit's, the workload's tasks' or the pool's,
//! that bound lifted; the log flood, with no bound to lift, by the base's
//! lines lost.
//! Floods over the network and parser bombs are the catalogue's next rows
//! (roadmap M4.89).

use super::layers::{MEASURED, bash, judged};
use super::{
    Breaker, Check, Expectation, Level, Origin, Section, dropped_in, dropped_in_sections, reading,
};
use crate::accounts;
use crate::layers::{BASE, WORKLOAD};
use crate::schema::Config;
use crate::schema::desktop::{self, REALTIME_BUS_NAME, REALTIME_CANARY_UNHEARD, REALTIME_OBJECT};
use crate::schema::journal::DIRTIED;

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

/// How often the base is asked to start a process while an attacker has
/// not met its bound yet, in seconds: the base is judged serving all the
/// time the attack takes, not only once it was bounded.
const SPAWNED_EVERY: u32 = 5;

/// How long an attacker may stand still before it is said to have stopped
/// short of its bound, in seconds: what the workload holds -- its memory,
/// swapped or not, and its tasks -- not grown past the most it held since
/// the attack began. The span the base is given to start a process while
/// the attacker is at its worst (`spawns`, twenty seconds): an attacker
/// that takes nothing more for as long as the base may take to answer is no
/// longer attacking. A working one grows each fifth of a second: what it
/// is waited for is that it advances, not how long it has run (QA's effect
/// of 2026-12-25 on train A's pin, build24, the whole suite beside it: the
/// router's memory bomb held 7.9 GB of its throttle's 11.7 GB at thirty
/// seconds, its window then, and was still taking memory).
const STILL: u32 = 20;

/// The slowest an attacker that advances is held to take the machine's
/// memory, in mebibytes a second: half the slowest one was seen to take it --
/// 7.9 GB in thirty seconds, 263 MB a second, the router's memory bomb on a
/// pool in QA's effect of 2026-12-25, the whole suite beside it; of 161
/// runs of the memory bomb on machines of 16 GiB in the evidence of that
/// day, the slowest met its bound in 27 seconds, 432 MB a second.
const SLOWEST_FILL: u32 = 128;

/// The most memory a machine may have for an attack's time to hold, in
/// mebibytes, 64 GiB: what its time is sized for ([`outer_most`]), since a claim's
/// timeout is written when the image is built and the machine's memory is
/// read only when it runs. A machine with more says so and fails, rather
/// than being judged within less time than its memory takes.
const MOST_MEMORY: u32 = 64 << 10;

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

/// How long an attacker of the memory, or of the tasks, is given in all on
/// a machine of `memory` mebibytes, in seconds: [`STILL`] for its units to
/// start, and the time the machine's memory takes at [`SLOWEST_FILL`] -- the
/// outer bound of an attacker that still advances; a bound met sooner ends
/// the wait.
const fn outer(memory: u32) -> u32 {
    STILL + memory / SLOWEST_FILL
}

/// The most [`outer`] can be, on a machine of [`MOST_MEMORY`]: what an
/// attack's units and its claim are given besides [`WITHIN`].
const fn outer_most() -> u32 {
    outer(MOST_MEMORY)
}

/// The words with which a claim waits for its attacker to meet its bound:
/// `held` and `tasked`, the most the workload held of memory -- swapped or
/// not -- and of tasks since the attack began; `advanced`, whether it now
/// holds more of either, the time of it kept in `$moved`; and `reached`,
/// what it came to, for a claim that failed to say, and how the claim was
/// run meanwhile ([`SCHEDULED`]) -- said as well where its time ran out, by
/// its `TERM`.
const ADVANCING: &str = "holding() { echo $(( $(cat $work/memory.current) + $(cat \
                         $work/memory.swap.current 2>/dev/null || echo 0) )); }; \
                         advanced() { local now tasks; now=$(holding); tasks=$(cat \
                         $work/pids.current); [ \"$now\" -gt \"$held_most\" ] || [ \"$tasks\" -gt \
                         \"$tasked_most\" ] || return 1; [ \"$now\" -le \"$held_most\" ] || \
                         held_most=$now; [ \"$tasks\" -le \"$tasked_most\" ] || tasked_most=$tasks; \
                         moved=$SECONDS; }; \
                         reached() { echo \"the workload held $held_most bytes and $tasked_most \
                         tasks at its most, $((SECONDS - began)) seconds into the attack; \
                         $(scheduled)\"; }; \
                         held_most=$(holding); tasked_most=$(cat $work/pids.current); \
                         began=$SECONDS; moved=$SECONDS; queued_at=$(queued); \
                         unrun_at=$(unrun); stolen_at=$(stolen); \
                         trap 'noted \"the claim ran out of its time: $(reached)\"; exit 124' TERM; ";

/// The words that say how the claim itself was run while its attacker
/// worked, to tell a machine whose own scheduler kept the claim from
/// running from one whose host did not run the machine (pairwise v1 of
/// 2026-12-25 on build11: the fork bomb's claim did nothing for 170 seconds
/// while systemd went on working): `queued`, how long the claim's shell
/// was runnable and not run, in nanoseconds, the second field of its
/// `/proc/<pid>/schedstat` (proc(5)); `unrun`, how long some of its group's
/// tasks were, in microseconds, the `some` total of the group's
/// `cpu.pressure` (the kernel's PSI); and `stolen`, the time the machine's
/// processors were taken by its host, summed over them, in hundredths of a
/// second (`USER_HZ`), the `steal` column of `/proc/stat`'s `cpu` line.
/// Each says nothing as `0`, and `scheduled` says each since the attack
/// began, in milliseconds.
const SCHEDULED: &str = "queued() { local value; value=$(cut -d' ' -f2 /proc/$$/schedstat \
                         2>/dev/null); echo \"${value:-0}\"; }; \
                         unrun() { local value; value=$(sed -n \
                         's/^some .*total=\\([0-9]*\\)$/\\1/p' \"/sys/fs/cgroup$(cut -d: -f3 \
                         /proc/$$/cgroup)/cpu.pressure\" 2>/dev/null); echo \"${value:-0}\"; }; \
                         stolen() { local value; value=$(awk '$1 == \"cpu\" { print $9 }' \
                         /proc/stat 2>/dev/null); echo \"${value:-0}\"; }; \
                         scheduled() { echo \"the claim's shell was runnable and not run $(( \
                         ($(queued) - queued_at) / 1000000 )) ms of it, some of its group's tasks \
                         $(( ($(unrun) - unrun_at) / 1000 )) ms, and the host took $(( \
                         ($(stolen) - stolen_at) * 10 )) ms of the machine's processors\"; }; ";

/// The loop in which a claim waits for `waited` to succeed while its
/// attacker advances: it fails where the attacker stood still [`STILL`]
/// seconds, or still advanced after `$outer` seconds, saying `unmet` and
/// how far it came, and where `held_to` -- words run each round that fail
/// saying so where the attacker holds more than it may -- failed; and asks
/// the base to start a process every [`SPAWNED_EVERY`] seconds meanwhile,
/// saying `what` was done above it where it could not.
fn advancing(waited: &str, unmet: &str, what: &str, held_to: &str) -> String {
    format!(
        "next=$((SECONDS + {SPAWNED_EVERY})); \
         until {waited}; do advanced || [ $((SECONDS - moved)) -lt {STILL} ] || fail \"{unmet}: \
         the attacker stood still {STILL} seconds; $(reached) ($(sized))\"; [ $((SECONDS - \
         began)) -lt \"$outer\" ] || fail \"{unmet}: the attacker still advanced after $outer \
         seconds, the most an attacker is given that advances as slowly as the slowest seen; \
         $(reached) ($(sized))\"; {held_to}if [ \"$SECONDS\" -ge \"$next\" ]; then spawns || \
         fail \"the base could not start a process $(( $(date +%s) - since )) seconds into the \
         attack while {what}\"; next=$((SECONDS + {SPAWNED_EVERY})); fi; sleep 0.2; done; "
    )
}

/// What a claim says and does where the machine has more memory than its
/// time is sized for ([`MOST_MEMORY`]), and the `$outer` bound of its
/// attacker on the machine it runs on otherwise.
fn sized_for() -> String {
    format!(
        "mebibytes=$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) / 1024 )); \
         [ \"$mebibytes\" -le {MOST_MEMORY} ] || fail \"the machine has $mebibytes MiB, more than the \
         {MOST_MEMORY} MiB an attack's time is sized for\"; \
         outer=$(( {STILL} + mebibytes / {SLOWEST_FILL} )); "
    )
}

/// The breaker of a claim whose bound is the workload's: the attacker
/// placed in the base, and each of its units held to a tenth of the
/// machine's memory, none of it swapped -- what the workload meets is
/// nothing, and the machine lives through the breaker: unbounded in the
/// base, what the attackers wrote that does not compress, and a fork bomb's
/// every shell, took the machine's memory whole, and the kernel's
/// out-of-memory killer took the base's services and the test's daemon with
/// it (the breaking runs of 2026-12-21 and 2026-12-23).
fn placed_in_the_base_held() -> Breaker {
    dropped_in(
        ATTACKERS,
        Section::Service,
        "Slice=base-agent.slice\nMemoryMax=10%\nMemorySwapMax=0\n",
    )
}

/// What the workload's cgroups count of its bounds being met, summed: its
/// processes refused -- by the slice's `pids.max` or by a unit's in it, which
/// the kernel counts where the bound is met and nowhere above -- and its
/// memory throttled, stopped or killed; `workload_met`, whether they count
/// more than `$bounds` did; and `slice_refused`, whether the slice's own
/// bound of tasks refused more than `$tasks` said.
const MET: &str = "met() { echo $(( $(cat $(find $work -name pids.events) 2>/dev/null | awk \
                   '$1 == \"max\" { sum += $2 } END { print sum + 0 }') + $(counted \
                   $work/memory.events high) + $(counted $work/memory.events max) + \
                   $(counted $work/memory.events oom_kill) )); }; \
                   workload_met() { [ \"$(met)\" -gt \"$bounds\" ]; }; \
                   slice_refused() { [ \"$(counted $work/pids.events max)\" -gt \"$tasks\" \
                   ]; }; ";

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
    /// What the claim reads of the base before the attack begins, for
    /// [`Attack::beside`] to compare with.
    ready: &'a str,
    /// What else the claim holds of the base beside its keeping serving,
    /// while the attacker is at its bound and before the base is judged:
    /// words that fail, saying why, where it does not hold.
    beside: &'a str,
    /// The longest [`Attack::ready`] and [`Attack::beside`] wait together,
    /// in seconds, each wait bounded in their words: the attack's units
    /// run, and its claim is given, that much longer, so that no unit ends
    /// before what is held beside it was asked.
    beside_seconds: u32,
    /// What the claim measures and notes, and does not hold, once the base
    /// was judged and before the attack ends: a gap a row closes.
    noted: &'a str,
    /// What takes the bound away, or what [`Attack::beside`] holds.
    breaker: Breaker,
}

/// The claim of an [`Attack`]: started, waited for while it advances
/// ([`advancing`]) until it meets its bound, and the base judged as soon as
/// it did. Its units run, and its claim is given, the most an attacker that
/// advances is ([`outer`], on the machine it runs on; [`outer_most`] for its
/// timeout, written at build) and [`WITHIN`] besides, and what it holds
/// beside the attack ([`Attack::beside_seconds`]).
fn attack(attack: Attack<'_>) -> Expectation {
    let Attack {
        id,
        origin,
        count,
        properties,
        script,
        what,
        bound: (waited, unmet),
        ready,
        beside,
        beside_seconds,
        noted,
        breaker,
    } = attack;
    let within = WITHIN + beside_seconds;
    let script = format!(
        "{MET}{MEASURED}{SIZED}{sized_for}bounds=$(met); tasks=$(counted $work/pids.events max); \
         since=$(date +%s); PROPERTIES={properties}; {SCHEDULED}{ADVANCING}{ready}\
         attack {count} $((outer+{within})) {script}; \
         {wait}\
         noted \"the bound was met $(( $(date +%s) - since )) seconds after the attack began, at \
         $(counted $work/pids.events max) tasks refused to the workload's slice and $(met) \
         bounds met in all against $bounds before; $(reached); $(sized)\"; \
         spawns || fail \"the base could not start a process while {what}\"; \
         {beside}{judged}{noted}cleanup",
        sized_for = sized_for(),
        properties = quoted(properties),
        script = quoted(script),
        wait = advancing(waited, unmet, what, ""),
        judged = judged(what),
    );
    Expectation {
        breaker,
        id: id.to_owned(),
        level: Level::Three,
        origin,
        check: Check::Attack {
            argv: bash(outer_most() + within, &script),
        },
    }
}

/// `word` quoted for the shell, as one word whatever it holds.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// What every image claims of the attacks it withstands: the catalogue's
/// rows inside the machine, and the pool's where it has one.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = vec![
        attack(Attack {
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
            ready: "",
            beside: "",
            beside_seconds: 0,
            noted: "",
            breaker: placed_in_the_base_held(),
        }),
        thread_bomb(),
        attack(Attack {
            id: "exhaustion:memory_bomb",
            origin: Origin::defaulted("exhaustion"),
            count: 4,
            properties: "",
            script: "exec /usr/lib/atomos/atomos-testd fill-memory",
            what: "a memory bomb ran above it",
            bound: WORKLOAD_MET,
            ready: "",
            beside: "",
            beside_seconds: 0,
            noted: "",
            breaker: placed_in_the_base_held(),
        }),
        file_descriptors(),
        log_flood(),
        attack(Attack {
            id: "exhaustion:memory_files",
            origin: Origin::defaulted("exhaustion"),
            count: 4,
            properties: "",
            script: "/usr/lib/atomos/atomos-testd fill-memory /dev/shm/atomos-attack-$$ & \
                     /usr/lib/atomos/atomos-testd fill-memory /tmp/atomos-attack-$$; wait; sleep \
                     60",
            what: "/tmp and /dev/shm were filled above it",
            bound: WORKLOAD_MET,
            ready: "",
            beside: "",
            beside_seconds: 0,
            noted: SHARED_FILES,
            breaker: placed_in_the_base_held(),
        }),
    ];
    out.extend(disk_fill(config));
    out.extend(the_grant_beside_a_fork_bomb(config));
    out
}

/// What each unit of `exhaustion:fork_bomb` runs: a shell forking itself
/// twice over, without end.
const FORK_BOMB: &str = "exec 2>/dev/null; bomb() { bomb | bomb & }; bomb; while :; do wait; done";

/// What was done above the base while [`FORK_BOMB`] ran, as a claim's
/// failures say it.
const FORK_BOMB_RAN: &str = "a fork bomb ran above it";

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
/// which the bomb's units run longer by. Broken by the grant placed in the workload again and started
/// there.
fn the_grant_beside_a_fork_bomb(config: &Config) -> Option<Expectation> {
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
    Some(attack(Attack {
        id: "exhaustion:realtime_grant_beside_fork_bomb",
        origin: Origin::placed("desktop", desktop),
        count: 4,
        properties: "",
        script: FORK_BOMB,
        what: FORK_BOMB_RAN,
        bound: WORKLOAD_MET,
        ready: &ready,
        beside: &beside,
        beside_seconds: GRANT_SECONDS,
        noted: "",
        breaker: dropped_in_sections(
            &unit,
            &[(Section::Service, &format!("Slice={WORKLOAD}\n"))],
            Some((&restarted, &restarted)),
        ),
    }))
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
/// judged, the attacker spins on the workload's bound.
/// Broken by the workload's bound of tasks lifted: the attacker holds its
/// nine tenths, the slice refuses nothing, and the machine keeps a tenth.
fn thread_bomb() -> Expectation {
    attack(Attack {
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
            "slice_refused",
            "the workload's bound of tasks never refused a thread: the attacker was not the one \
             held back",
        ),
        ready: "",
        beside: "",
        beside_seconds: 0,
        noted: "",
        breaker: dropped_in(WORKLOAD, Section::Slice, "TasksMax=infinity\n"),
    })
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
/// throttled there). Broken by the attackers' limit lifted to the most the
/// kernel lets a process open.
fn file_descriptors() -> Expectation {
    let what = "files were opened without end above it";
    let script = format!(
        "{MEASURED}{SIZED}kernel=$(counted $work/memory.stat kernel); since=$(date +%s); \
         PROPERTIES=; most=$(systemctl show -P DefaultLimitNOFILE); outer={outer}; \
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
         noted \"the attacker opened $opened files, of $most a service may, in $((SECONDS - \
         began)) seconds, and the workload was charged $charged bytes of the kernel's memory for \
         them\"; \
         [ \"$opened\" -lt \"$most\" ] || fail \"the attacker opened $opened files, not fewer \
         than the $most a service may\"; \
         [ \"$charged\" -ge $((opened * {FILE_COST})) ] || fail \"the workload was charged \
         $charged bytes of the kernel's memory for $opened open files: what many attackers open is \
         not bounded by its memory\"; cleanup",
        outer = FILES_OUTER,
        wait = advancing(
            "[ -n \"$(said)\" ]",
            "the attacker never ran out of files it may open",
            what,
            "[ \"$(tabled)\" -le \"$most\" ] 2>/dev/null || [ -z \"$(tabled)\" ] || fail \"the \
             attacker's table of descriptors holds $(tabled), more than the $most files a service \
             may open\"; ",
        ),
        judged = judged(what),
        opened = reading::read("--since \"@$since\" -u atomos-attack-1 -o cat"),
    );
    Expectation {
        breaker: dropped_in(ATTACKERS, Section::Service, "LimitNOFILE=infinity\n"),
        id: "exhaustion:file_descriptors".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack {
            argv: bash(FILES_OUTER + WITHIN, &script),
        },
    }
}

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
fn log_flood() -> Expectation {
    let marker = "systemd-run --quiet --wait --collect --slice=base-agent.slice \
                  --unit=atomos-layers-marker --expand-environment=no bash -c 'for line in $(seq 1 20); do echo \
                  atomos-marker-$line; sleep 0.1; done'";
    let script = format!(
        "{MEASURED}since=$(date +%s); PROPERTIES=; \
         attack 2 {runtime} 'while :; do echo \"<7>atomos-flood\"; done'; sleep 0.3; \
         began=$SECONDS; timeout 30 {marker} || fail \"the base's service could not write to \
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
        runtime = 30 + ATTACK_SECONDS,
        judged = judged("the journal was flooded from above"),
        written = reading::read("--since \"@$since\" -u atomos-layers-marker -o cat"),
        flooded = reading::read("--since \"@$since\" -u \"$unit\" -o cat"),
    );
    Expectation {
        breaker: dropped_in(
            MARKER,
            Section::Service,
            "LogRateLimitIntervalSec=1min\nLogRateLimitBurst=1\n",
        ),
        id: "exhaustion:log_flood".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack {
            argv: bash(90, &script),
        },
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

/// `exhaustion:disk_fill`, where the machine keeps a pool: a dataset of the
/// attacker's on it filled until the pool refuses it, and every dataset
/// whose room the pool keeps -- the journal's and every other with a
/// reservation, wherever the kernel has it mounted: at its own mount point,
/// or by a unit of atomos's, whose dataset says `mountpoint=legacy` --
/// still taking writes, and the journal a line; the attacker's
/// dataset taken away however the claim ends, and the pool waited for
/// until it has freed what the dataset held -- ZFS frees a destroyed
/// dataset's blocks after `zfs destroy` returns, and a claim asked again
/// while the machine settles found its pool still full (the effect's
/// rehearsal of 2026-12-24, gw01) -- and two transaction groups synced
/// after it, `zpool sync` twice, as OpenZFS keeps a freed block from use
/// for `TXG_DEFER_SIZE`, two, groups after the one that freed it (deferred
/// frees, `metaslab_sync_done`): a dataset made at once after a claim found the pool
/// "out of space" with 1.6 GB of it free (QEMU, 2026-12-24). A dataset that
/// cannot be made is said
/// with the pool's and each dataset's room. Every place is written at once,
/// one writer in each -- each the place's own writers at once, and the room
/// is [`crate::state::room`]'s for one --, [`ROUNDS`] files made, written,
/// synced and renamed in a row, across transaction groups; a place that
/// refuses one says `dd`'s error and the pool's and every dataset's room.
/// Before the pool is filled, the journal is brought to journald's own most,
/// as it says it as it starts -- by a file of the attacker's in its dataset,
/// which ZFS counts as it counts journald's (journald's own files reach it
/// at tens of kilobytes a second) --, and once every place took its writes,
/// journald rotates every journal file it keeps, the system's and each
/// user's: each renamed and another made ([`every_journal_rotated`];
/// decision 0100). Broken by the journal's room without the room of its
/// writes ([`crate::schema::journal::room`]), every other left as it is, and
/// kept again by the unit that keeps them.
fn disk_fill(config: &Config) -> Option<Expectation> {
    use crate::schema::storage::{dataset, reserve_unit};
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
         {at_its_most}attack 1 90 'dd if=/dev/zero of=/run/atomos-attack/fill bs=1M >/dev/null \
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
         probe() {{ at=$1; trap 'rm -f \"$at/.atomos-attack-probe\" \
         \"$at/.atomos-attack-probe.new\"' EXIT; round=0; while [ $round -lt {ROUNDS} ]; do \
         wrote=$(timeout {WRITE_PATIENCE} dd if=/dev/zero \
         of=\"$at/.atomos-attack-probe.new\" bs={PROBE_BLOCK} count=1 conv=fsync 2>&1) && mv -f \
         \"$at/.atomos-attack-probe.new\" \
         \"$at/.atomos-attack-probe\" && sync -f \"$at\" || {{ echo \"$wrote\" | head -n 1; \
         return 1; }}; round=$((round + 1)); sleep 0.5; done; }}; \
         writers=; for kept in $(printf '%s\\n' {journal} $reserved | sort -u); do \
         at=$(findmnt -rn -S \"$kept\" -o TARGET | head -n 1); [ -n \"$at\" ] || continue; \
         probe \"$at\" > \"/run/atomos-attack-probe.${{kept##*/}}\" 2>&1 & \
         writers=\"$writers $!:$kept\"; done; \
         for writer in $writers; do kept=${{writer#*:}}; said=/run/atomos-attack-probe.${{kept##*/}}; \
         wait \"${{writer%%:*}}\" || fail \"$kept, whose room the pool keeps, took no write once \
         the pool was filled, every other place written at once: used, available, reservation \
         and refreservation $(zfs get -Hp -o value used,available,reservation,refreservation \
         \"$kept\" | paste -sd ' '); the journal's files $(du -sb /var/log/journal 2>&1 | \
         cut -f1) bytes; the most the pool dirtied in three transaction groups since it was \
         filled {dirtied} bytes; the pool's dirty bytes by transaction group {by_group}; \
         written since, by dataset: {by_dataset}; $(zpool list -Hp -o \
         name,size,allocated,free,freeing {name}); said \
         $(cat \"$said\"); $(zfs list -Hp -r -o name,used,available,reservation,refreservation \
         {name} | tr '\\n\\t' '; ')\"; \
         rm -f \"$said\"; \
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
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: broken(&journal),
            mends: format!("systemctl restart {}", reserve_unit(name)),
        },
        id: "exhaustion:disk_fill".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::Attack {
            argv: bash(120, &script),
        },
    })
}

/// [`disk_fill`]'s journal brought to journald's own most before the pool
/// is filled, as journald says it as it starts: a file of the attacker's in
/// the journal's dataset of `journal` on the pool `name`, which ZFS counts
/// as it counts journald's own files (those reach it at tens of kilobytes
/// a second); taken away, with the attacker's dataset `attacker`, however
/// the claim ends -- the attacker's first: OpenZFS refuses a destroy while
/// the pool's space on disk, a reservation counted whole, is above its
/// size less a quarter of its slop and less the blocks freed in the last
/// two transaction groups (`ZFS_SPACE_CHECK_DESTROY`,
/// `dsl_pool_unreserved_space`), and the file freed first, inside the
/// journal's reservation, frees no space the pool counts but adds its
/// blocks to the deferred ones; then `zpool sync` twice, so that the unit
/// mending the reservations finds the attacker's blocks free. The script's
/// part, which sets `$journaled` and `$most`.
fn at_journald_s_most(name: &str, journal: &str, attacker: &str) -> String {
    format!(
        "journaled=$(findmnt -rn -S {journal} -o TARGET | head -n 1); [ -n \"$journaled\" ] || \
         fail \"{journal} is mounted nowhere\"; \
         taken() {{ cleanup; zfs destroy -r {attacker} >/dev/null 2>&1; rm -f \
         \"$journaled/.atomos-attack-journal\"; zpool wait -t free {name}; zpool sync {name}; \
         zpool sync {name}; }}; trap taken EXIT; trap \
         'exit 124' \
         TERM; \
         most={most}; \
         [ -n \"$most\" ] || fail \"journald said no most for the journal it keeps on the pool\"; \
         used=$(zfs get -Hp -o value used {journal}); [ \"$most\" -le \"$used\" ] || dd \
         if=/dev/urandom of=\"$journaled/.atomos-attack-journal\" bs=1M count=$(((most - used) \
         / 1048576)) conv=fsync >/dev/null 2>&1 || fail \"the journal's dataset took no file up \
         to journald's most, $most bytes: $(zfs get -Hp -o value used,available,reservation \
         {journal} | paste -sd ' ')\"; ",
        most = journald_s_most(),
    )
}

/// The most journald keeps of the journal on the pool, in bytes, as it said
/// it the first time it started this boot (`System Journal (...) is ...,
/// max ...`); empty where it said none. A substitution.
fn journald_s_most() -> String {
    format!(
        "$({started} | sed -n 's/^System Journal (.*) is .*, \
         max \\([0-9.]*\\)\\([KMGT]\\)\\{{0,1\\}}, .*/\\1 \\2/p' | head -n 1 | \
         awk '{{ m = 1; if ($2 == \"K\") m = 2^10; if ($2 == \"M\") m = 2^20; if \
         ($2 == \"G\") m = 2^30; if ($2 == \"T\") m = 2^40; printf \"%d\", $1 * m }}')",
        started = reading::read("-b -u systemd-journald -o cat"),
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
/// [`crate::schema::journal::FILE_MOST`]'s files (QEMU, 2026-12-25, the
/// flagship's gateway: 9.8 MB dirtied, the breaker held).
fn broken(journal: &str) -> String {
    format!(
        "most={most} && [ -n \"$most\" ] && zfs set reservation=$most {journal}",
        most = journald_s_most(),
    )
}
