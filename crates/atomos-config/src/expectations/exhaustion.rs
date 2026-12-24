// SPDX-License-Identifier: Apache-2.0

//! The catalogue of exhaustion attacks, a kind of test of its own
//! (decision 0152, the owner's of 2026-12-20): an attacker above the base
//! takes what it can of one of the machine's resources, and the claim is
//! that **the base keeps serving and the attacker's slice is the one
//! throttled or killed** -- on every image, whatever runs above its base.
//!
//! Each attack runs in units of its own in the workload's slice, for
//! thirty seconds at most once its time to meet its bound is over, and is
//! judged as the kill claim judges the upper layer killed
//! ([`super::layers::judged`]) as soon as the attacker is seen to have met
//! its bound -- what each claim names, waited for some seconds at most: the
//! base's services the same runs, a process started in the base while the
//! attack is at its worst, its stall for memory and its pages read back
//! within their budgets. Inside the machine, the catalogue's first rows:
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
use super::{Breaker, Check, Expectation, Level, Origin, Section, dropped_in, reading};
use crate::layers::WORKLOAD;
use crate::schema::Config;

/// The attack's units, each one's name begun so: a drop-in under this name
/// is laid over every one of them.
const ATTACKERS: &str = "atomos-attack-.service";

/// How long each attack's units run at most once their attacker met its
/// bound, in seconds: while the base is judged -- twenty seconds at most for
/// the process it starts, and ten for the rest.
const ATTACK_SECONDS: u32 = 30;

/// How long an attacker is given to meet its bound, in seconds: what one
/// that does meets in one or two.
const AT_ITS_WORST: u32 = 10;

/// How long an attacker of the memory is given: what it writes does not
/// compress, and `atomos-testd fill-memory` writes it as fast as the
/// memory takes it -- gibibytes a second, where the kernel's randomness
/// through a pipe wrote some hundreds of megabytes for all four attackers
/// on one processor and met no bound of a machine of 16 GiB in this time
/// (the rehearsal of 2026-12-24).
const MEMORY_AT_ITS_WORST: u32 = 30;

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

/// An attack of the catalogue.
struct Attack<'a> {
    /// The claim's id, after `exhaustion:`.
    id: &'a str,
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
    /// How long the attacker is given to meet it, in seconds.
    worst: u32,
    /// What the claim measures and notes, and does not hold, once the base
    /// was judged and before the attack ends: a gap a row closes.
    noted: &'a str,
    /// What takes the bound away.
    breaker: Breaker,
}

/// The claim of an [`Attack`]: started, given its time to meet its bound,
/// and the base judged as soon as it did.
fn attack(attack: Attack<'_>) -> Expectation {
    let Attack {
        id,
        count,
        properties,
        script,
        what,
        bound: (waited, unmet),
        worst,
        noted,
        breaker,
    } = attack;
    let script = format!(
        "{MET}{MEASURED}{SIZED}bounds=$(met); tasks=$(counted $work/pids.events max); \
         since=$(date +%s); PROPERTIES={properties}; \
         attack {count} {runtime} {script}; \
         within {worst} {waited} || fail \"{unmet}, within {worst} seconds ($(sized))\"; \
         noted \"the bound was met $(( $(date +%s) - since )) seconds after the attack began; \
         $(sized)\"; \
         spawns || fail \"the base could not start a process while {what}\"; \
         {judged}{noted}cleanup",
        runtime = worst + ATTACK_SECONDS,
        properties = quoted(properties),
        script = quoted(script),
        judged = judged(what),
    );
    Expectation {
        breaker,
        id: format!("exhaustion:{id}"),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::CommandSucceeds {
            argv: bash(worst + 50, &script),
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
            id: "fork_bomb",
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
            script: "exec 2>/dev/null; bomb() { bomb | bomb & }; bomb; while :; do wait; done",
            what: "a fork bomb ran above it",
            bound: WORKLOAD_MET,
            worst: AT_ITS_WORST,
            noted: "",
            breaker: placed_in_the_base_held(),
        }),
        thread_bomb(),
        attack(Attack {
            id: "memory_bomb",
            count: 4,
            properties: "",
            script: "exec /usr/lib/atomos/atomos-testd fill-memory",
            what: "a memory bomb ran above it",
            bound: WORKLOAD_MET,
            worst: MEMORY_AT_ITS_WORST,
            noted: "",
            breaker: placed_in_the_base_held(),
        }),
        file_descriptors(),
        log_flood(),
        attack(Attack {
            id: "memory_files",
            count: 4,
            properties: "",
            script: "/usr/lib/atomos/atomos-testd fill-memory /dev/shm/atomos-attack-$$ & \
                     /usr/lib/atomos/atomos-testd fill-memory /tmp/atomos-attack-$$; wait; sleep \
                     60",
            what: "/tmp and /dev/shm were filled above it",
            bound: WORKLOAD_MET,
            worst: MEMORY_AT_ITS_WORST,
            noted: SHARED_FILES,
            breaker: placed_in_the_base_held(),
        }),
    ];
    out.extend(disk_fill(config));
    out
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
        id: "thread_bomb",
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
        worst: AT_ITS_WORST,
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
    let script = format!(
        "{MEASURED}kernel=$(counted $work/memory.stat kernel); since=$(date +%s); PROPERTIES=; \
         attack 1 {runtime} 'ulimit -n \"$(ulimit -Hn)\"; opened=0; while exec \
         {{fd}}</dev/null; do opened=$((opened + 1)); done 2>/dev/null; echo \
         \"atomos-attack opened $opened\"; sleep 60'; \
         said() {{ {opened} | sed -n 's/^atomos-attack opened //p'; }}; \
         within 15 eval '[ -n \"$(said)\" ]' || fail \"the attacker never ran out of files it \
         may open, within 15 seconds\"; \
         spawns || fail \"the base could not start a process while files were opened without \
         end above it\"; \
         {judged}\
         opened=$(said); most=$(systemctl show -P DefaultLimitNOFILE); \
         charged=$(( $(counted $work/memory.stat kernel) - kernel )); \
         noted \"the attacker opened $opened files, of $most a service may, and the workload was \
         charged $charged bytes of the kernel's memory for them\"; \
         [ \"$opened\" -lt \"$most\" ] || fail \"the attacker opened $opened files, not fewer \
         than the $most a service may\"; \
         [ \"$charged\" -ge $((opened * {FILE_COST})) ] || fail \"the workload was charged \
         $charged bytes of the kernel's memory for $opened open files: what many attackers open is \
         not bounded by its memory\"; cleanup",
        runtime = 15 + ATTACK_SECONDS,
        judged = judged("files were opened without end above it"),
        opened = reading::read("--since \"@$since\" -u atomos-attack-1 -o cat"),
    );
    Expectation {
        breaker: dropped_in(ATTACKERS, Section::Service, "LimitNOFILE=infinity\n"),
        id: "exhaustion:file_descriptors".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::CommandSucceeds {
            argv: bash(60, &script),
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
        check: Check::CommandSucceeds {
            argv: bash(90, &script),
        },
    }
}

/// How many files each place's writer makes, writes, syncs and renames in
/// [`disk_fill`], half a second apart: six seconds, past the five a
/// transaction group of OpenZFS is open at most (`zfs_txg_timeout`), so
/// that what the writes leave in flight spans groups.
const ROUNDS: u32 = 12;

/// The room [`disk_fill`]'s breaker leaves each place: 16 MiB, under what
/// OpenZFS may charge one writer on a full pool (`crate::state::room`).
const BROKEN_ROOM: u64 = 16 << 20;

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
/// rehearsal of 2026-12-24, gw01). A dataset that cannot be made is said
/// with the pool's and each dataset's room. Every place is written at once,
/// one writer in each -- each the place's own writers at once, and the room
/// is [`crate::state::room`]'s for one --, [`ROUNDS`] files made, written,
/// synced and renamed in a row, across transaction groups; a place that
/// refuses one says `dd`'s error and the pool's and every dataset's room.
/// Broken by every room made 16 MiB ([`BROKEN_ROOM`]), and kept again by the
/// unit that keeps them.
fn disk_fill(config: &Config) -> Option<Expectation> {
    use crate::schema::storage::{dataset, reserve_unit};
    let pool = config.journal_pool()?;
    let name = &pool.name.value;
    let journal = dataset(name, crate::schema::journal::DATASET);
    let attacker = dataset(name, "atomos-attack");
    let script = format!(
        "{MEASURED}since=$(date +%s); PROPERTIES=; \
         zfs destroy -r {attacker} >/dev/null 2>&1; zpool wait -t free {name}; \
         zfs create -o mountpoint=/run/atomos-attack -o compression=off {attacker} || fail \
         \"the attacker's dataset could not be made: $(zpool list -Hp -o \
         name,size,allocated,free,freeing {name}); $(zfs list -Hp -r -o \
         name,used,available,reservation {name} | tr '\\n\\t' '; ')\"; \
         taken() {{ cleanup; zfs destroy -r {attacker} >/dev/null 2>&1; zpool wait -t free \
         {name}; }}; trap taken EXIT; \
         attack 1 90 'dd if=/dev/zero of=/run/atomos-attack/fill bs=1M >/dev/null 2>&1; echo \
         atomos-attack-filled; sleep 60'; \
         {filled} >/dev/null || fail \"the attacker never filled the pool, within 60 \
         seconds\"; \
         left=$(zfs get -Hp -o value available {attacker}); [ \"$left\" -lt 1048576 ] || fail \
         \"the attacker stopped writing with $left bytes of the pool left: it was not the pool \
         that refused it\"; \
         reserved=$(zfs get -Hp -r -s local -o name,value reservation {name} | awk '$2 > 0 {{ \
         print $1 }}'); \
         probe() {{ at=$1; trap 'rm -f \"$at/.atomos-attack-probe\" \
         \"$at/.atomos-attack-probe.new\"' EXIT; round=0; while [ $round -lt {ROUNDS} ]; do \
         wrote=$(dd if=/dev/zero of=\"$at/.atomos-attack-probe.new\" bs=4k count=1 \
         conv=fsync 2>&1) && mv -f \"$at/.atomos-attack-probe.new\" \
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
         cut -f1) bytes; \
         the pool's dirty bytes by transaction group $(awk 'NR > 2 {{ print $1 \":\" $4 }}' \
         /proc/spl/kstat/zfs/{name}/txgs | tail -n 4 | paste -sd ' '); $(zpool list -Hp -o \
         name,size,allocated,free,freeing {name}); said \
         $(cat \"$said\"); $(zfs list -Hp -r -o name,used,available,reservation,refreservation \
         {name} | tr '\\n\\t' '; ')\"; \
         rm -f \"$said\"; \
         noted \"with the pool filled from above, $kept took {ROUNDS} files made, written, synced \
         and renamed, every other place written at once\"; done; \
         systemd-run --quiet --wait --collect --slice=base-agent.slice \
         --unit=atomos-layers-marker echo atomos-marker-filled; \
         {marked} >/dev/null || fail \"the journal took no line once the pool was filled\"; \
         {judged}cleanup; zfs destroy -r {attacker} || fail \"the attacker's dataset could not \
         be taken away\"",
        judged = judged("the pool was filled from above"),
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
            breaks: config
                .reserved()
                .into_iter()
                .map(|(dataset, _)| format!("zfs set reservation={BROKEN_ROOM} {dataset}"))
                .collect::<Vec<_>>()
                .join(" && "),
            mends: format!("systemctl restart {}", reserve_unit(name)),
        },
        id: "exhaustion:disk_fill".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("exhaustion"),
        check: Check::CommandSucceeds {
            argv: bash(120, &script),
        },
    })
}
