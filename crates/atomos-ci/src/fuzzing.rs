// SPDX-License-Identifier: Apache-2.0

//! The fuzz stage's job (§7, §10): every fuzz target fuzzed by AFL for the
//! campaign, by the driver's own program -- the stage `ci/legacy.sh` ran as
//! `stage_fuzz` until it was ported (the script only shrinks).
//! The stage is in no tier (decision 0059); the router's VM runs it around
//! the clock, a person by `cargo xtask test fuzz`. It fuzzes with afl.rs's
//! coverage feedback, proptest fuzzing inside the test run; cargo-fuzz is
//! not used: libFuzzer needs sanitizer flags that were never stabilised,
//! and §2 is not bent for it (Q-003, REQ-CI-432). That every target builds,
//! has a committed corpus and passes every input of it is the replay
//! stage's ([`crate::replay`]); this stage fuzzes. In turn:
//!
//! - **the targets**: every file directly under [`crate::replay::TARGETS`]
//!   the index holds, by its name; none is a failure;
//! - **their build**, instrumented by cargo-afl into a directory of its own
//!   ([`BUILD`]): the same program built two ways in one place would have
//!   the two builds overwrite each other. For the baseline (decision 0301):
//!   cargo-afl (0.18.2) sets `RUSTFLAGS` itself, which makes Cargo leave
//!   `.cargo/config.toml`'s out, with `-C target-cpu=native` -- the build
//!   machine's processor -- and the environment's `RUSTFLAGS` after it; the
//!   later `-C target-cpu` is the one rustc takes (measured on a build VM,
//!   2026-12-27), so the stage hands [`RUSTFLAGS`]. A build for the
//!   machine's own processor is refused by atomos-hardware (C-PROCESSOR-2).
//!   The run refuses to start where cargo-afl is not installed
//!   (`crate::tools`, `cargo xtask setup` installs it);
//! - **their seeds measured** by the program AFL runs ([`HELPER`]
//!   `measure`, REQ-CI-433): a seed that fails its target, or takes too long
//!   of the processor, is a finding and its target is not fuzzed -- a
//!   corpus entry that already crashes its target would fail the run below
//!   for a reason that has nothing to do with the change, and the
//!   measurement says which file it was; one that is slow costs every
//!   campaign its time. Counted in the processor's time, which the code
//!   controls, not the clock's, which the machine's load decides; and AFL's
//!   timeout of each target derived from it, the stage's own load and the
//!   waits for a processor the measurement had ([`Table`], REQ-CI-434);
//! - **the campaign**: a short run where nothing names a longer one
//!   ([`campaign`], REQ-CI-435), enough to prove each target still runs
//!   under AFL and that nothing in its corpus has started crashing it --
//!   every target, or those [`NAMED`] names alone ([`chosen`]). AFL is run
//!   without its dry run ([`VARIABLES`]): the dry run judges each seed by
//!   the clock -- past `-t` it is put aside, past AFL's own timeout without
//!   one it ends the whole run -- and the seeds were judged above, by the
//!   processor, in the same program. A seed of 4 ms of the processor ended
//!   its target's run past 1.25 s of a loaded machine's clock (2026-12-21),
//!   the one seed of 1.9 ms of another target was put aside past a `-t` of
//!   40 ms while all the runs started at once (2026-12-22): the machine's
//!   load decided, never the code. How the runs are admitted, and how long
//!   each is given, is below;
//! - **the verdict** on each run ([`HELPER`] `judge`): how AFL ended -- the
//!   first word of `<target>.done`, as the admission writes how each run
//!   came out -- and what it saved as a crash. AFL reports a finding by
//!   saving it, not by failing: a stage that only looked at the exit status
//!   would pass while crashes sat on disk. Each crash is replayed outside
//!   AFL's fork server, by the program AFL ran and by the plain build --
//!   built for the targets that saved one ([`crate::replay::BUILD`]) -- so
//!   that a crash of the fork server alone is said as the harness's, not
//!   the input's, and the reproduction named is one that reproduces it
//!   (archreview-r124 R124-6). A plain build that fails is a finding of its
//!   own, and the judge is handed no plain programs then, never ones an
//!   earlier build left.
//!
//! Every target is run by AFL through the run's one admission of tests
//! ([`crate::admission`]), as the acceptance tests are, each run a test of
//! its own in its control groups, laid in the delegated scope the driver
//! starts the job in ([`unit()`]):
//!
//! - **at once no more than the processors** the run may use
//!   ([`processors`]): the cores the driver's ledger granted the stage
//!   (REQ-CI-358), the machine's as the run may use it --
//!   `ATOMOS_CI_CORES` where told, else the processors available, no more
//!   than `CARGO_BUILD_JOBS` -- as every job of the run is granted its own.
//!   AFL's run is one process on one processor, and a run beyond them gets
//!   no more of a processor, only waits for one;
//! - **and only where the host has free** the run's estimate beside
//!   [`crate::plan::RESERVE`] and what the running ones were admitted at
//!   and have not yet touched ([`crate::admission::fits_free`]), read once
//!   a pass of the admission -- at every end of a run, every two seconds
//!   while one waits -- within the room of the run's own control groups and
//!   the host's memory. A target's estimate is the most its run held at
//!   once in its last five runs in the tier ([`crate::admission::need::needs`]),
//!   which the run keeps for each as it ends ([`kept`]), or [`UNMEASURED`]
//!   where it has none.
//!
//! All of them at once, as the stage ran them until 2026-12-29, took the
//! host's memory -- 545 runs of some 250 MiB each beside their mapped
//! programs -- and stood build hosts still (measurement 0519),
//! while each run got only its share of a processor all the same. So each
//! target is given its share of the campaign ([`share`]): the processor
//! time it had when all of them ran at once on the host's processors
//! ([`shared`]: `ATOMOS_CI_CORES` where told, else the processors
//! available, never `CARGO_BUILD_JOBS` nor the grant), `ATOMOS_FUZZ_SECONDS`
//! times those processors over the targets, whole on a processor of its
//! own; where there are no more targets than processors, the campaign
//! whole, as before. No target has less of the clock than it had where the
//! grant is below the host's processors (the coordinator's ruling on the
//! block's review, 2026-12-29); a share of the clock is not one of the
//! processor, and on a host other work holds 48 runs at once get less of
//! it than 545 did (measurement 0519). The runs of
//! equal shares end together in rounds of as many as the grant holds, so
//! the stage takes the campaign times the host's processors over the
//! grant, at most one share more -- the last round of runs, which fills
//! fewer processors than the others -- and a second a round for the
//! rounding: 144 s at most for 545 targets' 120 s granted the host's 64
//! processors, nine rounds of 15 s, the ninth of 33 targets; 192 s at most
//! granted 48 of 64, as `vm-run.sh` and `vm-gate.sh` grant a run, twelve
//! rounds of 15 s (measurement 0519).
//!
//! As the stage yields so on a shared host (the coordinator's ruling,
//! 2026-12-29 12:36), each run says what it had ([`accounted`]): the
//! executions AFL made and the processor time its groups spent, as a share
//! of a processor through the seconds it was given -- both kept with what
//! it held ([`kept`]) -- and a target below half the executions of its last
//! runs in the tier ([`recorded`], [`enough`]) is listed as not fuzzed
//! enough ([`not_fuzzed_enough`]), no failure, for the nightly campaigns
//! to take first.
//!
//! A run is given its share and [`START_AND_STOP`] beside it before it is
//! cut ([`crate::admission::OVERRAN`], `timeout(1)`'s 124), which the
//! stage's judge fails, saying it was cut (`ci/fuzz-seeds.py judge`).
//!
//! What the helper says is read as the script read it ([`heard`]): each
//! `FAIL\t<what>\t<what to do>` line a finding, every other line a note,
//! and a helper that failed and named nothing a finding of its own -- a
//! helper that ended in an error must not read as seeds that are all well.
//! The helper's own breakers -- programs that are fast, slow, waiting,
//! failing, and AFL's runs that ended every way -- are run by this
//! module's tests, in every gate that runs the crate's tests.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_output::Output;
use atomos_syscall_process::supervision::{self, Deadline, Exit, Waited};

use crate::admission::need::Need;
use crate::admission::{self, Run, Starts, Test};
use crate::history::{self, Row};
use crate::process::Program;
use crate::replay::Setting;
use crate::run::Outcome;

/// Where the targets' sources are, from the repository's root: one file a
/// target, named as the target.
pub const TARGETS: &str = "fuzz/targets";

/// The variable that names the targets the stage fuzzes alone, a comma
/// between: a change's own.
pub const NAMED: &str = "ATOMOS_FUZZ_TARGETS";

/// What a target whose run was never measured is admitted at, in
/// mebibytes: the most a run of AFL held, its groups' memory the kernel
/// cannot give back at once, of the 545 targets' four admitted runs in
/// measurement 0519 (406 MiB), rounded up to the next 64 MiB.
pub const UNMEASURED: u64 = 448;

/// What `target`'s run is admitted by: the most it held at once in its
/// last runs in `tier`, as `history` keeps them
/// ([`admission::need::needs`]), or [`UNMEASURED`] where it has none -- a
/// run of AFL declares no machine, so a figure stands in for one never
/// measured, never the acceptance tests' nothing before a declaration.
fn estimate(history: &[crate::history::Fields<'_>], tier: &str, target: &str) -> Need {
    match admission::need::needs(history, tier, target) {
        Need::Declared => Need::Measured(UNMEASURED),
        measured @ Need::Measured(_) => measured,
    }
}

/// What a run is given beside its share before the stage cuts it: AFL's
/// start -- its fork server is given a minute ([`VARIABLES`]) -- and its
/// stop, two and a half minutes as the stage always gave them.
pub const START_AND_STOP: Duration = Duration::from_secs(150);

/// What every run of AFL is told, as the stage always told it: no refusal
/// for the processors' governor (`AFL_SKIP_CPUFREQ`: throughput is not what
/// a short run measures, and a laptop's governor is on demand), no binding
/// to a processor of its choosing (`AFL_NO_AFFINITY`), no dry run of the
/// seeds by the clock (`AFL_NO_STARTUP_CALIBRATION`: the seeds were judged
/// by the processor, `ci/fuzz-seeds.py measure`), and a minute for its fork
/// server to start (`AFL_FORKSRV_INIT_TMOUT`), not ten times `-t`.
pub const VARIABLES: [(&str, &str); 4] = [
    ("AFL_SKIP_CPUFREQ", "1"),
    ("AFL_NO_AFFINITY", "1"),
    ("AFL_NO_STARTUP_CALIBRATION", "1"),
    ("AFL_FORKSRV_INIT_TMOUT", "60000"),
];

/// The name a failed run's record is kept under, beside the run's records.
pub const KEPT: &str = "fuzzing";

atomos_error::error! {
    /// Why the targets named could not be chosen.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A name of no target.
        #[error("{NAMED} names {0}, which is no fuzz target: no {TARGETS}/{0}.rs")]
        Unknown(String),
        /// A target named twice, which two runs would fuzz into one directory.
        #[error("{NAMED} names {0} twice")]
        Twice(String),
        /// Nothing between two commas, or nothing at all.
        #[error("{NAMED} names no target between two commas, or none at all")]
        Empty,
    }
}

/// The directory the instrumented targets are built into, from the
/// repository's root: one of the stage's own (`plan::need_of`).
pub const BUILD: &str = "fuzz/target-afl";

/// Where the stage writes what AFL's runs left, from the repository's
/// root: a directory a target, what it said (`<target>.log`) and how it
/// came out (`<target>.done`, the admission's), and the seeds' table
/// ([`TABLE`]).
pub const OUT: &str = "fuzz/out";

/// The seeds' table [`HELPER`] `measure` writes and `judge` reads, in
/// [`OUT`].
pub const TABLE: &str = "seeds.tsv";

/// The helper that measures the seeds and judges AFL's runs, from the
/// repository's root; Python's, until it is ported.
pub const HELPER: &str = "ci/fuzz-seeds.py";

/// The variable that asks a campaign other than [`CAMPAIGN`]: whole
/// seconds a target (`crate::inputs`).
pub const SECONDS: &str = "ATOMOS_FUZZ_SECONDS";

/// How long each target is fuzzed where nothing asks otherwise, in
/// seconds: two minutes (REQ-CI-435).
pub const CAMPAIGN: u64 = 120;

/// What the targets are built with: the baseline's processor (decision
/// 0301), which cargo-afl's own `-C target-cpu=native` would otherwise
/// replace; and their debug information compressed as the linker writes
/// it: the programs, which every run of AFL maps, from 16.95 to 4.07 GB,
/// the target directory from 25.8 to 12.8 GB, the processor's time about
/// 3 % lower and the anonymous memory unchanged (block depdebuginfo, two
/// rounds each on atomos-build5, 2026-12-29).
pub const RUSTFLAGS: &str =
    "-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib";

/// How long the helper may take to measure every seed, or to judge every
/// run: an hour, the stage's own deadline at its ceiling without a
/// campaign (`crate::deadline`), which ends the stage sooner where it is
/// lower. A seed's run is ended by the helper itself, past a second of the
/// processor or ten minutes of the clock.
pub const HELPER_WITHIN: Duration = Duration::from_hours(1);

/// The file of the machine's history (`ATOMOS_CI_HISTORY`) that keeps
/// what each target's run held, spent and made, for the next run to admit
/// it by ([`kept`]).
pub const MEMORY: &str = "memory-fuzz.tsv";

/// The option of `systemd-run` that names the scope the driver starts the
/// job in, as [`crate::control_groups::lay`] lays a tree only in a scope
/// named for a run: `atomos-fuzz-<driver>.scope`, by the driver's process
/// ID -- one fuzz job a run.
#[must_use]
pub fn unit(driver: u32) -> String {
    format!("--unit=atomos-fuzz-{driver}.scope")
}

/// The targets the stage fuzzes, of `all`: those `named` names, a comma
/// between, in its order, where it names any; else all of them.
///
/// # Errors
///
/// [`Refused`]: a name of no target, one named twice, or an empty name.
pub fn chosen(all: Vec<String>, named: Option<&str>) -> Result<Vec<String>, Refused> {
    let Some(named) = named else {
        return Ok(all);
    };
    let mut seen = BTreeSet::new();
    let mut chosen = Vec::new();
    for name in named.split(',') {
        if name.is_empty() {
            return Err(Refused::Empty);
        }
        if !all.iter().any(|target| target == name) {
            return Err(Refused::Unknown(name.to_owned()));
        }
        if !seen.insert(name) {
            return Err(Refused::Twice(name.to_owned()));
        }
        chosen.push(name.to_owned());
    }
    Ok(chosen)
}

/// The processors the runs may use: the cores the driver's ledger granted
/// the stage, `granted` ([`crate::inputs::JOB_CORES`], REQ-CI-358), where
/// it is a stage of a run; else the machine's as a run may use it
/// ([`atomos_syscall_process::machine::cores`]): `told.cores`
/// (`ATOMOS_CI_CORES`) where it says, or `available`, the processors this
/// process may run on, no more than `told.cargo_jobs` (`CARGO_BUILD_JOBS`)
/// -- never fewer than one.
///
/// # Errors
///
/// A count granted or told that is no number of one or more.
pub fn processors(
    granted: Option<&str>,
    told: &atomos_syscall_process::machine::Told,
    available: usize,
) -> Result<usize, atomos_syscall_process::machine::Uncounted> {
    match granted {
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|cores| *cores > 0)
            .ok_or_else(|| atomos_syscall_process::machine::Uncounted {
                name: crate::inputs::JOB_CORES,
                value: value.to_owned(),
            }),
        None => atomos_syscall_process::machine::cores(told, available),
    }
}

/// The host's processors, which every target shared when all of them ran
/// at once: `told.cores` (`ATOMOS_CI_CORES`) where it says, or
/// `available`, the processors this process may run on -- never fewer than
/// one, and neither `CARGO_BUILD_JOBS` nor the cores the driver grants,
/// which bound how many run at once ([`processors`]), not how long each is
/// given.
///
/// # Errors
///
/// A count told that is no number of one or more.
pub fn shared(
    told: &atomos_syscall_process::machine::Told,
    available: usize,
) -> Result<usize, atomos_syscall_process::machine::Uncounted> {
    atomos_syscall_process::machine::cores(
        &atomos_syscall_process::machine::Told {
            cores: told.cores.clone(),
            cargo_jobs: None,
        },
        available,
    )
}

/// Each target's share of a campaign of `seconds`, in whole seconds, of
/// `targets` on `processors`, the host's ([`shared`]): the processor time
/// each had where all of them ran at once, `seconds` times the processors
/// over the targets,
/// rounded up -- no target given less -- and `seconds` where there are no
/// more targets than processors.
#[must_use]
pub fn share(seconds: u64, targets: usize, processors: usize) -> u64 {
    let targets = u64::try_from(targets.max(1)).unwrap_or(u64::MAX);
    let processors = u64::try_from(processors.max(1))
        .unwrap_or(u64::MAX)
        .min(targets);
    seconds.saturating_mul(processors).div_ceil(targets)
}

/// How long the runs of a campaign of `campaign` take, each target its
/// share of the host's processors, `host`, as many at once as the cores
/// `granted` hold: the campaign times the host's processors over the grant,
/// rounded up to the second; the campaign itself where the grant is no
/// smaller.
#[must_use]
pub fn stretched(campaign: Duration, (host, granted): (usize, usize)) -> Duration {
    let granted = u64::try_from(granted.max(1)).unwrap_or(u64::MAX);
    let host = u64::try_from(host).unwrap_or(u64::MAX).max(granted);
    Duration::from_secs(campaign.as_secs().saturating_mul(host).div_ceil(granted))
}

/// The arguments of `cargo` that run AFL on `target` for `seconds` with
/// AFL's timeout of an execution `timeout` milliseconds, from the
/// repository's root: its corpus in, its findings out under `fuzz/out`,
/// the program the stage built for AFL.
#[must_use]
pub fn arguments(target: &str, timeout: u64, seconds: u64) -> Vec<OsString> {
    [
        "afl".to_owned(),
        "fuzz".to_owned(),
        "-i".to_owned(),
        format!("fuzz/corpus/{target}"),
        "-o".to_owned(),
        format!("fuzz/out/{target}"),
        "-t".to_owned(),
        timeout.to_string(),
        "-V".to_owned(),
        seconds.to_string(),
        format!("fuzz/target-afl/debug/{target}"),
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

/// The run of `targets`, each with AFL's timeout, from the repository's
/// root `root`, each run `given` seconds, on `processors`, laid in `scope`
/// where one is given, this driver `driver` on `host`, told `placed`
/// beside [`VARIABLES`], and nothing cargo tells a program of its package
/// ([`admission::told`]): the repository's root is no package.
#[must_use]
pub fn planned(
    targets: &[(String, u64)],
    (root, given, processors): (&Path, u64, usize),
    (driver, host, scope): (PathBuf, admission::room::Host, Option<PathBuf>),
    placed: Vec<(&'static str, OsString)>,
) -> Run {
    Run {
        jobs: processors,
        host,
        scope,
        driver,
        directory: root.to_path_buf(),
        starts: Starts::Programs {
            program: PathBuf::from("cargo"),
            arguments: targets
                .iter()
                .map(|(name, timeout)| (name.clone(), arguments(name, *timeout, given)))
                .collect::<BTreeMap<_, _>>(),
            kept: OsString::from(KEPT),
        },
        results: root.join("fuzz/out"),
        kept_free: Some(crate::plan::RESERVE >> 20),
        sockets: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        placed: VARIABLES
            .iter()
            .map(|(name, value)| (*name, OsString::from(value)))
            .chain(placed)
            .collect(),
        told: admission::Told::new(),
    }
}

/// The tests of `targets`, each run `given` seconds and [`START_AND_STOP`]
/// at the most.
#[must_use]
pub fn tests(targets: &[(String, u64)], given: u64) -> Vec<Test> {
    targets
        .iter()
        .map(|(name, _)| Test {
            name: name.clone(),
            deadline: Duration::from_secs(given) + START_AND_STOP,
        })
        .collect()
}

/// What the run says before it starts: how many targets, each for how long
/// of a processor of its own -- its share of the campaign on the host's
/// processors, `shared` -- and how many at once at most, the cores
/// `granted`.
#[must_use]
pub fn said(targets: usize, seconds: u64, (shared, granted): (usize, usize)) -> String {
    let given = share(seconds, targets, shared);
    format!(
        "fuzzing {targets} target(s), each {given} s on a processor of its own -- its share of a \
         {seconds} s campaign on the host's {shared} processor(s) -- {} at once at most, as the \
         {granted} core(s) granted the stage hold, each admitted only where the host has free \
         its measured memory beside {} MiB",
        granted.min(targets),
        crate::plan::RESERVE >> 20
    )
}

/// What an earlier run left of how `ran` came out in `results`
/// (`<target>.done`) taken away, so that what this run keeps
/// ([`kept`]) is of the targets it ran alone: none of an earlier run's
/// where this one ends before it starts a target.
///
/// # Errors
///
/// An end of an earlier run that is there and cannot be taken away.
pub fn cleared(results: &Path, ran: &[Test]) -> Result<(), std::io::Error> {
    for test in ran {
        match std::fs::remove_file(results.join(format!("{}.done", test.name))) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// How a target's run came out: as the driver wrote it (`<target>.done`:
/// its status, its seconds, the most it held in mebibytes, its wait, the
/// processor time it spent) and as AFL counted it (`execs_done` of its
/// `fuzzer_stats`).
#[derive(Debug, Clone, PartialEq)]
pub struct Ended {
    /// The target.
    pub name: String,
    /// AFL's status, `124` where the stage cut it.
    pub status: String,
    /// The most its groups held, in mebibytes, where they measured it.
    pub peak: Option<u64>,
    /// The seconds of the processor it spent, where they were measured.
    pub processor: Option<f64>,
    /// The executions AFL made, where it said them.
    pub executions: Option<u64>,
}

/// The executions a run of AFL made, as its `fuzzer_stats` says them
/// (`execs_done : <count>`): none where it says no count.
#[must_use]
pub fn executions(stats: &str) -> Option<u64> {
    stats.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "execs_done")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

/// How each of the `ran` targets came out in `results`, in their order:
/// none for a target whose end was not written or says no status.
#[must_use]
pub fn ends(results: &Path, ran: &[Test]) -> Vec<Ended> {
    ran.iter()
        .filter_map(|test| {
            let done = std::fs::read_to_string(results.join(format!("{}.done", test.name))).ok()?;
            let words: Vec<&str> = done.split_whitespace().collect();
            let stats = results
                .join(&test.name)
                .join("default")
                .join("fuzzer_stats");
            Some(Ended {
                name: test.name.clone(),
                status: (*words.first()?).to_owned(),
                peak: words.get(2).and_then(|word| word.parse().ok()),
                processor: words.get(4).and_then(|word| word.parse().ok()),
                executions: std::fs::read_to_string(stats)
                    .ok()
                    .as_deref()
                    .and_then(executions),
            })
        })
        .collect()
}

/// The rows the run keeps of its `ended` targets: the most each held, where
/// its groups measured it -- the mebibytes where a time's seconds are --
/// with the processor time it spent and the executions AFL made, under
/// `tier` and `tree`, ended `when`, `ok` where AFL ended 0, else `failed`;
/// none for a target whose groups measured nothing.
#[must_use]
pub fn kept(ended: &[Ended], (tier, tree): (&str, &str), when: u64) -> Vec<Row> {
    ended
        .iter()
        .filter_map(|ended| {
            #[expect(
                clippy::cast_precision_loss,
                reason = "mebibytes a run held, far below 2^52"
            )]
            let seconds = ended.peak? as f64;
            Some(Row {
                when: when.to_string(),
                tier: tier.to_owned(),
                tree: tree.to_owned(),
                seconds,
                result: if ended.status == "0" { "ok" } else { "failed" }.to_owned(),
                name: ended.name.clone(),
                processor: ended.processor,
                work: ended.executions,
                load: None,
            })
        })
        .collect()
}

/// The executions `target` made in its last [`admission::need::WINDOW`] runs in
/// `tier` that `history` counts them of, at their median (the lower of the
/// middle two): none where it counts none.
#[must_use]
pub fn recorded(history: &[history::Fields<'_>], tier: &str, target: &str) -> Option<u64> {
    let counted: Vec<u64> = history
        .iter()
        .filter(|row| row.tier == tier.as_bytes() && row.name == target.as_bytes())
        .filter_map(|row| row.work)
        .collect();
    let mut last = counted[counted.len().saturating_sub(admission::need::WINDOW)..].to_vec();
    last.sort_unstable();
    last.get(last.len().saturating_sub(1) / 2).copied()
}

/// Whether a run of `executions` fuzzed its target enough against its
/// `recorded` executions: at least half of them, or nothing recorded or
/// counted to hold it to.
#[must_use]
pub fn enough(executions: Option<u64>, recorded: Option<u64>) -> bool {
    match (executions, recorded) {
        (Some(executions), Some(recorded)) => executions.saturating_mul(2) >= recorded,
        _ => true,
    }
}

/// What the run says of a target's run that `ended`, given `given` seconds
/// of the clock, its `recorded` executions beside: the executions AFL made
/// and the processor time it had, as a share of a processor through what
/// it was given.
#[must_use]
pub fn accounted(ended: &Ended, given: u64, recorded: Option<u64>) -> String {
    let executions = ended
        .executions
        .map_or_else(|| "no count of its".to_owned(), |count| count.to_string());
    #[expect(
        clippy::cast_precision_loss,
        reason = "seconds of a share, far below 2^52"
    )]
    let processor = ended.processor.map_or_else(
        || "its processor time not measured".to_owned(),
        |spent| {
            format!(
                "{spent:.1} s of the processor, {:.0} % of a processor through its {given} s",
                spent * 100.0 / given.max(1) as f64
            )
        },
    );
    let recorded = recorded.map_or_else(
        || "none recorded before".to_owned(),
        |recorded| format!("{recorded} at the median of its last runs"),
    );
    format!(
        "fuzz: {}: {executions} execution(s), {processor}; {recorded}",
        ended.name
    )
}

/// What the run says of the targets it did not fuzz enough ([`enough`]),
/// `starved`, in order: that they are below half their recorded executions,
/// not failed, for the nightly campaigns to take first; none where there
/// are none.
#[must_use]
pub fn not_fuzzed_enough(starved: &[&str]) -> Option<String> {
    (!starved.is_empty()).then(|| {
        format!(
            "fuzz: not fuzzed enough, below half the executions of their last runs -- no failure, \
             for the nightly campaigns to take first ({} target(s)): {}",
            starved.len(),
            starved.join(" ")
        )
    })
}

/// The campaign asked, in seconds: [`CAMPAIGN`] where `asked` is none, the
/// whole seconds it names otherwise.
///
/// # Errors
///
/// [`Error::NoWholeSeconds`] where a campaign is asked that is no whole
/// number of seconds above none.
pub fn campaign(asked: Option<&str>) -> Result<u64, Error> {
    let Some(asked) = asked else {
        return Ok(CAMPAIGN);
    };
    match asked.trim().parse::<u64>() {
        Ok(seconds) if seconds > 0 => Ok(seconds),
        _ => Err(Error::NoWholeSeconds {
            asked: asked.to_owned(),
        }),
    }
}

atomos_error::error! {
    /// Why the fuzz stage refuses what it is asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The campaign asked ([`SECONDS`]) is no whole number of seconds
        /// above none.
        #[error(
            "{SECONDS} is \"{asked}\", which is no whole number of seconds above none: name how long \
             each target is fuzzed, or leave it unset for {CAMPAIGN}"
        )]
        NoWholeSeconds {
            /// What was asked.
            asked: String,
        },
    }
}

/// A line of what the helper said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A finding: what failed, and what to do where it says.
    Failure {
        /// What failed.
        what: String,
        /// What to do, where it says.
        action: Option<String>,
    },
    /// Anything else it said.
    Note(String),
}

/// What the helper said on its standard output, `said`, read, as it ended,
/// `exit`: each `FAIL\t<what>\t<what to do>` line a finding, every other
/// line that is not blank a note -- and where it ended otherwise than with
/// status 0 and named no finding, a finding of its own: a helper that
/// ended in an error and named nothing must not read as seeds that are all
/// well.
#[must_use]
pub fn heard(said: &str, exit: Exit) -> Vec<Line> {
    let mut lines: Vec<Line> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| match line.strip_prefix("FAIL\t") {
            Some(failure) => {
                let (what, action) = failure
                    .split_once('\t')
                    .map_or((failure, None), |(what, action)| (what, Some(action)));
                Line::Failure {
                    what: what.to_owned(),
                    action: action.map(str::to_owned),
                }
            }
            None => Line::Note(line.to_owned()),
        })
        .collect();
    let named = lines
        .iter()
        .any(|line| matches!(line, Line::Failure { .. }));
    if !exit.success() && !named {
        lines.push(Line::Failure {
            what: format!(
                "fuzz: {HELPER} ended with status {} and named nothing; its error is above",
                exit.status()
            ),
            action: None,
        });
    }
    lines
}

/// The seeds' table the helper's measurement wrote: each target's AFL
/// timeout, in ms as `afl-fuzz -t` takes it, and the targets with a seed
/// that failed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    /// Each target measured, with its AFL timeout.
    pub timeouts: BTreeMap<String, u64>,
    /// The targets with a failing seed, which are not fuzzed.
    pub failing: BTreeSet<String>,
}

impl Table {
    /// The table `text` holds: rows `timeout\t<target>\t<ms>` and
    /// `failed\t<target>\t<seed>`; any other row is no row of either --
    /// a target it gives no timeout is not fuzzed, which the judge fails.
    #[must_use]
    pub fn read(text: &str) -> Self {
        let mut table = Self::default();
        for row in text.lines() {
            let mut columns = row.splitn(3, '\t');
            match (columns.next(), columns.next(), columns.next()) {
                (Some("timeout"), Some(target), Some(ms)) => {
                    if let Ok(ms) = ms.parse::<u64>() {
                        table.timeouts.insert(target.to_owned(), ms);
                    }
                }
                (Some("failed"), Some(target), Some(_)) => {
                    table.failing.insert(target.to_owned());
                }
                _ => {}
            }
        }
        table
    }

    /// The targets to fuzz, in the order of `targets`, each with its AFL
    /// timeout: each measured, with no failing seed.
    #[must_use]
    pub fn fuzzed(&self, targets: &[&str]) -> Vec<(String, u64)> {
        targets
            .iter()
            .filter(|target| !self.failing.contains(**target))
            .filter_map(|target| {
                self.timeouts
                    .get(*target)
                    .map(|ms| ((*target).to_owned(), *ms))
            })
            .collect()
    }
}

/// The fuzz stage over the repository `setting` names, each target fuzzed
/// for the campaign `asked` ([`campaign`]), what it did written to `log`:
/// how the job came out. A campaign asked that is no number fails it.
#[must_use]
pub fn run(setting: &Setting, mut log: File, asked: Option<&str>) -> Outcome {
    match fuzzed(setting, &mut log, asked) {
        Ok(outcome) | Err(outcome) => outcome,
    }
}

/// [`run`]'s steps, each in turn: the job's outcome, as it ended or where
/// a step ended it.
fn fuzzed(setting: &Setting, log: &mut File, asked: Option<&str>) -> Result<Outcome, Outcome> {
    let seconds = campaign(asked).map_err(|refused| failed(log, atomos_error::said(&refused)))?;
    let asked_alone = std::env::var(NAMED).ok().filter(|named| !named.is_empty());
    let targets = chosen(indexed(setting, log)?, asked_alone.as_deref()).map_err(|refused| {
        let _ = writeln!(
            log,
            "        → name targets as their files under {TARGETS}/ are named, a comma between, \
             each once"
        );
        failed(log, atomos_error::said(&refused))
    })?;
    if asked_alone.is_some() {
        let _ = writeln!(
            log,
            "        fuzz: the targets {NAMED} names alone: {}",
            targets.join(" ")
        );
    }
    let names: Vec<&str> = targets.iter().map(String::as_str).collect();
    match built(
        setting,
        log,
        asked_alone.is_some().then_some(names.as_slice()),
    ) {
        Ok(result) => result?,
        Err(error) => return Err(failed(log, atomos_error::said(&error))),
    }
    let out = setting.root.join(OUT);
    let table = out.join(TABLE);
    emptied(log, &out, &table, &names)?;
    let programs = setting.build.join("debug");
    let corpus = setting.root.join(crate::replay::CORPUS);
    let mut findings = helper(
        setting,
        log,
        &[
            "measure".as_ref(),
            "--corpus".as_ref(),
            corpus.as_os_str(),
            "--programs".as_ref(),
            programs.as_os_str(),
            "--table".as_ref(),
            table.as_os_str(),
        ],
        &names,
    )?;
    // No table, no target to fuzz: the measurement's failure is said
    // above, where it said one.
    let Ok(text) = std::fs::read_to_string(&table) else {
        if findings == 0 {
            let _ = writeln!(
                log,
                "  FAIL  {HELPER} measure named no failure and wrote no {}",
                table.display()
            );
        }
        return Ok(concluded(log, findings.max(1), 0));
    };
    let read = Table::read(&text);
    let fuzzed = read.fuzzed(&names);
    admitted(setting, log, &fuzzed, seconds)?;
    let (plain, unbuilt) = built_plain(setting, log, &out, &names)?;
    findings += unbuilt;
    let seconds = seconds.to_string();
    findings += helper(
        setting,
        log,
        &[
            "judge".as_ref(),
            "--programs".as_ref(),
            programs.as_os_str(),
            "--plain".as_ref(),
            plain.as_os_str(),
            "--table".as_ref(),
            table.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
            "--root".as_ref(),
            setting.root.as_os_str(),
            "--seconds".as_ref(),
            seconds.as_ref(),
        ],
        &names,
    )?;
    Ok(concluded(log, findings, fuzzed.len()))
}

/// `out` made where it is not, and what an earlier run left in it of every
/// target of `names` gone, and its `table`: the job's failure where one
/// could not be.
fn emptied(log: &mut File, out: &Path, table: &Path, names: &[&str]) -> Result<(), Outcome> {
    std::fs::create_dir_all(out).map_err(|error| {
        failed(
            log,
            format!(
                "{} could not be made: {}",
                out.display(),
                atomos_error::said(&error)
            ),
        )
    })?;
    // What an earlier run left of every target is gone first: its findings
    // and what it said; how each run came out the admission takes away
    // itself before it runs the targets ([`cleared`]).
    let left = names
        .iter()
        .flat_map(|name| [out.join(name), out.join(format!("{name}.log"))])
        .chain([table.to_path_buf()]);
    for path in left {
        let removed = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if let Err(error) = removed
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(failed(
                log,
                format!(
                    "{} could not be removed: {}",
                    path.display(),
                    atomos_error::said(&error)
                ),
            ));
        }
    }
    Ok(())
}

/// The targets the index holds, by their names; the job's failure where
/// it holds none, or could not be read.
fn indexed(setting: &Setting, log: &mut File) -> Result<Vec<String>, Outcome> {
    let tree =
        crate::repository::index(&setting.root, &[crate::replay::TARGETS]).map_err(|error| {
            failed(
                log,
                format!(
                    "the index could not be read: {}",
                    atomos_error::said(&error)
                ),
            )
        })?;
    let (targets, _) = crate::replay::targets(&tree);
    if targets.is_empty() {
        let _ = writeln!(
            log,
            "        → add one under {}, or remove the fuzz workspace",
            crate::replay::TARGETS
        );
        return Err(failed(
            log,
            format!(
                "the index holds no fuzz target: no file under {} (§7)",
                crate::replay::TARGETS
            ),
        ));
    }
    Ok(targets
        .iter()
        .map(|target| target.name.to_owned())
        .collect())
}

/// Every target built instrumented by cargo-afl, into [`BUILD`] -- those
/// `named` alone, each by its name, where any are -- its build said in
/// `log`: `Ok` where it built, the job's outcome where it did not; the
/// error of a cargo that could not be started or waited for.
fn built(
    setting: &Setting,
    log: &mut File,
    named: Option<&[&str]>,
) -> Result<Result<(), Outcome>, std::io::Error> {
    let program = setting
        .within(Program::cargo())
        .args([
            "afl",
            "build",
            "--locked",
            "--manifest-path",
            crate::replay::MANIFEST,
            "--target-dir",
        ])
        .arg(&setting.build)
        .env("RUSTFLAGS", RUSTFLAGS);
    let program = named
        .unwrap_or_default()
        .iter()
        .fold(program, |program, name| program.arg("--bin").arg(name));
    let mut started = program
        .start(log, setting.jobserver.as_ref())
        .map_err(std::io::Error::other)?;
    let within = crate::replay::BUILD_WITHIN;
    let why = match started.wait(&mut Deadline::within(within), Some(&setting.stop))? {
        Waited::Exited(exit) if exit.success() => return Ok(Ok(())),
        Waited::Interrupted(_) | Waited::Stopped => return Ok(Err(Outcome::Cancelled)),
        Waited::Exited(exit) => format!(
            "the fuzz targets do not build instrumented: cargo afl build ended with status {}; \
             what it said is above",
            exit.status()
        ),
        Waited::Overran | Waited::Excess => format!(
            "the fuzz targets' instrumented build ran past {} s and was ended",
            within.as_secs()
        ),
    };
    Ok(Err(failed(log, why)))
}

/// The targets of `names` that saved a crash in `out` built plain, into
/// [`crate::replay::BUILD`], their build said in `log`, for the judge to
/// replay each crash by the plain build as well as by AFL's: the plain
/// programs' directory and no finding where they built or none saved a
/// crash; where their build failed, a directory that holds none -- never
/// the programs an earlier build left -- and the failure, one finding;
/// the job's outcome where it was asked to end.
fn built_plain(
    setting: &Setting,
    log: &mut File,
    out: &Path,
    names: &[&str],
) -> Result<(PathBuf, usize), Outcome> {
    let build = setting.root.join(crate::replay::BUILD);
    let crashed: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| saved_a_crash(&out.join(name)))
        .collect();
    if crashed.is_empty() {
        return Ok((build.join("debug"), 0));
    }
    let mut program = setting
        .within(Program::cargo())
        .args([
            "build",
            "--locked",
            "--manifest-path",
            crate::replay::MANIFEST,
            "--target-dir",
        ])
        .arg(&build);
    for name in &crashed {
        program = program.arg("--bin").arg(name);
    }
    let within = crate::replay::BUILD_WITHIN;
    let waited = program
        .start(log, setting.jobserver.as_ref())
        .map_err(std::io::Error::other)
        .and_then(|mut started| started.wait(&mut Deadline::within(within), Some(&setting.stop)));
    let why = match waited {
        Ok(Waited::Exited(exit)) if exit.success() => return Ok((build.join("debug"), 0)),
        Ok(Waited::Interrupted(_) | Waited::Stopped) => return Err(Outcome::Cancelled),
        Ok(Waited::Exited(exit)) => format!(
            "the fuzz targets that saved a crash do not build plain: cargo ended with status {}; \
             what it said is above",
            exit.status()
        ),
        Ok(Waited::Overran | Waited::Excess) => format!(
            "the plain build of the fuzz targets that saved a crash ran past {} s and was ended",
            within.as_secs()
        ),
        Err(error) => format!(
            "the plain build of the fuzz targets that saved a crash could not be run: {}",
            atomos_error::said(&error)
        ),
    };
    let _ = writeln!(log, "  FAIL  {why}");
    Ok((out.join("no-plain-build"), 1))
}

/// Whether AFL saved a crash in `findings`, a target's directory of its
/// run: a file whose name begins with `id` in the `crashes` of any of its
/// fuzzers.
fn saved_a_crash(findings: &Path) -> bool {
    std::fs::read_dir(findings).is_ok_and(|fuzzers| {
        fuzzers.flatten().any(|fuzzer| {
            std::fs::read_dir(fuzzer.path().join("crashes")).is_ok_and(|crashes| {
                crashes
                    .flatten()
                    .any(|crash| crash.file_name().as_encoded_bytes().starts_with(b"id"))
            })
        })
    })
}

/// [`HELPER`] run with `arguments` and the `targets` after them, what it
/// said on its errors and as its lines written to `log`: how many findings
/// it named, or the job's outcome where it never came to an end of its
/// own.
fn helper(
    setting: &Setting,
    log: &mut File,
    arguments: &[&std::ffi::OsStr],
    targets: &[&str],
) -> Result<usize, Outcome> {
    let answered = setting
        .within(Program::new("python3"))
        .arg("-I")
        .arg(setting.root.join(HELPER))
        .args(arguments)
        .args(targets)
        .until(Arc::clone(&setting.stop))
        .output(HELPER_WITHIN);
    let said = match answered {
        Ok(said) => said,
        Err(supervision::Error::Interrupted { .. } | supervision::Error::Stopped { .. }) => {
            return Err(Outcome::Cancelled);
        }
        Err(error) => return Err(failed(log, atomos_error::said(&error))),
    };
    let _ = log.write_all(&said.errors);
    let lines = heard(&String::from_utf8_lossy(&said.output), said.exit);
    let mut found = 0;
    for line in lines {
        match line {
            Line::Failure { what, action } => {
                found += 1;
                let _ = writeln!(log, "  FAIL  {what}");
                if let Some(action) = action {
                    let _ = writeln!(log, "        → {action}");
                }
            }
            Line::Note(note) => {
                let _ = writeln!(log, "        {note}");
            }
        }
    }
    Ok(found)
}

/// Each of `fuzzed` run by AFL for its share of a campaign of `seconds`
/// ([`share`]), admitted by the processors and the host's free memory
/// ([`crate::admission`]), each run in its control groups where the job
/// runs in the scope the driver started it in ([`laid`]): `Ok` once every
/// run has ended -- how each came out written in [`OUT`], what each held,
/// spent and made kept in the machine's history ([`MEMORY`], [`kept`]) --
/// the job's outcome where the runs could not be laid out or run.
fn admitted(
    setting: &Setting,
    log: &mut File,
    fuzzed: &[(String, u64)],
    seconds: u64,
) -> Result<(), Outcome> {
    if fuzzed.is_empty() {
        return Ok(());
    }
    // What the admission says goes where the job's log is: its standard
    // streams.
    let output = Output::new(false);
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let granted = std::env::var(crate::inputs::JOB_CORES).ok();
    let told = atomos_syscall_process::machine::Told::from_environment();
    let (host, processors) = processors(granted.as_deref(), &told, available)
        .and_then(|granted| Ok((shared(&told, available)?, granted)))
        .map_err(|error| failed(log, atomos_error::said(&error)))?;
    // The machine's history where the run keeps it, under the tier its
    // times are kept in; none outside a run, whose runs keep nothing.
    let memory = std::env::var_os("ATOMOS_CI_HISTORY")
        .filter(|directory| !directory.is_empty())
        .map(|directory| PathBuf::from(directory).join(MEMORY));
    let tier = std::env::var(crate::inputs::KEPT).unwrap_or_default();
    let history = match &memory {
        Some(memory) => admission::memory_kept(memory, &output).ok_or_else(|| {
            failed(
                log,
                format!("{} could not be read, as said above", memory.display()),
            )
        })?,
        None => Vec::new(),
    };
    let fields = history::fields(&history);
    output.note(&said(fuzzed.len(), seconds, (host, processors)));
    let given = share(seconds, fuzzed.len(), host);
    let scope = laid(available, log)?;
    let ran = tests(fuzzed, given);
    let results = setting.root.join(OUT);
    cleared(&results, &ran).map_err(|error| {
        failed(
            log,
            format!(
                "an earlier run's end under {} could not be taken away: {}",
                results.display(),
                atomos_error::said(&error)
            ),
        )
    })?;
    let run = std::env::current_exe()
        .map_err(admission::Error::Driverless)
        .and_then(|driver| {
            let room = admission::room::Host::of(&crate::machine::Kernel::this())
                .map_err(admission::Error::Room)?;
            let placed = admission::placed(&setting.root, &[], &|name| std::env::var_os(name))
                .map_err(admission::Error::Unplaced)?;
            Ok(planned(
                fuzzed,
                (&setting.root, given, processors),
                (driver, room, scope),
                placed,
            ))
        })
        .map_err(|error| failed(log, atomos_error::said(&error)))?;
    let most = admission::run(
        &run,
        ran.clone(),
        |name| estimate(&fields, &tier, name),
        &output,
    )
    .map_err(|error| {
        failed(
            log,
            format!(
                "fuzz: the run of the targets failed: {}",
                atomos_error::said(&error)
            ),
        )
    })?;
    let _ = writeln!(log, "        fuzz: at most {most} target(s) at once");
    let ended = ends(&results, &ran);
    let mut starved = Vec::new();
    for ended in &ended {
        let before = recorded(&fields, &tier, &ended.name);
        output.note(&accounted(ended, given, before));
        if !enough(ended.executions, before) {
            starved.push(ended.name.as_str());
        }
    }
    if let Some(listed) = not_fuzzed_enough(&starved) {
        output.note(&listed);
    }
    let Some(memory) = memory else {
        return Ok(());
    };
    let tree = std::env::var(crate::inputs::TREE).unwrap_or_else(|_| "-".to_owned());
    let when = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for row in kept(&ended, (&tier, &tree), when) {
        history::append(&memory, &row).map_err(|error| failed(log, atomos_error::said(&error)))?;
    }
    Ok(())
}

/// The scope the job runs in, laid for its runs' control groups on a
/// machine of `processors` ([`crate::control_groups::lay`]), where the
/// driver started the job in one of its own ([`unit()`]); none where it runs
/// elsewhere -- `cargo xtask __job fuzz/campaign` by hand -- its runs then in
/// no groups of their own and unmeasured, said in `log`.
fn laid(processors: usize, log: &mut File) -> Result<Option<PathBuf>, Outcome> {
    let Some(processors) = std::num::NonZeroUsize::new(processors) else {
        return Ok(None);
    };
    let own = std::process::id();
    let hierarchy = atomos_syscall_process::control_group::Hierarchy::system();
    match crate::control_groups::lay(&hierarchy, own, processors) {
        Ok(scope) => Ok(Some(scope)),
        Err(crate::control_groups::Error::Foreign { path }) => {
            let _ = writeln!(
                log,
                "        fuzz: {} is no scope the driver started the job in, so its runs are \
                 laid in no groups of their own and what they hold is not measured",
                path.display()
            );
            Ok(None)
        }
        Err(error) => Err(failed(
            log,
            format!(
                "the fuzz runs' scope could not be laid out, and none of them ran: {}",
                atomos_error::said(&error)
            ),
        )),
    }
}

/// The job's outcome by its `findings`, `fuzzed` targets fuzzed, said in
/// `log`.
fn concluded(log: &mut File, findings: usize, fuzzed: usize) -> Outcome {
    let _ = writeln!(
        log,
        "        {fuzzed} fuzz target(s) fuzzed: {findings} finding(s)"
    );
    if findings == 0 {
        Outcome::Passed
    } else {
        Outcome::Failed(format!("{findings} finding(s) of the fuzz stage"))
    }
}

/// `why` written to `log` as the job's failure, and the failure.
fn failed(log: &mut File, why: String) -> Outcome {
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::machine::Told;
    use atomos_syscall_process::supervision::Exit;
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{
        CAMPAIGN, Ended, KEPT, Line, Refused, START_AND_STOP, Table, UNMEASURED, VARIABLES,
        accounted, arguments, campaign, chosen, cleared, ends, enough, estimate, executions, heard,
        kept, not_fuzzed_enough, planned, processors, recorded, said, share, shared, stretched,
        tests, unit,
    };
    use crate::admission::Starts;
    use crate::process::Program;

    /// Verifies: REQ-CI-6174. Technique: partition (a target measured in
    /// the tier, one measured only in another, one never measured).
    /// Oracle: specification: the most of its last runs in the tier, and
    /// [`UNMEASURED`] -- never nothing -- where it has none.
    #[test]
    fn a_target_is_admitted_by_its_last_runs_or_by_the_unmeasured_figure() {
        use crate::admission::need::Need;

        let history = "1\tfeature\tc\t300\tok\tread_a\t-\t-\t-\t-\n\
                       2\tfeature\tc\t500\tok\tread_a\t-\t-\t-\t-\n\
                       3\trelease\tc\t900\tok\tread_b\t-\t-\t-\t-\n";
        let rows = crate::history::fields(history.as_bytes());
        assert_eq!(estimate(&rows, "feature", "read_a"), Need::Measured(500));
        assert_eq!(
            estimate(&rows, "feature", "read_b"),
            Need::Measured(UNMEASURED)
        );
        assert_eq!(
            estimate(&rows, "feature", "read_c"),
            Need::Measured(UNMEASURED)
        );
    }

    /// Verifies: REQ-CI-6174, REQ-CI-435. Technique: boundary values of
    /// the targets around the processors. Oracle: specification: each
    /// target the processor time it had with all of them at once, the
    /// campaign times the processors over the targets, rounded up; the
    /// campaign whole where there are no more targets than processors.
    #[test]
    fn each_target_has_its_share_of_the_campaign_on_a_processor_of_its_own() {
        for (seconds, targets, processors, given) in [
            (120, 519, 64, 15),
            (120, 64, 64, 120),
            (120, 65, 64, 119),
            (120, 3, 64, 120),
            (120, 1, 1, 120),
            (120, 2, 1, 60),
            (3600, 519, 64, 444),
            (120, 0, 0, 120),
            (0, 519, 64, 0),
        ] {
            assert_eq!(
                share(seconds, targets, processors),
                given,
                "{seconds} s, {targets} targets, {processors} processors"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6174, REQ-CI-435. Technique: property over
        /// campaigns, targets, the host's processors and the cores
        /// granted. Oracle: the invariants -- no target is given less of a
        /// processor than it had with all at once on the host's
        /// processors, nor a second more than it needs to; and the rounds
        /// of runs, as many at once as the grant, take the campaign times
        /// the host's processors over the grant, at most one share more
        /// and a second a round -- the campaign itself where the grant is
        /// the host's.
        #[test]
        fn no_target_has_less_and_the_campaign_grows_by_one_share_at_most(
            seconds in 1_u64..10_000,
            targets in 1_usize..2_000,
            host in 1_usize..256,
            granted in 1_usize..256,
        ) {
            let given = share(seconds, targets, host);
            let shared = u64::try_from(host.min(targets)).expect("a count");
            let at_once = u64::try_from(granted.min(targets)).expect("a count");
            let counted = u64::try_from(targets).expect("a count");
            prop_assert!(given * counted >= seconds * shared);
            prop_assert!((given - 1) * counted < seconds * shared);
            prop_assert!(given <= seconds);
            let rounds = counted.div_ceil(at_once);
            let stretched = (seconds * shared).div_ceil(at_once);
            prop_assert!(rounds * given <= stretched + given + rounds);
            if at_once == shared {
                prop_assert!(rounds * given <= seconds + given + rounds);
            }
        }
    }

    /// Verifies: REQ-CI-6174, REQ-CI-358. Technique: decision table over
    /// what is granted and told (the driver's grant, the cores, cargo's
    /// jobs, all, none, a wrong count). Oracle: specification: the cores
    /// the driver's ledger granted the stage, else the machine's as a run
    /// may use it -- the cores told, else the processors available, no more
    /// than cargo's jobs, one at the least.
    #[test]
    fn the_runs_use_the_cores_granted_or_the_machine_s() {
        let told = |cores: Option<&str>, jobs: Option<&str>| Told {
            cores: cores.map(str::to_owned),
            cargo_jobs: jobs.map(str::to_owned),
        };
        let counted = |granted, told: &Told, available| {
            processors(granted, told, available).expect("counted")
        };
        assert_eq!(counted(None, &told(None, None), 64), 64);
        assert_eq!(counted(None, &told(None, Some("48")), 64), 48);
        assert_eq!(counted(None, &told(Some("64"), Some("48")), 64), 64);
        assert_eq!(counted(Some("48"), &told(Some("8"), None), 64), 48);
        assert_eq!(counted(None, &told(None, None), 0), 1);
        assert!(processors(None, &told(Some("none"), None), 64).is_err());
        for wrong in ["0", "all"] {
            let error = processors(Some(wrong), &told(None, None), 64).expect_err("refused");
            assert!(
                atomos_error::said(&error).contains(&format!("ATOMOS_CI_JOB_CORES={wrong}")),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-CI-6174. Technique: equivalence partitioning of what
    /// is named -- nothing, targets in another order, one that is no
    /// target, one twice, an empty name. Oracle: specification: every
    /// target where nothing is named, else those named in their order, and
    /// each wrong name refused, said.
    #[test]
    fn the_targets_named_are_fuzzed_alone_and_a_wrong_name_is_refused() {
        let all = || {
            vec![
                "read_a".to_owned(),
                "read_b".to_owned(),
                "read_c".to_owned(),
            ]
        };
        assert_eq!(chosen(all(), None).expect("all"), all());
        assert_eq!(
            chosen(all(), Some("read_c,read_a")).expect("named"),
            ["read_c", "read_a"]
        );
        assert_eq!(
            chosen(all(), Some("read_a,read_x")),
            Err(Refused::Unknown("read_x".to_owned()))
        );
        assert_eq!(
            chosen(all(), Some("read_b,read_b")),
            Err(Refused::Twice("read_b".to_owned()))
        );
        for empty in ["", "read_a,", ",read_a"] {
            assert_eq!(chosen(all(), Some(empty)), Err(Refused::Empty), "{empty:?}");
        }
        assert_eq!(
            Refused::Unknown("read_x".to_owned()).to_string(),
            "ATOMOS_FUZZ_TARGETS names read_x, which is no fuzz target: no fuzz/targets/read_x.rs"
        );
        assert_eq!(
            Refused::Twice("read_b".to_owned()).to_string(),
            "ATOMOS_FUZZ_TARGETS names read_b twice"
        );
    }

    /// Verifies: REQ-CI-434, REQ-CI-6174. Technique: scenario. Oracle:
    /// specification: AFL run on the target's corpus into its own
    /// directory of `fuzz/out`, with the target's timeout and its share, on
    /// the program the stage built for AFL.
    #[test]
    fn afl_runs_each_target_on_its_corpus_for_its_share() {
        let said: Vec<OsString> = arguments("read_a", 40, 15);
        assert_eq!(
            said,
            [
                "afl",
                "fuzz",
                "-i",
                "fuzz/corpus/read_a",
                "-o",
                "fuzz/out/read_a",
                "-t",
                "40",
                "-V",
                "15",
                "fuzz/target-afl/debug/read_a",
            ]
            .map(OsString::from)
        );
    }

    /// Verifies: REQ-CI-6174. Technique: scenario (two targets on three
    /// processors, laid in a scope, the records placed). Oracle:
    /// specification: as many at once as the processors, the host's free
    /// memory kept beside the reserve, each target's arguments, AFL's
    /// variables before what the stage placed, the results under
    /// `fuzz/out`, each run's deadline its share and the start and stop.
    #[test]
    fn the_run_is_planned_from_the_targets_and_the_processors() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        std::fs::write(
            here.join("meminfo"),
            "MemTotal: 1024 kB\nMemAvailable: 1024 kB\n",
        )
        .expect("written");
        std::fs::write(here.join("cgroup"), "0::/run.scope\n").expect("written");
        // The machine's root, which hands its groups the memory controller,
        // and the process's group, unbounded.
        let group = here.join("groups/run.scope");
        std::fs::create_dir_all(&group).expect("made");
        for controllers in [here.join("groups"), group.clone()] {
            std::fs::write(controllers.join("cgroup.controllers"), "cpu memory pids\n")
                .expect("written");
        }
        std::fs::write(group.join("memory.max"), "max\n").expect("written");
        let kernel = crate::machine::Kernel {
            meminfo: here.join("meminfo"),
            cgroup: here.join("cgroup"),
            groups: here.join("groups"),
            hostname: here.join("hostname"),
            processes: here.join("processes"),
            zoneinfo: here.join("zoneinfo"),
            settings: here.join("settings"),
        };
        let host = crate::admission::room::Host::of(&kernel).expect("read");
        let targets = [("read_a".to_owned(), 40), ("read_b".to_owned(), 60)];
        let records = (crate::run::RECORDS_VARIABLE, OsString::from("/records"));
        let run = planned(
            &targets,
            (Path::new("/r"), 15, 3),
            (
                PathBuf::from("/driver"),
                host,
                Some(PathBuf::from("/scope")),
            ),
            vec![records.clone()],
        );
        assert_eq!(run.jobs, 3);
        assert_eq!(run.kept_free, Some(4096));
        assert_eq!(run.results, Path::new("/r/fuzz/out"));
        assert_eq!(run.directory, Path::new("/r"));
        assert_eq!(run.scope.as_deref(), Some(Path::new("/scope")));
        assert_eq!(
            run.starts,
            Starts::Programs {
                program: PathBuf::from("cargo"),
                arguments: [
                    ("read_a".to_owned(), arguments("read_a", 40, 15)),
                    ("read_b".to_owned(), arguments("read_b", 60, 15)),
                ]
                .into_iter()
                .collect(),
                kept: OsString::from(KEPT),
            }
        );
        let mut told: Vec<(&str, OsString)> = VARIABLES
            .iter()
            .map(|(name, value)| (*name, OsString::from(value)))
            .collect();
        told.push(records);
        assert_eq!(run.placed, told);
        let planned = tests(&targets, 15);
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[1].name, "read_b");
        assert_eq!(
            planned[1].deadline.saturating_sub(START_AND_STOP).as_secs(),
            15
        );
    }

    /// Verifies: REQ-CI-6174. Technique: scenario (more targets than
    /// processors, and fewer). Oracle: specification: the run says each
    /// target's share, the campaign, the processors, how many at once, and
    /// what the host keeps free.
    #[test]
    fn the_run_says_each_share_and_how_many_at_once() {
        assert_eq!(
            said(545, 120, (64, 48)),
            "fuzzing 545 target(s), each 15 s on a processor of its own -- its share of a 120 s \
             campaign on the host's 64 processor(s) -- 48 at once at most, as the 48 core(s) \
             granted the stage hold, each admitted only where the host has free its measured \
             memory beside 4096 MiB"
        );
        assert!(
            said(2, 120, (64, 64)).contains("each 120 s"),
            "{}",
            said(2, 120, (64, 64))
        );
        assert!(
            said(2, 120, (64, 64)).contains("2 at once"),
            "{}",
            said(2, 120, (64, 64))
        );
    }

    /// Verifies: REQ-CI-6174. Technique: boundary values of the grant
    /// around the host's processors. Oracle: specification: the runs take
    /// the campaign times the host's processors over the grant, rounded up
    /// to the second, and the campaign itself where the grant is no smaller
    /// -- the deadline's measure of the stage's runs.
    #[test]
    fn the_runs_take_the_campaign_times_the_host_s_processors_over_the_grant() {
        let seconds = std::time::Duration::from_secs;
        for (campaign, host, granted, taken) in [
            (120, 64, 48, 160),
            (120, 64, 64, 120),
            (120, 48, 64, 120),
            (100, 3, 2, 150),
            (101, 3, 2, 152),
            (120, 64, 0, 7680),
            (0, 64, 48, 0),
        ] {
            assert_eq!(
                stretched(seconds(campaign), (host, granted)),
                seconds(taken),
                "{campaign} s, {host} processors, {granted} granted"
            );
        }
    }

    /// Verifies: REQ-CI-6174. Technique: decision table over what is told
    /// (the cores, cargo's jobs, both, neither, a wrong count) and the
    /// processors available. Oracle: specification: the host's processors
    /// the share is counted on are the cores told, else the processors
    /// available, one at the least; cargo's jobs, which bound the grant,
    /// never shorten a share.
    #[test]
    fn the_share_is_counted_on_the_host_s_processors() {
        let told = |cores: Option<&str>, jobs: Option<&str>| Told {
            cores: cores.map(str::to_owned),
            cargo_jobs: jobs.map(str::to_owned),
        };
        let counted = |told: &Told, available| shared(told, available).expect("counted");
        assert_eq!(counted(&told(None, None), 64), 64);
        assert_eq!(counted(&told(None, Some("48")), 64), 64);
        assert_eq!(counted(&told(Some("8"), Some("4")), 64), 8);
        assert_eq!(counted(&told(None, None), 0), 1);
        let error = shared(&told(Some("none"), None), 64).expect_err("refused");
        assert!(
            atomos_error::said(&error).contains("ATOMOS_CI_CORES=none"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-6174. Technique: partition of what an earlier run
    /// left (an end of a target run now, of a target not run now, none, an
    /// end that cannot be taken away). Oracle: specification: the end of
    /// every target run now is gone before it runs, whatever comes of the
    /// run -- so no earlier run's end is kept as this one's -- the others
    /// are left, and an end that cannot be taken away is said.
    #[test]
    fn an_earlier_run_s_ends_are_gone_before_the_targets_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        for name in ["read_a", "read_c"] {
            std::fs::write(
                here.join(format!("{name}.done")),
                "0 15.000 999 0.000
",
            )
            .expect("written");
        }
        let ran = tests(&[("read_a".to_owned(), 40), ("read_b".to_owned(), 40)], 15);
        cleared(here, &ran).expect("cleared");
        assert!(!here.join("read_a.done").exists(), "run now");
        assert!(here.join("read_c.done").exists(), "not run now");
        assert!(
            ends(here, &ran).is_empty(),
            "nothing of an earlier run kept"
        );
        std::fs::create_dir_all(here.join("read_b.done/held")).expect("made");
        assert!(cleared(here, &ran).is_err(), "a directory in its place");
    }

    /// Verifies: REQ-CI-6174. Technique: partition of how a run came out
    /// (passed and measured, failed and measured, unmeasured, no end
    /// written, an end of no words; AFL's count said or not). Oracle:
    /// specification: a row for each run whose groups measured what it held,
    /// the mebibytes where a time's seconds are, `ok` or `failed` by AFL's
    /// status, under the tier and the tree, with the processor time it spent
    /// and the executions AFL counted where they were; none for the others.
    #[test]
    fn what_each_run_held_spent_and_made_is_kept_for_the_next() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        for (name, done) in [
            ("read_a", "0 15.020 183 0.000 14.250\n"),
            ("read_b", "124 165.000 201 0.000 -\n"),
            ("read_c", "0 15.000 - 0.000 3.000\n"),
            ("read_e", ""),
        ] {
            std::fs::write(here.join(format!("{name}.done")), done).expect("written");
        }
        std::fs::create_dir_all(here.join("read_a/default")).expect("made");
        std::fs::write(
            here.join("read_a/default/fuzzer_stats"),
            "start_time        : 1798000000\nexecs_done        : 91234\n",
        )
        .expect("written");
        let names = ["read_a", "read_b", "read_c", "read_d", "read_e"];
        let ran = tests(&names.map(|name| (name.to_owned(), 40)), 15);
        let ended = ends(here, &ran);
        assert_eq!(
            ended
                .iter()
                .map(|ended| ended.name.as_str())
                .collect::<Vec<_>>(),
            ["read_a", "read_b", "read_c"]
        );
        let rows = kept(&ended, ("feature", "abc"), 1_798_000_000);
        let said: Vec<String> = rows
            .iter()
            .map(|row| {
                format!(
                    "{} {} {} {:?} {:?}",
                    row.name, row.seconds, row.result, row.processor, row.work
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                "read_a 183 ok Some(14.25) Some(91234)",
                "read_b 201 failed None None"
            ]
        );
        assert_eq!(
            (
                rows[0].tier.as_str(),
                rows[0].tree.as_str(),
                rows[0].when.as_str()
            ),
            ("feature", "abc", "1798000000")
        );
    }

    /// Verifies: REQ-CI-6174. Technique: equivalence partitioning of
    /// `fuzzer_stats` (the count among other keys, padded; no count; a
    /// count that is no number). Oracle: specification: the executions are
    /// `execs_done`'s count, none where it says none.
    #[test]
    fn the_executions_are_what_afl_counted_done() {
        assert_eq!(
            executions(
                "run_time          : 15\nexecs_done        : 4021\nexecs_per_sec : 268.07\n"
            ),
            Some(4021)
        );
        assert_eq!(executions("run_time : 15\n"), None);
        assert_eq!(executions("execs_done : many\n"), None);
    }

    /// Verifies: REQ-CI-6174. Technique: decision table over a target's
    /// recorded runs (none; one; more than five, out of order, beside
    /// another target's, another tier's and one without a count) and this
    /// run's count (above half, at half, below half, uncounted). Oracle:
    /// specification: the recorded executions are the median of the last
    /// five counted runs of the target in the tier, the lower of the middle
    /// two; a run is not fuzzed enough below half of them, never where
    /// either is missing, and the list says those, a failure of none.
    #[test]
    fn a_target_below_half_its_recorded_executions_is_listed_not_failed() {
        let lines = [
            "1\tcommit\t-\t183\tok\tread_a\t14.0\t9000\t-\t-",
            "2\tcommit\t-\t183\tok\tread_a\t14.0\t1000\t-\t-",
            "3\tcommit\t-\t183\tok\tread_a\t14.0\t5000\t-\t-",
            "4\tcommit\t-\t183\tok\tread_a\t14.0\t3000\t-\t-",
            "5\tcommit\t-\t183\tok\tread_a\t-\t-\t-\t-",
            "6\tcommit\t-\t183\tok\tread_a\t14.0\t4000\t-\t-",
            "7\tcommit\t-\t183\tok\tread_a\t14.0\t2000\t-\t-",
            "8\tfeature\t-\t183\tok\tread_a\t14.0\t1\t-\t-",
            "9\tcommit\t-\t183\tok\tread_b\t14.0\t1\t-\t-",
            "10\tcommit\t-\t183\tok\tread_c\t14.0\t700\t-\t-",
        ]
        .join("\n");
        let history = crate::history::fields(lines.as_bytes());
        assert_eq!(recorded(&history, "commit", "read_a"), Some(3000));
        assert_eq!(recorded(&history, "commit", "read_c"), Some(700));
        assert_eq!(recorded(&history, "commit", "read_d"), None);
        assert_eq!(recorded(&history, "release", "read_a"), None);
        for (executions, recorded, fuzzed) in [
            (Some(1600), Some(3000), true),
            (Some(1500), Some(3000), true),
            (Some(1499), Some(3000), false),
            (None, Some(3000), true),
            (Some(1), None, true),
        ] {
            assert_eq!(
                enough(executions, recorded),
                fuzzed,
                "{executions:?} of {recorded:?}"
            );
        }
        assert_eq!(not_fuzzed_enough(&[]), None);
        assert_eq!(
            not_fuzzed_enough(&["read_a", "read_c"]).as_deref(),
            Some(
                "fuzz: not fuzzed enough, below half the executions of their last runs -- no \
                 failure, for the nightly campaigns to take first (2 target(s)): read_a read_c"
            )
        );
    }

    /// Verifies: REQ-CI-6174. Technique: partition of what a run's end says
    /// (counted and measured, neither). Oracle: specification: each run
    /// says the executions AFL made and its processor time as a share of a
    /// processor through the seconds it was given, beside what is recorded.
    #[test]
    fn each_run_says_its_executions_and_its_share_of_a_processor() {
        let ended = Ended {
            name: "read_a".to_owned(),
            status: "0".to_owned(),
            peak: Some(183),
            processor: Some(7.5),
            executions: Some(91_234),
        };
        assert_eq!(
            accounted(&ended, 15, Some(180_000)),
            "fuzz: read_a: 91234 execution(s), 7.5 s of the processor, 50 % of a processor \
             through its 15 s; 180000 at the median of its last runs"
        );
        let unsaid = Ended {
            processor: None,
            executions: None,
            ..ended
        };
        assert_eq!(
            accounted(&unsaid, 15, None),
            "fuzz: read_a: no count of its execution(s), its processor time not measured; none \
             recorded before"
        );
    }

    /// Verifies: REQ-CI-435. Technique: boundary value analysis of the
    /// campaign asked (unset, none, one, a number with blanks around it)
    /// and equivalence partitioning of what is no number. Oracle:
    /// specification -- a target is fuzzed for two minutes where nothing
    /// asks otherwise, and a campaign asked is whole seconds above none.
    #[test]
    fn the_campaign_is_two_minutes_unless_whole_seconds_are_asked() {
        assert_eq!(campaign(None), Ok(CAMPAIGN));
        assert_eq!(CAMPAIGN, 120);
        assert_eq!(campaign(Some("1")), Ok(1));
        assert_eq!(campaign(Some(" 3600\n")), Ok(3600));
        for asked in ["0", "", "an hour", "-5", "1.5"] {
            let refused = atomos_error::said(&campaign(Some(asked)).expect_err(asked));
            assert!(
                refused.contains("ATOMOS_FUZZ_SECONDS") && refused.contains(asked),
                "{refused}"
            );
        }
    }

    /// Verifies: REQ-CI-6189. Technique: equivalence partitioning of what a
    /// target's run left (no directory, a fuzzer with no crash, a crash
    /// beside AFL's README, a crash of a second fuzzer). Oracle:
    /// specification -- only a target AFL saved a crash of is built plain
    /// for the judge's replay.
    #[test]
    fn a_target_is_built_plain_only_where_afl_saved_a_crash() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let run = directory.path().join("read_tar");
        assert!(!super::saved_a_crash(&run), "no run, no crash");
        let crashes = run.join("default").join("crashes");
        std::fs::create_dir_all(&crashes).expect("made");
        std::fs::write(crashes.join("README.txt"), "AFL's own").expect("written");
        assert!(!super::saved_a_crash(&run), "AFL's README is no crash");
        std::fs::write(crashes.join("id:000000,sig:06"), "x").expect("written");
        assert!(super::saved_a_crash(&run), "a crash of the first fuzzer");
        let other = directory.path().join("check_password");
        let second = other.join("second").join("crashes");
        std::fs::create_dir_all(other.join("default").join("crashes")).expect("made");
        std::fs::create_dir_all(&second).expect("made");
        assert!(!super::saved_a_crash(&other), "fuzzers with no crash");
        std::fs::write(second.join("id:000001,sig:11"), "x").expect("written");
        assert!(super::saved_a_crash(&other), "a crash of a second fuzzer");
    }

    /// Verifies: REQ-CI-433. Technique: equivalence partitioning of what the
    /// helper says (a failure with its action, one without, a note, a blank
    /// line) and of how it ends (passed, failed naming a finding, failed
    /// naming none) -- the breakers the script held its reading to, a
    /// helper that fails and names nothing and one that names a failure
    /// and what to do. Oracle: specification -- each `FAIL` line a finding,
    /// every other line a note, and a helper that failed silently a finding
    /// of its own.
    #[test]
    fn the_helper_s_failures_are_findings_and_a_silent_failure_is_one() {
        let said = "FAIL\tthe breaker a seed\tits action\nmeasured 3 seeds\n\n\
                    FAIL\ta finding alone\n";
        assert_eq!(
            heard(said, Exit::Code(1)),
            [
                Line::Failure {
                    what: "the breaker a seed".to_owned(),
                    action: Some("its action".to_owned()),
                },
                Line::Note("measured 3 seeds".to_owned()),
                Line::Failure {
                    what: "a finding alone".to_owned(),
                    action: None,
                },
            ]
        );
        assert_eq!(
            heard("all well\n", Exit::Code(0)),
            [Line::Note("all well".to_owned())]
        );
        for (exit, status) in [(Exit::Code(3), 3), (Exit::Signal(9), 137)] {
            assert_eq!(
                heard("a note\n", exit),
                [
                    Line::Note("a note".to_owned()),
                    Line::Failure {
                        what: format!(
                            "fuzz: ci/fuzz-seeds.py ended with status {status} and named \
                             nothing; its error is above"
                        ),
                        action: None,
                    },
                ]
            );
        }
    }

    /// Verifies: REQ-CI-433, REQ-CI-434. Technique: equivalence
    /// partitioning of the table's rows (a timeout, a failing seed, a row
    /// of neither, a target measured and failing, one not measured).
    /// Oracle: specification -- every target with a timeout and no failing
    /// seed is fuzzed, in the order of the targets, with its own timeout.
    #[test]
    fn a_target_is_fuzzed_with_its_timeout_only_where_no_seed_failed() {
        let table = Table::read(
            "timeout\tread_tar\t40\ntimeout\tread_zip\t60\nfailed\tread_zip\ts\n\
             timeout\tread_deb\t20\nsomething\telse\n",
        );
        assert_eq!(
            table.fuzzed(&["read_deb", "read_gone", "read_tar", "read_zip"]),
            [("read_deb".to_owned(), 20), ("read_tar".to_owned(), 40)]
        );
        assert_eq!(
            Table::read("timeout\tread_tar\tforty\n").fuzzed(&["read_tar"]),
            [],
            "a timeout that is no count"
        );
        assert_eq!(Table::read("").fuzzed(&["read_tar"]), []);
    }

    /// Verifies: REQ-CI-432. Technique: inspection of the plan. Oracle:
    /// specification -- the fuzz stage is one job of the driver's own, in
    /// a directory of its own and the run's home.
    #[test]
    fn the_stage_is_one_job_of_the_driver_s_own() {
        assert_eq!(
            crate::plan::own("fuzz/campaign", &[]),
            Some(crate::plan::Work::Fuzz)
        );
        assert!(crate::plan::Work::Fuzz.is_own());
        // The scope the driver starts it in, one the control groups' tree
        // is laid in.
        assert_eq!(unit(7), "--unit=atomos-fuzz-7.scope");
        assert!(crate::control_groups::SCOPE_PREFIXES.contains(&"atomos-fuzz-"));
    }

    /// The helper as the repository holds it.
    const HELPER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/fuzz-seeds.py");

    /// Verifies: REQ-CI-433, REQ-CI-434. Technique: error guessing, the
    /// helper's own breakers -- programs that are fast, slow, slow once,
    /// without end, waiting, waiting for good, failing, killed or missing,
    /// and AFL's runs that ended by their time, with a crash and without,
    /// otherwise, cut short, and of a target with a failing seed. Oracle:
    /// the helper's expectation of each -- each said as it fails, and
    /// nothing else; it says which was said otherwise.
    #[test]
    fn the_helper_measures_and_judges_each_of_its_breakers_as_it_must() {
        let said = Program::new("python3")
            .arg("-I")
            .arg(HELPER)
            .arg("breakers")
            .output(Timeout::Start.duration())
            .expect("the helper ran");
        assert!(
            said.exit.success(),
            "{}{}",
            String::from_utf8_lossy(&said.output),
            String::from_utf8_lossy(&said.errors)
        );
    }
}
