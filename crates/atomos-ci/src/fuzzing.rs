// SPDX-License-Identifier: Apache-2.0

//! The fuzz stage's runs of AFL, admitted by the machine (§7, §10;
//! REQ-CI-6174): `cargo xtask fuzzing`, which the stage's shell
//! (`ci/legacy.sh`, `stage_fuzz`) asks which targets it fuzzes
//! (`fuzzing targets`: every target, or those `ATOMOS_FUZZ_TARGETS` names)
//! and hands them once their seeds are measured (`fuzzing run`).
//!
//! Every target is run by AFL through the run's one admission of tests
//! ([`crate::admission`]), as the acceptance tests are, each run a test of
//! its own in its control groups where the stage laid them:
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
//!   once in its last five runs in the tier ([`crate::admission::needs`]),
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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::admission::{self, Run, Starts, Test};
use crate::history::{self, Row};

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

/// Why the targets named could not be chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// The targets of the repository at `root`: each file of [`TARGETS`] that
/// ends in `.rs`, by its name without it, in order; none where there is no
/// such directory.
///
/// # Errors
///
/// The directory is there and cannot be read.
pub fn listed(root: &Path) -> Result<Vec<String>, std::io::Error> {
    let entries = match std::fs::read_dir(root.join(TARGETS)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        if let Some(target) = name.to_str().and_then(|name| name.strip_suffix(".rs")) {
            names.push(target.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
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
/// ([`crate::machine::cores`]): `told.cores` (`ATOMOS_CI_CORES`) where it
/// says, or `available`, the processors this process may run on, no more
/// than `told.cargo_jobs` (`CARGO_BUILD_JOBS`) -- never fewer than one.
///
/// # Errors
///
/// A count granted or told that is no number of one or more.
pub fn processors(
    granted: Option<&str>,
    told: &crate::machine::Told,
    available: usize,
) -> Result<usize, crate::machine::Error> {
    match granted {
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|cores| *cores > 0)
            .ok_or_else(|| crate::machine::Error::Cores {
                name: crate::inputs::JOB_CORES,
                value: value.to_owned(),
            }),
        None => crate::machine::cores(told, available),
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
    told: &crate::machine::Told,
    available: usize,
) -> Result<usize, crate::machine::Error> {
    crate::machine::cores(
        &crate::machine::Told {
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

/// A line of standard input: a target, a tab, AFL's timeout of an
/// execution of it in whole milliseconds.
fn target(line: &str) -> Option<(String, u64)> {
    let (name, timeout) = line.split_once('\t')?;
    let timeout = timeout.parse().ok().filter(|timeout| *timeout > 0)?;
    (!name.is_empty() && !name.contains('/')).then(|| (name.to_owned(), timeout))
}

/// The targets of standard input, `listed`, each with AFL's timeout: none
/// where a line is no target, or a target is on two lines -- two runs
/// would fuzz into one directory, and end each other's groups.
fn targets(listed: &str) -> Option<Vec<(String, u64)>> {
    let targets: Vec<(String, u64)> = listed.lines().map(target).collect::<Option<_>>()?;
    let names: BTreeSet<&str> = targets.iter().map(|(name, _)| name.as_str()).collect();
    (names.len() == targets.len()).then_some(targets)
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

/// The executions `target` made in its last [`admission::WINDOW`] runs in
/// `tier` that `history` counts them of, at their median (the lower of the
/// middle two): none where it counts none.
#[must_use]
pub fn recorded(history: &[history::Fields<'_>], tier: &str, target: &str) -> Option<u64> {
    let counted: Vec<u64> = history
        .iter()
        .filter(|row| row.tier == tier.as_bytes() && row.name == target.as_bytes())
        .filter_map(|row| row.work)
        .collect();
    let mut last = counted[counted.len().saturating_sub(admission::WINDOW)..].to_vec();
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

/// What a misused `fuzzing` says.
pub const USAGE: &str = "fuzzing takes targets <root>, or run <memory> <tier> <tree> <scope|-> \
                         <root> <seconds> with each target and AFL's timeout of an execution of \
                         it in milliseconds on standard input, a tab between, a line each, no \
                         target twice";

/// `cargo xtask fuzzing targets <root>`: the targets the stage fuzzes
/// ([`chosen`]), a line each; `cargo xtask fuzzing run <memory> <tier>
/// <tree> <scope|-> <root> <seconds>`: the targets on standard input run by
/// AFL ([`planned`]), admitted by the processors and the host's free
/// memory, each estimated by the history of what its run held in `<memory>`
/// ([`admission::needs`]), or [`UNMEASURED`], what each held kept there
/// ([`kept`]); answers the most that ran at once.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    match arguments {
        [command, root] if command == "targets" => {
            let named = std::env::var(NAMED).ok().filter(|named| !named.is_empty());
            answered_targets(Path::new(root), named.as_deref(), output)
        }
        [command, memory, tier, tree, scope, root, seconds] if command == "run" => {
            let Ok(seconds) = seconds.parse::<u64>() else {
                output.error(USAGE);
                return ExitCode::from(crate::task::USAGE);
            };
            ran(
                (Path::new(memory), tier, tree),
                (scope, Path::new(root), seconds),
                output,
            )
        }
        _ => {
            output.error(USAGE);
            ExitCode::from(crate::task::USAGE)
        }
    }
}

/// The targets of the repository at `root` the stage fuzzes, `named` as
/// [`NAMED`] names them, answered a line each, said where it names any.
fn answered_targets(root: &Path, named: Option<&str>, output: &Output) -> ExitCode {
    let all = match listed(root) {
        Ok(all) => all,
        Err(error) => {
            output.error(&format!(
                "{} could not be read: {}",
                root.join(TARGETS).display(),
                atomos_error::said(&error)
            ));
            return ExitCode::FAILURE;
        }
    };
    match chosen(all, named) {
        Ok(chosen) => {
            if named.is_some() {
                output.note(&format!(
                    "fuzz: the targets {NAMED} names alone: {}",
                    chosen.join(" ")
                ));
            }
            output.answer(
                &chosen
                    .iter()
                    .flat_map(|name| [name.as_str(), "\n"])
                    .collect::<String>(),
            );
            ExitCode::SUCCESS
        }
        Err(refused) => {
            output.error(&refused.to_string());
            ExitCode::FAILURE
        }
    }
}

/// `fuzzing run`: the targets of standard input run, what each held kept
/// in `memory` under `tier` and `tree`, laid in `scope` unless it is `-`,
/// from `root`, for a campaign of `seconds`.
fn ran(
    (memory, tier, tree): (&Path, &str, &str),
    (scope, root, seconds): (&str, &Path, u64),
    output: &Output,
) -> ExitCode {
    let mut listed = String::new();
    let Some(targets) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut listed)
        .ok()
        .and_then(|_| targets(&listed))
    else {
        output.error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let granted = std::env::var(crate::inputs::JOB_CORES).ok();
    let told = crate::machine::Told::from_environment();
    let counted = processors(granted.as_deref(), &told, available)
        .and_then(|granted| Ok((shared(&told, available)?, granted)));
    let (host, processors) = match counted {
        Ok(counted) => counted,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let Some(history) = admission::memory_kept(memory, output) else {
        return ExitCode::FAILURE;
    };
    let fields = history::fields(&history);
    output.note(&said(targets.len(), seconds, (host, processors)));
    let given = share(seconds, targets.len(), host);
    let scope = (scope != "-").then(|| PathBuf::from(scope));
    let ran = tests(&targets, given);
    let results = root.join("fuzz/out");
    if let Err(error) = cleared(&results, &ran) {
        output.error(&format!(
            "an earlier run's end under {} could not be taken away: {}",
            results.display(),
            atomos_error::said(&error)
        ));
        return ExitCode::FAILURE;
    }
    let answered = admission::answered(
        |driver, host| {
            let placed = admission::placed(root, &[], &|name| std::env::var_os(name))
                .map_err(admission::Error::Unplaced)?;
            Ok(planned(
                &targets,
                (root, given, processors),
                (driver, host, scope),
                placed,
            ))
        },
        ran.clone(),
        |name| admission::needs_or(&fields, tier, name, UNMEASURED),
        output,
    );
    let when = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ended = ends(&results, &ran);
    let mut starved = Vec::new();
    for ended in &ended {
        let before = recorded(&fields, tier, &ended.name);
        output.note(&accounted(ended, given, before));
        if !enough(ended.executions, before) {
            starved.push(ended.name.as_str());
        }
    }
    if let Some(listed) = not_fuzzed_enough(&starved) {
        output.note(&listed);
    }
    for row in kept(&ended, (tier, tree), when) {
        if let Err(error) = history::append(memory, &row) {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    }
    answered
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{
        Ended, KEPT, Refused, START_AND_STOP, VARIABLES, accounted, arguments, chosen, cleared,
        ends, enough, executions, kept, listed, not_fuzzed_enough, planned, processors, recorded,
        said, share, shared, stretched, target, targets, tests,
    };
    use crate::admission::Starts;
    use crate::machine::Told;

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

    /// Verifies: REQ-CI-6174. Technique: partition of the targets'
    /// directory (files of targets and others, none there, a file in its
    /// place). Oracle: specification: each `.rs` file's name, in order;
    /// none where there is no directory; an error where it cannot be read.
    #[test]
    fn the_targets_are_the_files_of_the_targets_directory() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        assert_eq!(listed(root).expect("none there"), Vec::<String>::new());
        std::fs::create_dir_all(root.join("fuzz/targets")).expect("made");
        for file in ["read_b.rs", "read_a.rs", "README.md"] {
            std::fs::write(root.join("fuzz/targets").join(file), "").expect("written");
        }
        assert_eq!(listed(root).expect("listed"), ["read_a", "read_b"]);
        let other = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(other.path().join("fuzz")).expect("made");
        std::fs::write(other.path().join("fuzz/targets"), "").expect("a file in its place");
        assert!(listed(other.path()).is_err());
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

    /// Verifies: REQ-CI-6174. Technique: equivalence partitioning of a
    /// line and of the lines. Oracle: specification: a target, a tab, a
    /// whole positive count of milliseconds; a name of no directory; no
    /// target on two lines.
    #[test]
    fn a_line_is_a_target_and_its_timeout_and_no_target_is_on_two() {
        assert_eq!(
            targets("read_a\t40\nread_b\t60\n"),
            Some(vec![("read_a".to_owned(), 40), ("read_b".to_owned(), 60)])
        );
        assert_eq!(targets("read_a\t40\nread_a\t60\n"), None, "twice");
        assert_eq!(targets(""), Some(Vec::new()));
        assert_eq!(target("read_a\t40"), Some(("read_a".to_owned(), 40)));
        for wrong in [
            "read_a",
            "read_a\t",
            "\t40",
            "read_a\t0",
            "read_a\tforty",
            "../a\t40",
        ] {
            assert_eq!(target(wrong), None, "{wrong:?}");
        }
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
}
