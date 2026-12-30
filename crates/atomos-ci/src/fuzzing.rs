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
//!   under AFL and that nothing in its corpus has started crashing it. All
//!   of them at once rather than one after another: each is a few minutes
//!   of one core, and they do not depend on each other. AFL is run without
//!   its dry run ([`AFL`]): the dry run judges each seed by the clock --
//!   past `-t` it is put aside, past AFL's own timeout without one it ends
//!   the whole run -- and the seeds were judged above, by the processor, in
//!   the same program. A seed of 4 ms of the processor ended its target's
//!   run past 1.25 s of a loaded machine's clock (2026-12-21), the one seed
//!   of 1.9 ms of another target was put aside past a `-t` of 40 ms while
//!   all the runs started at once (2026-12-22): the machine's load decided,
//!   never the code. Each run is held to the campaign and [`SETTLE`] past
//!   it, and how it ended is written beside what it said
//!   (`<target>.status`, 124 where the stage cut it);
//! - **the verdict** on each run ([`HELPER`] `judge`): how AFL ended and
//!   what it saved as a crash. AFL reports a finding by saving it, not by
//!   failing: a stage that only looked at the exit status would pass while
//!   crashes sat on disk. Each crash is replayed outside AFL's fork server,
//!   by the program AFL ran and by the plain build -- built for the targets
//!   that saved one ([`crate::replay::BUILD`]) -- so that a crash of the
//!   fork server alone is said as the harness's, not the input's, and the
//!   reproduction named is one that reproduces it (archreview-r124
//!   R124-6). A plain build that fails is a finding of its own, and the
//!   judge is handed no plain programs then, never ones an earlier build
//!   left.
//!
//! What the helper says is read as the script read it ([`heard`]): each
//! `FAIL\t<what>\t<what to do>` line a finding, every other line a note,
//! and a helper that failed and named nothing a finding of its own -- a
//! helper that ended in an error must not read as seeds that are all well.
//! The helper's own breakers -- programs that are fast, slow, waiting,
//! failing, and AFL's runs that ended every way -- are run by this
//! module's tests, in every gate that runs the crate's tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_syscall_process::supervision::{self, Deadline, Exit, Started, Waited};

use crate::process::Program;
use crate::replay::Setting;
use crate::run::Outcome;

/// The directory the instrumented targets are built into, from the
/// repository's root: one of the stage's own (`plan::need_of`).
pub const BUILD: &str = "fuzz/target-afl";

/// Where the stage writes what AFL's runs left, from the repository's
/// root: a directory a target, what it said (`<target>.log`) and how it
/// ended (`<target>.status`), and the seeds' table ([`TABLE`]).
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

/// How long past its campaign a run of AFL may take to start and to stop:
/// two and a half minutes, which hold the minute its fork server is given
/// to start ([`AFL`]) and its stop.
pub const SETTLE: Duration = Duration::from_secs(150);

/// What the targets are built with: the baseline's processor (decision
/// 0301), which cargo-afl's own `-C target-cpu=native` would otherwise
/// replace.
pub const RUSTFLAGS: &str = "-C target-cpu=x86-64-v3";

/// AFL's environment for a run: `AFL_SKIP_CPUFREQ` because throughput is
/// not what a short run measures, and the alternative is refusing to run on
/// any machine whose governor is on demand -- which is every laptop; no
/// processor of its own chosen (`AFL_NO_AFFINITY`), as all the targets run
/// at once; no dry run (`AFL_NO_STARTUP_CALIBRATION`), whose verdict on a
/// seed is the measurement's, by the processor; and a minute for its fork
/// server to start (`AFL_FORKSRV_INIT_TMOUT`, in ms), not ten times `-t`,
/// which a loaded machine's clock would end.
pub const AFL: [(&str, &str); 4] = [
    ("AFL_SKIP_CPUFREQ", "1"),
    ("AFL_NO_AFFINITY", "1"),
    ("AFL_NO_STARTUP_CALIBRATION", "1"),
    ("AFL_FORKSRV_INIT_TMOUT", "60000"),
];

/// How long the helper may take to measure every seed, or to judge every
/// run: an hour, the stage's own deadline at its ceiling without a
/// campaign (`crate::deadline`), which ends the stage sooner where it is
/// lower. A seed's run is ended by the helper itself, past a second of the
/// processor or ten minutes of the clock.
pub const HELPER_WITHIN: Duration = Duration::from_hours(1);

/// The status a run of AFL is written down with where the stage cut it at
/// its campaign and [`SETTLE`]: `timeout(1)`'s, which the helper's verdict
/// reads as "cut by the stage's clock".
pub const CUT: i32 = 124;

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

/// Why the fuzz stage refuses what it is asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    pub timeouts: BTreeMap<String, String>,
    /// The targets with a failing seed, which are not fuzzed.
    pub failing: BTreeSet<String>,
}

impl Table {
    /// The table `text` holds: rows `timeout\t<target>\t<ms>` and
    /// `failed\t<target>\t<seed>`; any other row is no row of either.
    #[must_use]
    pub fn read(text: &str) -> Self {
        let mut table = Self::default();
        for row in text.lines() {
            let mut columns = row.splitn(3, '\t');
            match (columns.next(), columns.next(), columns.next()) {
                (Some("timeout"), Some(target), Some(ms)) => {
                    table.timeouts.insert(target.to_owned(), ms.to_owned());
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
    pub fn fuzzed<'a>(&'a self, targets: &[&'a str]) -> Vec<(&'a str, &'a str)> {
        targets
            .iter()
            .filter(|target| !self.failing.contains(**target))
            .filter_map(|target| self.timeouts.get(*target).map(|ms| (*target, ms.as_str())))
            .collect()
    }
}

/// The run of AFL over `target`, its timeout `ms`, for `seconds`, as the
/// stage starts it from the repository's root: its corpus in, its
/// findings out in `out`, its program built in `build`.
#[must_use]
pub fn afl(target: &str, ms: &str, seconds: u64, build: &Path, out: &Path) -> Program {
    AFL.iter().fold(
        Program::cargo()
            .args(["afl", "fuzz", "-i"])
            .arg(Path::new(crate::replay::CORPUS).join(target))
            .arg("-o")
            .arg(out.join(target))
            .args(["-t", ms, "-V", &seconds.to_string()])
            .arg(build.join("debug").join(target)),
        |program, (name, value)| program.env(name, value),
    )
}

/// The status a run of AFL is written down with, as it ended: AFL's own,
/// a shell's 128 and the signal where one ended it, [`CUT`] where the
/// stage cut it -- past its time, or past what it may say; none where the job was asked to end while it ran, and the
/// run was ended with it.
#[must_use]
pub fn status(waited: Waited) -> Option<i32> {
    match waited {
        Waited::Exited(exit) => Some(exit.status()),
        Waited::Overran | Waited::Excess => Some(CUT),
        Waited::Interrupted(_) | Waited::Stopped => None,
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
    let names = indexed(setting, log)?;
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    match built(setting, log) {
        Ok(result) => result?,
        Err(error) => return Err(failed(log, atomos_error::said(&error))),
    }
    let out = setting.root.join(OUT);
    let table = out.join(TABLE);
    std::fs::create_dir_all(&out).map_err(|error| {
        failed(
            log,
            format!(
                "{} could not be made: {}",
                out.display(),
                atomos_error::said(&error)
            ),
        )
    })?;
    if let Err(error) = std::fs::remove_file(&table)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(failed(
            log,
            format!(
                "{} could not be removed: {}",
                table.display(),
                atomos_error::said(&error)
            ),
        ));
    }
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
    campaigned(setting, log, &fuzzed, seconds, &out)?;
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

/// Every target built instrumented by cargo-afl, into [`BUILD`], its
/// build said in `log`: `Ok` where it built, the job's outcome where it
/// did not; the error of a cargo that could not be started or waited for.
fn built(setting: &Setting, log: &mut File) -> Result<Result<(), Outcome>, std::io::Error> {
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

/// Each of `fuzzed` run by AFL for `seconds`, all at once, what each said
/// and how it ended written in `out`: `Ok` once every run has ended, the
/// job's outcome where one could not be started or waited for, or the job
/// was asked to end -- every run ended with it then.
fn campaigned(
    setting: &Setting,
    log: &mut File,
    fuzzed: &[(&str, &str)],
    seconds: u64,
    out: &Path,
) -> Result<(), Outcome> {
    let mut running: Vec<(&str, PathBuf, Started)> = Vec::new();
    for (target, ms) in fuzzed {
        let findings = out.join(target);
        if let Err(error) = std::fs::remove_dir_all(&findings)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            ended_all(&mut running);
            return Err(failed(
                log,
                format!(
                    "{} could not be removed: {}",
                    findings.display(),
                    atomos_error::said(&error)
                ),
            ));
        }
        let said = out.join(format!("{target}.log"));
        let started = File::create(&said).and_then(|said| {
            setting
                .within(afl(target, ms, seconds, &setting.build, out))
                .start(&said, None)
                .map_err(std::io::Error::other)
        });
        match started {
            Ok(started) => running.push((target, out.join(format!("{target}.status")), started)),
            Err(error) => {
                ended_all(&mut running);
                return Err(failed(
                    log,
                    format!(
                        "fuzz target \"{target}\"'s run of AFL could not be started: {}",
                        atomos_error::said(&error)
                    ),
                ));
            }
        }
    }
    // One bound for every run, from once they all started.
    let mut deadline = Deadline::within(Duration::from_secs(seconds).saturating_add(SETTLE));
    let mut index = 0;
    while index < running.len() {
        let (target, place, started) = &mut running[index];
        let waited = match started.wait(&mut deadline, Some(&setting.stop)) {
            Ok(waited) => waited,
            Err(error) => {
                let why = format!(
                    "fuzz target \"{target}\"'s run of AFL was not waited for: {}",
                    atomos_error::said(&error)
                );
                ended_all(&mut running);
                return Err(failed(log, why));
            }
        };
        let Some(status) = status(waited) else {
            ended_all(&mut running);
            return Err(Outcome::Cancelled);
        };
        if let Err(error) = std::fs::write(&*place, format!("{status}\n")) {
            let why = format!(
                "{} could not be written: {}",
                place.display(),
                atomos_error::said(&error)
            );
            ended_all(&mut running);
            return Err(failed(log, why));
        }
        index += 1;
    }
    Ok(())
}

/// Every run of `running` asked to end, and ended a grace later where it
/// has not ([`supervision::GRACE`]); reaped: each waited for under a stop
/// already set.
fn ended_all(running: &mut [(&str, PathBuf, Started)]) {
    let stop = supervision::Stop::new();
    stop.set();
    for (_, _, started) in running.iter_mut() {
        let _ = started.wait(&mut Deadline::within(supervision::GRACE), Some(&stop));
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
    use std::ffi::OsStr;
    use std::path::Path;

    use atomos_syscall_process::supervision::{Exit, Waited};
    use atomos_testkit::timeout::Timeout;

    use super::{AFL, CAMPAIGN, CUT, Line, Table, afl, campaign, heard, status};
    use crate::process::Program;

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
            [("read_deb", "20"), ("read_tar", "40")]
        );
        assert_eq!(Table::read("").fuzzed(&["read_tar"]), []);
    }

    /// Verifies: REQ-CI-434. Technique: inspection of the command the stage
    /// starts. Oracle: specification -- AFL runs without its dry run, with
    /// the target's own timeout, for the campaign, from the committed
    /// corpus.
    #[test]
    fn afl_runs_each_target_without_its_dry_run_for_the_campaign() {
        let program = afl(
            "read_tar",
            "40",
            120,
            Path::new("/b/fuzz/target-afl"),
            Path::new("/r/fuzz/out"),
        );
        assert!(
            program.said().ends_with(
                "afl fuzz -i fuzz/corpus/read_tar -o /r/fuzz/out/read_tar -t 40 -V 120 \
                 /b/fuzz/target-afl/debug/read_tar"
            ),
            "{}",
            program.said()
        );
        for (name, value) in AFL {
            assert_eq!(
                program.holds(name).as_deref(),
                Some(OsStr::new(value)),
                "{name}"
            );
        }
    }

    /// Verifies: REQ-CI-434. Technique: equivalence partitioning of how a
    /// run ends. Oracle: the helper's verdict -- its own status, a shell's
    /// for a signal, 124 where the stage cut it; none where the job ended
    /// it.
    #[test]
    fn a_run_is_written_down_by_how_it_ended() {
        assert_eq!(status(Waited::Exited(Exit::Code(0))), Some(0));
        assert_eq!(status(Waited::Exited(Exit::Code(1))), Some(1));
        assert_eq!(status(Waited::Exited(Exit::Signal(6))), Some(134));
        assert_eq!(status(Waited::Overran), Some(CUT));
        assert_eq!(status(Waited::Excess), Some(CUT));
        assert_eq!(CUT, 124);
        assert_eq!(status(Waited::Interrupted(15)), None);
        assert_eq!(status(Waited::Stopped), None);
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
