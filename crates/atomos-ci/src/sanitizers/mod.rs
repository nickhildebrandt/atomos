// SPDX-License-Identifier: Apache-2.0

//! The `sanitizers` stage: atomos's tests and fuzz targets run under
//! AddressSanitizer and ThreadSanitizer, through the stable toolchain's
//! own targets, on the router's VM, in no tier (decision 0259 §10 and
//! §13; Q-642; roadmap M0.135).
//!
//! The toolchain pinned by `rust-toolchain.toml` distributes a standard
//! library built with each sanitizer as a target of its own,
//! `x86_64-unknown-linux-gnuasan` and `x86_64-unknown-linux-gnutsan`
//! (rust-lang/rust#149644, since 1.95): building for it needs no unstable
//! flag, so that §2 holds (measurement 0182). A target is installed by
//! `cargo xtask setup --for sanitizers` (`rustup target add`), and by a
//! setup for every stage alike; what holds is that no tier runs the stage,
//! so that nothing is linked or run for either target but by it, and no
//! release is built for a target but `x86_64-unknown-linux-gnu`. Stage 2
//! checks what the jobs build for both, compiled to its metadata alone,
//! where a change touches what such a build is made by ([`checked`]).
//!
//! A job a sanitizer, each in its own work:
//!
//! 1. the crates the decision table of [`selection`] chooses, their tests
//!    built for the sanitizer's target into [`BUILD`], then run a crate at
//!    a time, the runtime told to write its reports into a directory of
//!    the crate's (`log_path`);
//! 2. under AddressSanitizer, every fuzz target built for the target and
//!    run once over every input its committed corpus holds, as the
//!    `replay` stage runs them, each in a directory of its own;
//! 3. its breaker ([`Breaker`]): a crate planted by the job, in safe Rust,
//!    whose test of the sanitizer's breaker is built and run as the crates
//!    are and its report looked for -- under AddressSanitizer a recursion
//!    without a bound, a `stack-overflow`; under ThreadSanitizer an
//!    allocation past the runtime's bound, as a data race needs `unsafe`,
//!    which a crate holds only by the owner's grant (D-20261223-0809-4). A
//!    job that sees it not cannot find what it is for, and fails;
//! 4. every report read ([`report::read`]) and judged
//!    ([`report::Report::is_foreign`]): one of Rust's code -- atomos's or a
//!    crate's -- a find, which fails the job, each said as a red test is;
//!    one a foreign library's (a C library of Debian's), said and counted,
//!    no verdict (decision 0259 §10). The job's verdict names each find by
//!    its kind, place and unit (REQ-CI-6236), and is the reason the run's
//!    summary gives for the job (REQ-CI-6235), never a panic one of its
//!    tests says on purpose.
//!
//! What a sanitizer cannot run is said, no verdict: a test that fails with
//! no report of the sanitizer's -- one that lowers the address space,
//! which AddressSanitizer's shadow memory needs whole, or one that hands
//! the target's name to a C compiler, which knows it not -- is stage 2's to
//! judge on the target it is written for; its failed tests are counted by
//! the cause what was said of each names ([`unjudged`]), the unit's and
//! the run's, so that a cause that keeps tests from the sanitizer is seen.
//! A test that asserts what a build for the sanitizer changes judges that
//! build at the test itself -- atomos-syscall's stack probe, which
//! overflows on purpose, leaves the signal to the kernel there -- never by
//! a test left out under the sanitizer or a report silenced by its text.
//!
//! LeakSanitizer is off (`detect_leaks=0`): a leak is no undefined behaviour in Rust
//! (`std::mem::forget` is safe), a child a test forks and ends by `exit(3)`
//! -- atomos-syscall's, so that coverage is counted -- holds only the
//! thread that forked, so that its leak check takes the harness's heap for
//! lost, and the C++ libraries' own allocations at exit are theirs; a
//! process's growth is the long run's to judge (roadmap M0.138). An
//! allocation that fails is a test's to see, as the C library answers it
//! (`allocator_may_return_null=1`).
//!
//! Each run keeps its reports in the results directory the router's jobs
//! keep theirs in ([`results`]: beneath the home, never the work tree),
//! under `sanitizers/<run>/` -- a directory of its own, never one an
//! earlier run wrote -- a directory a unit, and beside a crate's what its
//! tests said, `<crate>.log`, relayed into the job's log once they ended;
//! once it judged them, its finds and its foreign reports in that
//! directory's `finds.tsv`, in the form of the repository's
//! `ci/sanitizer-finds.tsv` ([`finds`]); a line of `sanitizers.tsv`
//! once it ended ([`Recorded`]), `completed` where it ran every unit and
//! wrote its finds; and, red or not, its verdict's line and its counts in
//! its directory's [`VERDICT`]. `cargo xtask __continuous import` reads the two
//! ([`crate::continuous`]).
//!
//! Its rules, as each finding says them (decision 0279's draft of classes,
//! until the registry of rules lands): decision 0259 §10, class T -- the
//! tests and the fuzz targets run under a sanitizer as tests.

pub mod checked;
pub mod report;
pub mod selection;
pub mod unjudged;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_syscall_process::supervision::{self, Stop, Waited};
use jiff::Timestamp;

use self::selection::Sanitizer;
use self::unjudged::Unjudged;
use crate::continuous::campaigns::Ended;
use crate::continuous::import::day_of;
use crate::continuous::sanitizer_record::Recorded;
use crate::continuous::tables::field;
use crate::continuous::tables::sanitizers::{self as finds, Code, Find};
use crate::process::Program;
use crate::run::Outcome;

/// The directory both targets' builds are written to, from the
/// repository's root: one, so that what the host runs -- build scripts,
/// procedural macros -- is built once for both, and the router's disk
/// holds one copy (measured 2026-12-25: 4.3 GB for both targets' builds of
/// the exceptions' tests together, 2.3 GB for one).
pub const BUILD: &str = "target/sanitizers";

/// The results directory a run keeps its reports and its record's line in:
/// the continuous jobs' beneath `home` ([`crate::continuous::results::HOME`]),
/// the one place -- no variable names another, as a job of the driver's own
/// is handed none of the caller's variables of the project's own (the note
/// assurance-r21-1) -- never one beneath the work tree, which its unit may
/// make again and which takes a record with it (the note assurance-r15-3);
/// none where `home` is no absolute path.
#[must_use]
pub fn results(home: Option<&Path>) -> Option<PathBuf> {
    home.filter(|home| home.is_absolute())
        .map(|home| home.join(crate::continuous::results::HOME))
}

/// The record of the runs in the results directory: a line a run that
/// ended.
pub const RECORD: &str = "sanitizers.tsv";

/// The file of a run's directory, beneath the results' home, that keeps
/// how it ended -- its verdict's line, and its counts where its units all
/// ran -- red runs among them, so that they outlive the work tree its log
/// lies in (the note assurance-r15-3; a run evicted on build13 on
/// 2026-12-30 took its counts with its disk).
pub const VERDICT: &str = "verdict.txt";

/// What every cargo the job starts is given: pkg-config's crate takes a
/// build for another target than the host's for a cross build, and
/// refuses to find the host's libraries (measured on 1.101.0 for zstd-sys,
/// libudev-sys and gtk4-sys); a sanitizer's target is the host's own
/// machine and C library, whose libraries are the ones to link.
pub const ENVIRONMENT: [(&str, &str); 1] = [("PKG_CONFIG_ALLOW_CROSS", "1")];

/// The platform whose graph the crates are chosen from: the triple both
/// sanitizers' targets build like, the host's machine and C library, so
/// that an edge another platform alone declares -- `tempfile`'s to
/// `windows-sys` -- binds no crate ([`selection`]).
pub const HOST: &str = "x86_64-unknown-linux-gnu";

/// The planted crate's manifest: a package of no dependency, a workspace
/// of its own.
const PLANTED_MANIFEST: &str = "\
[package]
name = \"planted\"
version = \"0.0.0\"
edition = \"2024\"
publish = false

[workspace]
";

/// The planted crate's lock: itself alone.
const PLANTED_LOCK: &str = "\
version = 4

[[package]]
name = \"planted\"
version = \"0.0.0\"
";

/// The planted crate's library, safe Rust: a recursion with no bound, each
/// frame a kibibyte, and an allocation past what either runtime serves,
/// which its tests enter.
const PLANTED_LIBRARY: &str = "\
#![forbid(unsafe_code)]
//! Defects planted by the sanitizers' job: a recursion with no bound, and
//! an allocation past the runtime's bound.

/// Recurses `depth` times, each frame holding `frame`.
#[must_use]
pub fn descend(depth: u64, frame: [u8; 1024]) -> u64 {
    let frame = std::hint::black_box(frame);
    if depth == 0 {
        0
    } else {
        descend(depth - 1, frame) + u64::from(frame[0])
    }
}

/// Reserves `bytes`, and says how many it holds.
#[must_use]
pub fn reserve(bytes: usize) -> usize {
    let held: Vec<u8> = Vec::with_capacity(bytes);
    held.capacity()
}

#[cfg(test)]
mod breaker {
    #[test]
    fn descends_without_a_bound() {
        std::hint::black_box(super::descend(std::hint::black_box(u64::MAX), [1; 1024]));
    }

    #[test]
    fn asks_past_the_runtime_s_bound() {
        std::hint::black_box(super::reserve(std::hint::black_box(1 << 41)));
    }
}
";

/// A job's breaker: a test of the planted crate, and the report the
/// runtime writes of it -- its kind, and the function it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breaker {
    /// The planted crate's test that enters the defect.
    pub test: &'static str,
    /// The kind the runtime names it by.
    pub kind: &'static str,
    /// The function a frame of the report names.
    pub function: &'static str,
}

impl Breaker {
    /// `sanitizer`'s breaker: under AddressSanitizer the recursion, a
    /// `stack-overflow` the runtime's handler of the fault reports; under
    /// ThreadSanitizer the allocation of 2 TiB, past the 1 TiB both
    /// runtimes serve (`allocation-size-too-big`). Either proves the
    /// runtime is linked, writes where the job reads, and names Rust's
    /// frames -- a symboliser lacking, a frame names a module alone, and
    /// the breaker is unseen (both measured under their targets on
    /// 1.101.0, measurement 0390, runs 6 and 7). Neither proves a crate
    /// under test instrumented, nor a race seen: that needs `unsafe` -- a
    /// read past a buffer, a race -- which a crate holds only by the
    /// owner's grant, and D-20261223-0809-4 admits none.
    #[must_use]
    pub fn of(sanitizer: Sanitizer) -> Self {
        match sanitizer {
            Sanitizer::Address => Self {
                test: "breaker::descends_without_a_bound",
                kind: "stack-overflow",
                function: "planted::descend",
            },
            Sanitizer::Thread => Self {
                test: "breaker::asks_past_the_runtime_s_bound",
                kind: "allocation-size-too-big",
                function: "planted::reserve",
            },
        }
    }
}

/// The bounds a job runs within.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Of the clock, for a build: the tests' of the crates chosen, or the
    /// fuzz targets'.
    pub build: Duration,
    /// Of the clock, for one crate's tests.
    pub tests: Duration,
    /// Of the processor, in whole seconds, for a fuzz target on one input.
    pub processor: u64,
    /// Of the clock, for a fuzz target on one input.
    pub clock: Duration,
}

/// The bounds the stage runs within, from its runs on atomos-build8
/// (measurement 0390), a processor of the router's VM taking 3.5 times as
/// long: the binding users' tests built in 1,581 s of a processor and the
/// fuzz targets in 834 s, about 1.5 and 0.8 hours of one there -- four
/// hours each leave the build room on a VM whose fuzzing and mutants share
/// it. A crate's tests took 430 s of the clock at most (atomos-files,
/// waiting more than computing); an hour is the `affected` stage's bound
/// for a crate's tests. An input runs within twice the replay stage's
/// processor bound -- AddressSanitizer's slowdown is about two (Serebryany
/// et al., USENIX ATC 2012: 73 % on average) -- and its clock bound alike.
pub const BOUNDS: Bounds = Bounds {
    build: Duration::from_hours(4),
    tests: Duration::from_hours(1),
    processor: 2 * crate::replay::PROCESSOR,
    clock: Duration::from_secs(12 * crate::replay::PROCESSOR),
};

/// Where a job runs, and what its programs are given.
#[derive(Debug, Clone)]
pub struct Setting {
    /// The repository's root.
    pub root: PathBuf,
    /// The target the job builds for: the sanitizer's own. A test of the
    /// job's mechanics names the host's, its programs standing in for the
    /// runtime by writing a recorded report where `log_path` says.
    pub target: String,
    /// The results directory ([`results`]); none where `HOME` names no
    /// absolute path, and a run then fails before it runs a unit.
    pub results: Option<PathBuf>,
    /// The cargo every build and run is started with: the one that runs
    /// the driver ([`Program::cargo`]).
    pub cargo: Program,
    /// The symboliser the runtimes start to name a report's frames, found
    /// along `PATH` ([`symboliser`]); none where it is not there.
    pub symboliser: Option<PathBuf>,
    /// Set once the job is asked to end.
    pub stop: Arc<Stop>,
}

impl Setting {
    /// The setting of `sanitizer`'s job over the repository at `root`:
    /// its own target, and the results directory `results`, where one is
    /// set ([`results`]).
    #[must_use]
    pub fn of(sanitizer: Sanitizer, root: &Path, results: Option<PathBuf>) -> Self {
        Self {
            root: root.to_owned(),
            target: sanitizer.target().to_owned(),
            results,
            cargo: Program::cargo(),
            symboliser: std::env::var_os("PATH")
                .and_then(|path| symboliser(&std::env::split_paths(&path).collect::<Vec<_>>())),
            stop: Arc::new(Stop::new()),
        }
    }

    /// The setting of `sanitizer`'s job over the repository at `root` as the
    /// driver starts it, `variable` reading the job's environment: its
    /// results beneath `HOME` ([`results`]), whatever else the caller set.
    #[must_use]
    pub fn of_job(
        sanitizer: Sanitizer,
        root: &Path,
        variable: impl Fn(&'static str) -> Option<OsString>,
    ) -> Self {
        Self::of(
            sanitizer,
            root,
            results(variable("HOME").as_deref().map(Path::new)),
        )
    }

    /// `program` in `directory`, with the job's environment.
    fn within(program: Program, directory: &Path) -> Program {
        ENVIRONMENT
            .iter()
            .fold(program.current_dir(directory), |program, (name, value)| {
                program.env(name, value)
            })
    }

    /// The job's cargo in `directory`, with the job's environment, handed
    /// `arguments` and building for its target into `build`.
    fn cargo(&self, directory: &Path, arguments: &[&str], build: &Path) -> Program {
        Self::within(self.cargo.clone(), directory)
            .args(arguments)
            .arg("--target")
            .arg(&self.target)
            .arg("--target-dir")
            .arg(build)
    }
}

/// The program both runtimes start to name a report's frames: without it
/// a frame is a module and an offset, no function, and the planted
/// breakers go unseen (measurement 0390) -- the package `llvm` of
/// `ci/tools.tsv` brings it.
pub const SYMBOLISER: &str = "llvm-symbolizer";

/// The [`SYMBOLISER`] of the first directory of `path`, the `PATH`'s
/// directories in order, that holds it as a file: the one the runtimes
/// would find there themselves, named to them so that a report's frames
/// are named by the one the machine's list brought; none where no
/// directory holds it.
#[must_use]
pub fn symboliser(path: &[PathBuf]) -> Option<PathBuf> {
    path.iter()
        .map(|directory| directory.join(SYMBOLISER))
        .find(|program| program.is_file())
}

/// The runtime's options for a unit whose reports go to `directory`: an
/// allocation the runtime cannot serve answered as the C library answers
/// it, but for the planted unit, `planted`, whose breaker is that report;
/// and the symboliser it starts, `symboliser`, where the job found one.
#[must_use]
pub fn options(
    sanitizer: Sanitizer,
    directory: &Path,
    planted: bool,
    symboliser: Option<&Path>,
) -> String {
    let path = directory.join("report");
    let null = u8::from(!planted);
    let named = symboliser.map_or_else(String::new, |program| {
        format!(":external_symbolizer_path={}", program.display())
    });
    match sanitizer {
        Sanitizer::Address => format!(
            "log_path={}:detect_leaks=0:allocator_may_return_null={null}{named}",
            path.display()
        ),
        Sanitizer::Thread => format!(
            "log_path={}:allocator_may_return_null={null}{named}",
            path.display()
        ),
    }
}

/// A unit the job ran: a crate's tests, a fuzz target's corpus, the
/// planted crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// Its name: the crate's, `fuzz/<target>`, or `planted`.
    pub name: String,
    /// Its reports' directory, within the run's.
    pub directory: PathBuf,
    /// Whether every program of it ended without a failure; its tests or
    /// inputs that failed with no report are said, no verdict.
    pub passed: bool,
    /// A crate's tests that failed, counted by cause, where it failed; none
    /// for the planted crate and a fuzz target.
    pub unjudged: Option<Unjudged>,
}

/// What a run found, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The finds: a report in atomos's or a Rust crate's code, by the unit
    /// whose programs wrote it.
    pub finds: Vec<(String, report::Report)>,
    /// The reports at a foreign library's code, said, no verdict.
    pub foreign: Vec<(String, report::Report)>,
    /// The breaker asked.
    pub breaker: Breaker,
    /// Whether its report was seen.
    pub seen: bool,
    /// The units that failed with no report, each with its failed tests
    /// counted by cause where it is a crate's.
    pub unreported: Vec<(String, Option<Unjudged>)>,
}

impl Judged {
    /// Nothing judged yet of `sanitizer`'s run.
    #[must_use]
    pub fn of(sanitizer: Sanitizer) -> Self {
        Self {
            finds: Vec::new(),
            foreign: Vec::new(),
            breaker: Breaker::of(sanitizer),
            seen: false,
            unreported: Vec::new(),
        }
    }
}

impl Judged {
    /// How the job came out: failed by its reports of Rust's code -- each
    /// find they make said by its kind, place and unit, once however many
    /// reports say it -- or by its breaker unseen, passed otherwise.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        let mut why = Vec::new();
        if !self.finds.is_empty() {
            let mut named: Vec<String> = Vec::new();
            for (unit, found) in &self.finds {
                let find = format!("{} at {} in {unit}", found.kind, found.place());
                if !named.contains(&find) {
                    named.push(find);
                }
            }
            why.push(format!(
                "{} report(s) of the sanitizer, {} find(s): {}",
                self.finds.len(),
                named.len(),
                named.join(", ")
            ));
        }
        if !self.seen {
            why.push(format!(
                "its breaker unseen: no {} report naming {}, which the job planted, so that the \
                 job cannot find what it is for",
                self.breaker.kind, self.breaker.function
            ));
        }
        if why.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(why.join("; "))
        }
    }
}

impl Judged {
    /// The rows of the run's `finds.tsv` ([`finds`]): each find, of Rust's
    /// code, and each foreign report, once a sanitizer, kind, place and
    /// unit, at `revision`, seen on `day`.
    #[must_use]
    pub fn rows(&self, sanitizer: Sanitizer, revision: &str, day: jiff::civil::Date) -> Vec<Find> {
        let rows: Vec<Find> = self
            .finds
            .iter()
            .map(|found| (Code::Rust, found))
            .chain(self.foreign.iter().map(|found| (Code::Foreign, found)))
            .map(|(code, (unit, found))| Find {
                sanitizer,
                kind: field(&found.kind, finds::NAME),
                place: field(&found.place(), finds::NAME),
                code,
                unit: field(unit, finds::NAME),
                seen: day,
                revision: revision.to_owned(),
                says: field(
                    found.summary.as_deref().unwrap_or(&found.header),
                    finds::SAYS,
                ),
            })
            .collect();
        let mut once = std::collections::BTreeMap::new();
        for row in rows {
            let key = (
                row.sanitizer,
                row.kind.clone(),
                row.place.clone(),
                row.unit.clone(),
            );
            once.entry(key).or_insert(row);
        }
        let mut rows: Vec<Find> = once.into_values().collect();
        rows.sort();
        rows
    }
}

/// A unit's report that could not be read.
#[derive(Debug, thiserror::Error)]
#[error("{} could not be read", path.display())]
pub struct Unread {
    /// The report's file, or the unit's directory.
    pub path: PathBuf,
    /// What the file system answered.
    #[source]
    pub source: std::io::Error,
}

/// The reports of `units`, read from their directories, `root` the
/// checkout's root as their frames name it, judged: the planted unit's
/// report of its breaker seen, and none a find.
///
/// # Errors
///
/// A directory or a report that could not be read.
pub fn judged(sanitizer: Sanitizer, units: &[Unit], root: &str) -> Result<Judged, Unread> {
    let mut judged = Judged::of(sanitizer);
    let runtime = match sanitizer {
        Sanitizer::Address => report::Runtime::Address,
        Sanitizer::Thread => report::Runtime::Thread,
    };
    for unit in units {
        let unread = |path: &Path| {
            let path = path.to_owned();
            move |source| Unread { path, source }
        };
        let mut reports = Vec::new();
        if unit.directory.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(&unit.directory)
                .and_then(|listing| {
                    listing
                        .map(|entry| entry.map(|entry| entry.path()))
                        .collect::<Result<_, _>>()
                })
                .map_err(unread(&unit.directory))?;
            files.sort();
            for file in files {
                let bytes = std::fs::read(&file).map_err(unread(&file))?;
                reports.extend(report::read(&String::from_utf8_lossy(&bytes), root));
            }
        }
        if !unit.passed && reports.is_empty() {
            judged
                .unreported
                .push((unit.name.clone(), unit.unjudged.clone()));
        }
        for found in reports {
            let breaker = unit.name == "planted"
                && found.runtime == runtime
                && found.kind == judged.breaker.kind
                && found
                    .frames
                    .iter()
                    .any(|frame| frame.function.starts_with(judged.breaker.function));
            if breaker {
                judged.seen = true;
            } else if found.is_foreign() {
                judged.foreign.push((unit.name.clone(), found));
            } else {
                judged.finds.push((unit.name.clone(), found));
            }
        }
    }
    Ok(judged)
}

/// The run's directory's name: the sanitizer's word, the revision's first
/// twelve characters and the minute it began, `address-0123456789ab-
/// 20261225T1200`.
#[must_use]
pub fn run_name(sanitizer: Sanitizer, revision: &str, began: Timestamp) -> String {
    format!(
        "{}-{}-{}",
        sanitizer.word(),
        revision.get(..12).unwrap_or(revision),
        began.strftime("%Y%m%dT%H%M")
    )
}

/// A directory of its own made in `runs` for a run named `name`: `name`,
/// or where a run of the same sanitizer and revision began in the same
/// minute, `name-2`, `name-3` -- a run never reads another's reports.
fn fresh(runs: &Path, name: &str) -> Result<String, std::io::Error> {
    std::fs::create_dir_all(runs)?;
    let mut count = 1_u32;
    loop {
        let candidate = if count == 1 {
            name.to_owned()
        } else {
            format!("{name}-{count}")
        };
        match std::fs::create_dir(runs.join(&candidate)) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => count += 1,
            made => return made.map(|()| candidate),
        }
    }
}

/// `sanitizer`'s job over the repository `setting` names, within
/// `bounds`, what it did written to `log`: how it came out.
#[must_use]
pub fn run(sanitizer: Sanitizer, setting: &Setting, mut log: File, bounds: Bounds) -> Outcome {
    let began = Timestamp::now();
    let Some(results) = setting.results.as_deref() else {
        return failed(
            &mut log,
            "the run has no results directory to keep its record in: HOME names no absolute \
             path, and a record beneath the work tree would go with it"
                .to_owned(),
        );
    };
    let revision = match revision(&setting.root) {
        Ok(revision) => revision,
        Err(error) => return failed(&mut log, atomos_error::said(&error)),
    };
    let runs = results.join("sanitizers");
    let name = match fresh(&runs, &run_name(sanitizer, &revision, began)) {
        Ok(name) => name,
        Err(error) => {
            return failed(
                &mut log,
                format!(
                    "the run's directory could not be made in {}: {}",
                    runs.display(),
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let directory = runs.join(&name);
    let _ = writeln!(
        log,
        "        {} over {} at {revision}, its reports in {}",
        report_name(sanitizer),
        setting.target,
        directory.display()
    );
    let ran = units(sanitizer, setting, &directory, &mut log, bounds).and_then(|units| {
        let root = setting.root.display().to_string();
        let judged = judged(sanitizer, &units, &root).map_err(|error| {
            Stopped::Failed(format!(
                "the reports could not be read: {}",
                atomos_error::said(&error)
            ))
        })?;
        let rows = judged.rows(sanitizer, &revision, day_of(Timestamp::now()));
        let file = directory.join(finds::FINDS);
        let unwritten = |error: &dyn std::error::Error| {
            Stopped::Failed(format!(
                "{} could not be written: {}",
                file.display(),
                atomos_error::said(error)
            ))
        };
        let text = finds::write(&rows).map_err(|error| unwritten(&error))?;
        std::fs::write(&file, text).map_err(|error| unwritten(&error))?;
        Ok((units.len(), judged))
    });
    let record = Recorded {
        ended_at: Timestamp::now(),
        revision,
        sanitizer,
        run: name,
        ended: if ran.is_ok() {
            Ended::Completed
        } else {
            Ended::Failed
        },
    };
    // A run the record does not hold is one the import never reads: the
    // job fails, whatever its reports.
    let unrecorded = append(&results.join(RECORD), &record.line())
        .err()
        .map(|error| {
            format!(
                "the run's line could not be added to {RECORD}: {}",
                atomos_error::said(&error)
            )
        });
    let counted = ran
        .as_ref()
        .ok()
        .map(|(units, judged)| counts(judged, *units));
    let outcome = match (ran, unrecorded) {
        (Ok((units, judged)), None) => {
            logged(&mut log, &judged, units);
            judged.outcome()
        }
        (Ok((units, judged)), Some(unrecorded)) => {
            logged(&mut log, &judged, units);
            failed(&mut log, unrecorded)
        }
        (Err(Stopped::Cancelled), _) => Outcome::Cancelled,
        (Err(Stopped::Failed(why)), None) => failed(&mut log, why),
        (Err(Stopped::Failed(why)), Some(unrecorded)) => {
            failed(&mut log, format!("{why}; {unrecorded}"))
        }
    };
    verdict_kept(&mut log, &directory, outcome, counted)
}

/// How the run in `directory` ended, its `outcome` and the units it
/// `counted` where they all ran, kept beside its reports beneath the
/// results' home ([`VERDICT`]): the outcome, or a failure where it could
/// not be written.
fn verdict_kept(
    log: &mut File,
    directory: &Path,
    outcome: Outcome,
    counted: Option<String>,
) -> Outcome {
    let verdict = format!(
        "{}\n{}\n",
        outcome.failure().map_or_else(
            || outcome.word().to_owned(),
            |why| format!("{}: {why}", outcome.word())
        ),
        counted.unwrap_or_else(|| "its units did not all run".to_owned())
    );
    match std::fs::write(directory.join(VERDICT), verdict) {
        Ok(()) => outcome,
        Err(error) => failed(
            log,
            outcome
                .failure()
                .into_iter()
                .chain([format!(
                    "the run's {VERDICT} could not be written: {}",
                    atomos_error::said(&error)
                )])
                .collect::<Vec<_>>()
                .join("; "),
        ),
    }
}

/// The runtime's name a job's reports are written by.
fn report_name(sanitizer: Sanitizer) -> &'static str {
    match sanitizer {
        Sanitizer::Address => report::Runtime::Address.word(),
        Sanitizer::Thread => report::Runtime::Thread.word(),
    }
}

/// Why the units did not all run.
enum Stopped {
    /// The job was asked to end.
    Cancelled,
    /// A step failed, as said.
    Failed(String),
}

/// Every unit of `sanitizer`'s job run, its reports kept in `directory`:
/// the planted crate, the crates chosen, the fuzz targets.
fn units(
    sanitizer: Sanitizer,
    setting: &Setting,
    directory: &Path,
    log: &mut File,
    bounds: Bounds,
) -> Result<Vec<Unit>, Stopped> {
    let mut units = Vec::new();
    let build = setting.root.join(BUILD);
    units.push(planted(sanitizer, setting, directory, &build, log, bounds)?);
    let crates = crates_of(setting)?;
    let tested = selection::tested(sanitizer, &crates);
    let _ = writeln!(
        log,
        "        the tests of {} crate(s) of {}, by the decision table of decision 0259 §10: {}",
        tested.len(),
        crates.len(),
        tested.join(", ")
    );
    if !tested.is_empty() {
        let mut arguments = vec!["test", "--no-run"];
        for name in &tested {
            arguments.extend(["-p", name]);
        }
        built(
            &setting.cargo(&setting.root, &arguments, &build),
            setting,
            log,
            bounds.build,
            "the crates' tests",
        )?;
    }
    for name in &tested {
        let unit = directory.join(name);
        let program = setting
            .cargo(
                &setting.root,
                &["test", "--no-fail-fast", "-p", name],
                &build,
            )
            .env(
                sanitizer.options(),
                options(sanitizer, &unit, false, setting.symboliser.as_deref()),
            );
        // What its tests say is kept beside its reports' directory, and
        // relayed once they ended: its failed tests are counted from it.
        let kept = directory.join(format!("{name}.log"));
        let mut output = File::create(&kept).map_err(|error| unkept(&kept, &error))?;
        let passed = ended(&program, setting, &mut output, bounds.tests, &unit);
        let relayed = std::fs::read(&kept)
            .and_then(|said| log.write_all(&said).map(|()| said))
            .map_err(|error| unkept(&kept, &error));
        // A job asked to end is cancelled, whatever became of the output.
        let passed = passed? == Some(true);
        let said = relayed?;
        units.push(Unit {
            name: name.clone(),
            passed,
            directory: unit,
            unjudged: (!passed).then(|| Unjudged::of(&String::from_utf8_lossy(&said))),
        });
    }
    if sanitizer.fuzzes() {
        units.extend(fuzzed(sanitizer, setting, directory, &build, log, bounds)?);
    }
    Ok(units)
}

/// The crates of the workspace at `setting`'s root as the decision table
/// reads them: cargo's graph for the host's triple ([`HOST`]), and the
/// crates that hold a granted exception.
fn crates_of(setting: &Setting) -> Result<Vec<selection::Crate>, Stopped> {
    let metadata = crate::deps::metadata::asked(
        &setting.root,
        "the workspace",
        &Setting::within(setting.cargo.clone(), &setting.root),
        Some(HOST),
    )
    .map_err(|error| Stopped::Failed(atomos_error::said(&error)))?;
    Ok(selection::crates(
        &metadata,
        &atomos_conformance::exception_crates(),
    ))
}

/// The planted crate written into `build`, the test of `sanitizer`'s
/// breaker run under it, its reports kept in `directory`'s `planted`.
fn planted(
    sanitizer: Sanitizer,
    setting: &Setting,
    directory: &Path,
    build: &Path,
    log: &mut File,
    bounds: Bounds,
) -> Result<Unit, Stopped> {
    let crate_ = build.join("planted");
    let written = std::fs::create_dir_all(crate_.join("src"))
        .and_then(|()| std::fs::write(crate_.join("Cargo.toml"), PLANTED_MANIFEST))
        .and_then(|()| std::fs::write(crate_.join("Cargo.lock"), PLANTED_LOCK))
        .and_then(|()| std::fs::write(crate_.join("src/lib.rs"), PLANTED_LIBRARY));
    if let Err(error) = written {
        return Err(Stopped::Failed(format!(
            "the planted crate could not be written into {}: {}",
            crate_.display(),
            atomos_error::said(&error)
        )));
    }
    let unit = directory.join("planted");
    let program = setting
        .cargo(&crate_, &["test"], &crate_.join("target"))
        .args(["--", Breaker::of(sanitizer).test, "--exact"])
        .env(
            sanitizer.options(),
            options(sanitizer, &unit, true, setting.symboliser.as_deref()),
        );
    Ok(Unit {
        name: "planted".to_owned(),
        passed: ended(&program, setting, log, bounds.build, &unit)? == Some(true),
        directory: unit,
        unjudged: None,
    })
}

/// Every fuzz target built for the job's target and run over its corpus,
/// a unit each.
fn fuzzed(
    sanitizer: Sanitizer,
    setting: &Setting,
    directory: &Path,
    build: &Path,
    log: &mut File,
    bounds: Bounds,
) -> Result<Vec<Unit>, Stopped> {
    let tree = crate::repository::index(
        &setting.root,
        &[crate::replay::TARGETS, crate::replay::CORPUS],
    )
    .map_err(|error| {
        Stopped::Failed(format!(
            "the index could not be read: {}",
            atomos_error::said(&error)
        ))
    })?;
    let (targets, _) = crate::replay::targets(&tree);
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let fuzz = build.join("fuzz");
    let mut arguments = vec!["build", "--manifest-path", crate::replay::MANIFEST];
    for target in &targets {
        arguments.extend(["--bin", target.name]);
    }
    built(
        &setting.cargo(&setting.root, &arguments, &fuzz),
        setting,
        log,
        bounds.build,
        "the fuzz targets",
    )?;
    let mut units = Vec::new();
    for target in &targets {
        let program = fuzz.join(&setting.target).join("debug").join(target.name);
        let unit = directory.join("fuzz").join(target.name);
        let mut passed = true;
        for (index, (_, bytes)) in target.inputs.iter().enumerate() {
            let input = Setting::within(
                crate::replay::bounded(&program, bounds.processor, None),
                &setting.root,
            )
            .env(
                sanitizer.options(),
                options(sanitizer, &unit, false, setting.symboliser.as_deref()),
            )
            .input(bytes.to_vec());
            if let Some(ran) = ended(&input, setting, log, bounds.clock, &unit)? {
                passed &= ran;
            } else {
                // A target past its bound once is past it on each input
                // that drives it into the same loop: it stops here, as the
                // replay stage stops it, its bound judged there.
                passed = false;
                let _ = writeln!(
                    log,
                    "  note  fuzz/{} stops at its first input past its bound, as the replay \
                     stage stops it: {} input(s) of its corpus not run",
                    target.name,
                    target.inputs.len() - index - 1
                );
                break;
            }
        }
        units.push(Unit {
            name: format!("fuzz/{}", target.name),
            directory: unit,
            passed,
            unjudged: None,
        });
    }
    let _ = writeln!(
        log,
        "        {} fuzz target(s) run over their corpora",
        targets.len()
    );
    Ok(units)
}

/// `program`, a build of `what`, run to its end within `within`: `Ok`
/// where it built.
fn built(
    program: &Program,
    setting: &Setting,
    log: &mut File,
    within: Duration,
    what: &str,
) -> Result<(), Stopped> {
    match waited(program, setting, log, within)? {
        Some(exit) if exit.success() => Ok(()),
        Some(exit) => Err(Stopped::Failed(format!(
            "{what} do not build for {}: cargo ended with status {}; what it said is above (is the \
             target installed? cargo xtask setup --for sanitizers)",
            setting.target,
            exit.status()
        ))),
        None => Err(Stopped::Failed(format!(
            "the build of {what} ran past {} s and was ended",
            within.as_secs()
        ))),
    }
}

/// `program`, a unit's tests, run to its end within `within`, its
/// reports' directory `unit` made first: whether it passed, `None` where
/// it ran past its bound and was ended.
fn ended(
    program: &Program,
    setting: &Setting,
    log: &mut File,
    within: Duration,
    unit: &Path,
) -> Result<Option<bool>, Stopped> {
    made(unit)?;
    let ended = waited(program, setting, log, within)?;
    if ended.is_none() {
        let _ = writeln!(
            log,
            "  note  {} ran past its bound of {} s and was ended",
            unit.display(),
            within.as_secs()
        );
    }
    Ok(ended.map(supervision::Exit::success))
}

/// Why what a crate's tests said could not be kept at `path`, or relayed
/// into the job's log from it: the job fails, as one whose reports could
/// not be read does.
fn unkept(path: &Path, error: &std::io::Error) -> Stopped {
    Stopped::Failed(format!(
        "what the tests said could not be kept in {}: {}",
        path.display(),
        atomos_error::said(error)
    ))
}

/// A unit's reports' directory made, where the runtime writes them: it
/// writes none into a directory that is not there.
fn made(unit: &Path) -> Result<(), Stopped> {
    std::fs::create_dir_all(unit).map_err(|error| {
        Stopped::Failed(format!(
            "{} could not be made: {}",
            unit.display(),
            atomos_error::said(&error)
        ))
    })
}

/// `program` started, what it says written to `log`, and waited for
/// within `within` or until the job is asked to end: how it ended, `None`
/// where it ran past `within` and was ended.
fn waited(
    program: &Program,
    setting: &Setting,
    log: &File,
    within: Duration,
) -> Result<Option<supervision::Exit>, Stopped> {
    let waited = program
        .start(log, None)
        .map_err(std::io::Error::other)
        .and_then(|mut started| {
            started.wait(
                &mut atomos_syscall_process::supervision::Deadline::within(within),
                Some(&setting.stop),
            )
        })
        .map_err(|error| Stopped::Failed(atomos_error::said(&error)))?;
    match waited {
        Waited::Exited(exit) => Ok(Some(exit)),
        Waited::Overran | Waited::Excess => Ok(None),
        Waited::Interrupted(_) | Waited::Stopped => Err(Stopped::Cancelled),
    }
}

/// Why the revision `HEAD` names could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unrevised {
    /// Git could not be asked.
    #[error("git could not be asked for the revision of HEAD")]
    Git(#[source] supervision::Error),
    /// Git named none.
    #[error("git names no revision of HEAD: {said}")]
    Unnamed {
        /// What git said.
        said: String,
    },
}

/// The revision `HEAD` names in the repository at `root`.
///
/// # Errors
///
/// Git could not be asked, or named no revision.
fn revision(root: &Path) -> Result<String, Unrevised> {
    let said = Program::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output(Duration::from_mins(1))
        .map_err(Unrevised::Git)?;
    let revision = String::from_utf8_lossy(&said.output).trim().to_owned();
    if said.exit.success() && crate::continuous::is_revision(&revision) {
        Ok(revision)
    } else {
        Err(Unrevised::Unnamed {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// `line` added to the end of the file at `path`, made where it is not.
fn append(path: &Path, line: &str) -> Result<(), std::io::Error> {
    crate::evidence::appended(path, crate::evidence::Absent::Made, line)
}

/// What the run found, written to `log`: each find as a failure, each
/// foreign report and each unit that failed with no report as a note.
fn logged(log: &mut File, judged: &Judged, units: usize) {
    for (unit, found) in &judged.finds {
        let _ = writeln!(log, "  FAIL  {}", said(unit, found));
    }
    let mut notes = String::new();
    for (unit, found) in &judged.foreign {
        let _ = writeln!(
            notes,
            "  note  in a foreign library's code, no verdict (decision 0259 §10): {}",
            said(unit, found)
        );
    }
    for (unit, counted) in &judged.unreported {
        let counted = counted
            .as_ref()
            .map_or_else(String::new, |counted| format!("; {counted}"));
        let _ = writeln!(
            notes,
            "  note  {unit} failed with no report of the sanitizer: stage 2 judges its tests on \
             their own target{counted}"
        );
    }
    let _ = write!(log, "{notes}");
    let _ = writeln!(log, "        {}", counts(judged, units));
}

/// What a run whose `units` all ran came to, counted: its units, its finds,
/// its reports in foreign libraries, its units failed with no report, and
/// whether its breaker was seen.
fn counts(judged: &Judged, units: usize) -> String {
    let mut unjudged = Unjudged::default();
    for counted in judged
        .unreported
        .iter()
        .filter_map(|(_, counted)| counted.as_ref())
    {
        unjudged.add(counted);
    }
    let counted = if unjudged.counts.is_empty() {
        String::new()
    } else {
        format!(" ({unjudged})")
    };
    let breaker = if judged.seen {
        "its breaker seen"
    } else {
        "its breaker unseen"
    };
    format!(
        "{units} unit(s) run: {} find(s), {} report(s) in foreign libraries, {} unit(s) failed \
         with no report{counted}, {breaker}",
        judged.finds.len(),
        judged.foreign.len(),
        judged.unreported.len()
    )
}

/// A report as a line of the log: its runtime, kind and place, the unit
/// and the summary.
#[must_use]
pub fn said(unit: &str, found: &report::Report) -> String {
    let complete = if found.is_complete() {
        ""
    } else {
        ", the report cut short"
    };
    format!(
        "{}: {} at {} in {unit}{complete}: {}",
        found.runtime,
        found.kind,
        found.place(),
        found.summary.as_deref().unwrap_or(&found.header)
    )
}

/// `why` written to `log` as the job's failure, and the failure.
fn failed(log: &mut File, why: String) -> Outcome {
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_syscall_process::supervision::Stop;
    use jiff::Timestamp;

    use super::report::{Report, Runtime};
    use super::{
        BOUNDS, Bounds, Judged, RECORD, SYMBOLISER, Sanitizer, Setting, Unit, VERDICT, fresh,
        judged, logged, options, run, run_name, said, symboliser,
    };
    use crate::continuous::tables::sanitizers::{self as finds, Code};
    use crate::process::Program;
    use crate::run::Outcome;

    /// The host's own target, which a test of the job's mechanics builds
    /// for: its programs stand in for the runtime.
    const HOST: &str = "x86_64-unknown-linux-gnu";

    /// A test of a crate that stands in for a sanitizer's runtime: under
    /// `ASAN_OPTIONS` it writes a report where `log_path` says, of a read
    /// after free in its crate's own source and of a fault on a C
    /// library's own thread, and fails; under `TSAN_OPTIONS` it fails and writes none.
    const STAND_IN: &str = r#"
#[test]
fn stands_in_for_the_runtime() {
    if let Ok(options) = std::env::var("ASAN_OPTIONS") {
        let path = options.split(':').find_map(|option| option.strip_prefix("log_path=")).expect("a log path");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs");
        let report = format!(
            "==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2 bp 0x3 sp 0x4\n    #0 0x5 in atomos_syscall::read {source}:1:1\nSUMMARY: AddressSanitizer: heap-use-after-free {source}:1:1 in atomos_syscall::read\n==8==ERROR: AddressSanitizer: SEGV on unknown address 0x0 (pc 0x1 bp 0x2 sp 0x3 T0)\n    #0 0x5 in g (/lib/x86_64-linux-gnu/libz.so.1+0x10)\n    #1 0x6 in start_thread (/lib/x86_64-linux-gnu/libc.so.6+0x20)\nSUMMARY: AddressSanitizer: SEGV (/lib/x86_64-linux-gnu/libz.so.1+0x10) in g\n"
        );
        std::fs::write(format!("{path}.{}", std::process::id()), report).expect("written");
        let run = std::path::Path::new(path).parent().and_then(std::path::Path::parent).expect("the run's directory");
        match std::env::var("STAND_IN_BREAKS").as_deref() {
            Ok("reading") => std::fs::create_dir(format!("{path}.unreadable")).expect("made"),
            Ok("writing") => std::fs::create_dir(run.join("finds.tsv")).expect("made"),
            Ok("making") => std::fs::write(run.join("fuzz"), "").expect("written"),
            Ok("keeping") => std::fs::remove_file(run.join("atomos-syscall.log")).expect("removed"),
            _ => {}
        }
    }
    panic!("the stand-in's test fails, as a program the runtime aborts does");
}
"#;

    /// A fuzz target that stands in for the runtime on the input `read
    /// after free`, and passes on any other.
    const TARGET: &str = r#"
use std::io::Read as _;
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).expect("read");
    if data == b"hangs" {
        loop {
            std::thread::park();
        }
    }
    if data == b"read after free" {
        let options = std::env::var("ASAN_OPTIONS").expect("options");
        let path = options.split(':').find_map(|option| option.strip_prefix("log_path=")).expect("a log path");
        let report = "==9==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2 bp 0x3 sp 0x4\n    #0 0x5 in read_x::main /r/fuzz/targets/read_x.rs:9:9\nSUMMARY: AddressSanitizer: heap-use-after-free /r/fuzz/targets/read_x.rs:9:9 in read_x::main\n";
        std::fs::write(format!("{path}.{}", std::process::id()), report).expect("written");
        std::process::exit(1);
    }
}
"#;

    /// `text` written at `path` under `root`, its directories made.
    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// Git run in `root`, as a person of the test's own.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=breaker",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}");
    }

    /// The workspace's crates, each by its folder, written whole as the
    /// root manifest writes it, and its name: an exception's and one of no
    /// exception and no binding.
    const MEMBERS: [(&str, &str); 2] = [
        ("crates/atomos-syscall", "atomos-syscall"),
        ("crates/atomos-plain", "atomos-plain"),
    ];

    /// A repository of the test's own: a workspace of an exception's crate,
    /// whose test stands in for the runtime, and a crate of no exception
    /// and no binding; a fuzz workspace of one target with two inputs;
    /// committed.
    fn repository() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        write(
            root,
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-syscall\", \"crates/atomos-plain\"]\n",
        );
        write(
            root,
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"atomos-plain\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"atomos-syscall\"\nversion = \"0.1.0\"\n",
        );
        for (directory, name) in MEMBERS {
            write(
                root,
                &format!("{directory}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            );
            write(
                root,
                &format!("{directory}/src/lib.rs"),
                "pub fn read() {}\n",
            );
        }
        write(root, "crates/atomos-syscall/tests/stand_in.rs", STAND_IN);
        write(
            root,
            "fuzz/Cargo.toml",
            "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [[bin]]\nname = \"read_x\"\npath = \"targets/read_x.rs\"\n",
        );
        write(
            root,
            "fuzz/Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"fuzz\"\nversion = \"0.0.0\"\n",
        );
        write(root, "fuzz/targets/read_x.rs", TARGET);
        write(root, "fuzz/corpus/read_x/plain", "plain");
        write(root, "fuzz/corpus/read_x/after-free", "read after free");
        atomos_testkit::repository::made(root, &[]);
        git(root, &["add", "."]);
        git(
            root,
            &["commit", "-q", "-m", "test: a repository of the test's own"],
        );
        directory
    }

    /// The setting of `sanitizer`'s job over `root` on the host's target,
    /// its results in `results`.
    fn setting(sanitizer: Sanitizer, root: &Path, results: &Path) -> Setting {
        Setting {
            target: HOST.to_owned(),
            ..Setting::of(sanitizer, root, Some(results.to_owned()))
        }
    }

    /// The job run, what it said read back with its outcome.
    fn ran(sanitizer: Sanitizer, setting: &Setting) -> (Outcome, String) {
        ran_within(sanitizer, setting, BOUNDS)
    }

    /// The job run within `bounds`, what it said read back with its
    /// outcome.
    fn ran_within(sanitizer: Sanitizer, setting: &Setting, bounds: Bounds) -> (Outcome, String) {
        let logs = tempfile::tempdir().expect("a directory of the test's own");
        let path = logs.path().join("log");
        let log = std::fs::File::create(&path).expect("a log");
        let outcome = run(sanitizer, setting, log, bounds);
        (outcome, std::fs::read_to_string(&path).expect("the log"))
    }

    /// Verifies: REQ-CI-436, REQ-CI-789, REQ-CI-790. Technique: scenario, end to end on
    /// the host's target, a crate's test and a fuzz target standing in for
    /// the runtime. Oracle: decision 0259 §10's scope and the job's rules:
    /// the exception's crate tested and the plain crate not (the decision
    /// table), a report in atomos's code a find that fails the job, one at a
    /// C library's code said with no verdict, every fuzz target's corpus
    /// run, each run's reports kept under its directory and its line added
    /// to the record; and the breaker, a recursion the host's target has no
    /// runtime to report, unseen -- which fails the job alone.
    #[test]
    fn address_s_job_finds_what_its_programs_report_and_fails_where_its_breaker_is_unseen() {
        let repository = repository();
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let setting = setting(Sanitizer::Address, repository.path(), results.path());
        let (outcome, said) = ran(Sanitizer::Address, &setting);
        let Outcome::Failed(why) = outcome else {
            panic!("the job fails: {said}");
        };
        assert_eq!(
            why,
            "2 report(s) of the sanitizer, 2 find(s): heap-use-after-free at \
             crates/atomos-syscall/src/lib.rs:1 in atomos-syscall, heap-use-after-free at \
             /r/fuzz/targets/read_x.rs:9 in fuzz/read_x; its breaker unseen: no stack-overflow \
             report naming planted::descend, which the job planted, so that the job cannot find \
             what it is for",
            "{said}"
        );
        // What the crate's tests said, relayed into the log and kept.
        assert!(
            said.contains("test stands_in_for_the_runtime ... FAILED"),
            "{said}"
        );
        assert!(said.contains("the tests of 1 crate(s) of 2, by the decision table of decision 0259 §10: atomos-syscall"), "{said}");
        assert!(said.contains("  FAIL  AddressSanitizer: heap-use-after-free at crates/atomos-syscall/src/lib.rs:1 in atomos-syscall: "), "{said}");
        assert!(said.contains("  FAIL  AddressSanitizer: heap-use-after-free at /r/fuzz/targets/read_x.rs:9 in fuzz/read_x: "), "{said}");
        assert!(said.contains("  note  in a foreign library's code, no verdict (decision 0259 §10): AddressSanitizer: SEGV at libz.so.1 in atomos-syscall"), "{said}");
        assert!(
            said.contains("  note  planted failed with no report of the sanitizer"),
            "{said}"
        );
        assert!(
            said.contains("1 fuzz target(s) run over their corpora"),
            "{said}"
        );
        assert!(said.contains("3 unit(s) run: 2 find(s), 1 report(s) in foreign libraries, 1 unit(s) failed with no report, its breaker unseen"), "{said}");
        let record = std::fs::read_to_string(results.path().join(RECORD)).expect("the record");
        let fields: Vec<&str> = record.trim_end().split('\t').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!((fields[2], fields[4]), ("address", "completed"));
        let run = results.path().join("sanitizers").join(fields[3]);
        assert_eq!(
            std::fs::read_to_string(run.join(VERDICT)).expect("the run's verdict"),
            format!(
                "failed: {why}\n3 unit(s) run: 2 find(s), 1 report(s) in foreign libraries, 1 \
                 unit(s) failed with no report, its breaker unseen\n"
            )
        );
        for unit in ["planted", "atomos-syscall", "fuzz/read_x"] {
            assert!(run.join(unit).is_dir(), "{unit}");
        }
        let kept = std::fs::read_to_string(run.join("atomos-syscall.log")).expect("kept");
        assert!(
            kept.contains("test stands_in_for_the_runtime ... FAILED"),
            "{kept}"
        );
        let rows =
            finds::read(&std::fs::read_to_string(run.join(finds::FINDS)).expect("the run's finds"))
                .expect("read");
        let rows: Vec<(Code, &str, &str)> = rows
            .iter()
            .map(|row| (row.code, row.unit.as_str(), row.place.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                (Code::Foreign, "atomos-syscall", "libz.so.1"),
                (Code::Rust, "fuzz/read_x", "/r/fuzz/targets/read_x.rs:9"),
                (
                    Code::Rust,
                    "atomos-syscall",
                    "crates/atomos-syscall/src/lib.rs:1"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-791, REQ-CI-790. Technique: scenario on the host's
    /// target, the stand-in failing with no report under ThreadSanitizer's
    /// options. Oracle: the decision table -- the exception's crate alone,
    /// no fuzz target -- and the job's rules: a unit that failed with no
    /// report said, no verdict; and its breaker, an allocation past the
    /// runtime's bound the host's target has no runtime to report, unseen
    /// -- which fails the job alone.
    #[test]
    fn thread_s_job_runs_the_exceptions_alone_and_fails_where_its_breaker_is_unseen() {
        let repository = repository();
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let setting = setting(Sanitizer::Thread, repository.path(), results.path());
        let (outcome, said) = ran(Sanitizer::Thread, &setting);
        assert_eq!(
            outcome,
            Outcome::Failed(
                "its breaker unseen: no allocation-size-too-big report naming planted::reserve, \
                 which the job planted, so that the job cannot find what it is for"
                    .to_owned()
            ),
            "{said}"
        );
        // Its one test failed with no report, and no cause its output
        // names.
        assert!(
            said.contains(
                "  note  atomos-syscall failed with no report of the sanitizer: stage 2 judges its \
                 tests on their own target; 1 test(s) it could not judge: 1 no cause named\n"
            ),
            "{said}"
        );
        assert!(
            said.contains("2 unit(s) run: 0 find(s), 0 report(s) in foreign libraries, "),
            "{said}"
        );
        assert!(
            said.contains(
                " failed with no report (1 test(s) it could not judge: 1 no cause named), "
            ),
            "{said}"
        );
        assert!(said.contains(", its breaker unseen"), "{said}");
        assert!(!said.contains("fuzz target(s) run"), "{said}");
    }

    /// Verifies: REQ-CI-436. Technique: boundary -- a bound of the clock
    /// below what a unit and a build take -- and equivalence partitioning
    /// of the fuzz workspace as the index holds it: none, and an index that
    /// cannot be read. Oracle: a unit past its bound did not pass, a build
    /// past its bound ends the job saying so, a repository of no fuzz
    /// target runs none, and an index the job cannot read fails it.
    #[test]
    fn a_job_holds_its_bounds_and_reads_its_fuzz_targets_from_the_index() {
        let repository = repository();
        let root = repository.path();
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let tight = Bounds {
            // A bound no build ends within.
            build: Duration::ZERO,
            ..BOUNDS
        };
        let (outcome, said) = ran_within(
            Sanitizer::Thread,
            &setting(Sanitizer::Thread, root, results.path()),
            tight,
        );
        assert_eq!(
            outcome,
            Outcome::Failed("the build of the crates' tests ran past 0 s and was ended".to_owned()),
            "{said}"
        );
        // The planted unit past its bound too, said so.
        assert!(
            said.contains("/planted ran past its bound of 0 s and was ended"),
            "{said}"
        );
        // The index unreadable once the crates' tests ran.
        std::fs::write(root.join(".git/index"), "no index").expect("written");
        let (outcome, said) = ran(
            Sanitizer::Address,
            &setting(Sanitizer::Address, root, results.path()),
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the index could not be read")),
            "{said}"
        );
        // No fuzz target in the index, read again from the commit.
        std::fs::remove_file(root.join(".git/index")).expect("removed");
        git(root, &["read-tree", "HEAD"]);
        git(root, &["rm", "-q", "-r", "--cached", "fuzz"]);
        git(root, &["commit", "-q", "-m", "test: no fuzz target"]);
        let (outcome, said) = ran(
            Sanitizer::Address,
            &setting(Sanitizer::Address, root, results.path()),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
        assert!(said.contains("2 unit(s) run: "), "{said}");
        assert!(!said.contains("fuzz target(s) run"), "{said}");
        // No crate the decision table chooses: the planted crate alone.
        write(
            root,
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-plain\"]\n",
        );
        write(
            root,
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"atomos-plain\"\nversion = \"0.1.0\"\n",
        );
        let (outcome, said) = ran(
            Sanitizer::Thread,
            &setting(Sanitizer::Thread, root, results.path()),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
        assert!(said.contains("the tests of 0 crate(s) of 1"), "{said}");
        assert!(said.contains("1 unit(s) run: "), "{said}");
        // A workspace cargo cannot read.
        write(root, "Cargo.toml", "[workspace\n");
        let (outcome, said) = ran(
            Sanitizer::Thread,
            &setting(Sanitizer::Thread, root, results.path()),
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why)
                if why.starts_with("cargo metadata could not say what the workspace resolves")),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6246. Technique: equivalence partitioning of the
    /// environment the driver's job is started in -- what the driver hands
    /// the job, the caller's variable of the project's own left out as the
    /// driver leaves it out, and the caller's whole environment, that
    /// variable in it. Oracle: specification -- the results beneath `HOME`,
    /// the one place, either way. The breaker: a setting that honours a
    /// variable the job is never handed names a directory no caller can
    /// choose, and the case of the caller's whole environment names it.
    #[test]
    fn the_driver_s_job_keeps_its_results_beneath_home_whatever_the_caller_set() {
        let caller = [
            ("HOME", "/home/a"),
            ("ATOMOS_SANITIZER_RESULTS", "/elsewhere"),
        ];
        let root = Path::new("/work/atomos");
        let kept = Some(std::path::PathBuf::from("/home/a/continuous/results"));
        // What the driver hands the job: the caller's variables but those
        // of the project's own that are no input.
        let handed: Vec<(&str, &str)> = caller
            .into_iter()
            .filter(|(name, _)| !crate::inputs::withheld(std::ffi::OsStr::new(name)))
            .collect();
        assert_eq!(handed, [("HOME", "/home/a")]);
        for environment in [&handed[..], &caller[..]] {
            let setting = Setting::of_job(Sanitizer::Address, root, |name| {
                environment
                    .iter()
                    .find(|(set, _)| *set == name)
                    .map(|(_, value)| (*value).into())
            });
            assert_eq!(setting.results, kept, "{environment:?}");
            assert_eq!(setting.root, root);
        }
        let homeless = Setting::of_job(Sanitizer::Thread, root, |_| None);
        assert_eq!(homeless.results, None);
    }

    /// Verifies: REQ-CI-6246. Technique: scenario -- a run that ends red,
    /// its work tree taken away after its end -- and equivalence
    /// partitioning of where the results are set. Oracle: specification --
    /// the run's line kept beneath the home, where its work tree is not; a
    /// run of no results directory fails before it runs a unit. The
    /// breaker: a record kept beneath the work tree goes with it, and its
    /// line is not there to read.
    #[test]
    fn a_red_run_s_record_outlives_its_work_tree() {
        let home = tempfile::tempdir().expect("a directory of the test's own");
        let kept = home.path().join("continuous/results");
        assert_eq!(super::results(Some(home.path())), Some(kept.clone()));
        assert_eq!(super::results(Some(Path::new(""))), None);
        assert_eq!(super::results(Some(Path::new("home/a"))), None);
        assert_eq!(super::results(None), None);
        let repository = repository();
        let red = Setting {
            cargo: Program::new(home.path().join("no-cargo")),
            ..Setting::of(
                Sanitizer::Address,
                repository.path(),
                super::results(Some(home.path())),
            )
        };
        let (outcome, said) = ran(Sanitizer::Address, &red);
        assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
        repository.close().expect("the work tree taken away");
        let record = std::fs::read_to_string(kept.join(RECORD)).expect("the record, kept");
        let fields: Vec<&str> = record.trim_end().split('\t').collect();
        assert_eq!(fields.len(), 5, "{record}");
        assert_eq!((fields[2], fields[4]), ("address", "failed"), "{record}");
        // How it ended, beside its reports beneath the home.
        let verdict =
            std::fs::read_to_string(kept.join("sanitizers").join(fields[3]).join(VERDICT))
                .expect("the run's verdict, kept");
        let lines: Vec<&str> = verdict.lines().collect();
        assert!(
            lines[0].starts_with("failed: ") && lines[0].contains("no-cargo"),
            "{verdict}"
        );
        assert_eq!(lines[1..], ["its units did not all run"], "{verdict}");
        // A run whose directory is gone by its end -- its cargo takes it
        // away -- fails, saying its verdict went unwritten.
        let tree = self::repository();
        let taking = home.path().join("taking-cargo");
        atomos_testkit::executable::write(
            &taking,
            format!(
                "#!/bin/sh\nrm -r -- '{}'/sanitizers/*/\nexit 101\n",
                kept.display()
            ),
            0o755,
        );
        let (outcome, said) = ran(
            Sanitizer::Thread,
            &Setting {
                cargo: Program::new(&taking),
                ..Setting::of(
                    Sanitizer::Thread,
                    tree.path(),
                    super::results(Some(home.path())),
                )
            },
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.contains("; the run's verdict.txt could not be written: ")),
            "{said}"
        );
        let (outcome, said) = ran(
            Sanitizer::Address,
            &Setting::of(Sanitizer::Address, home.path(), None),
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the run has no results directory")),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of the
    /// ways a job ends before it judges: no revision, no room for its run's
    /// directory, its cargo not to be started, its build failing, its
    /// planted crate not to be written, asked to end. Oracle: a job that
    /// cannot run every unit fails, saying why, or is cancelled -- never a
    /// pass -- and records a run that ended without its units as failed.
    /// Verifies: REQ-CI-6160. Technique: scenario -- the job's cargo a
    /// stand-in that writes down each command line, hands cargo the
    /// question of the workspace's crates and fails every build at once, so
    /// that the planted unit and the crates' tests are started and end.
    /// Oracle: the rule that the driver's cargo holds the lock by its
    /// global `--locked` alone (the review of 6b, finding 8): every command
    /// line holds it once, before the subcommand.
    #[test]
    fn every_cargo_the_job_starts_is_locked_once() {
        let repository = repository();
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let calls = results.path().join("calls");
        let stand_in = results.path().join("cargo");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        atomos_testkit::executable::write(
            &stand_in,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$2\" = metadata ] && exec '{cargo}' \"$@\"\nexit 1\n",
                calls.display()
            ),
            0o755,
        );
        let setting = Setting {
            cargo: Program::cargo_at(&stand_in),
            ..setting(Sanitizer::Thread, repository.path(), results.path())
        };
        let (_, said) = ran(Sanitizer::Thread, &setting);
        let lines = std::fs::read_to_string(&calls).expect("the calls");
        let lines: Vec<&str> = lines.lines().collect();
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("--locked test --no-run"))
                && lines
                    .iter()
                    .any(|line| line.starts_with("--locked test --target")),
            "{lines:?} {said}"
        );
        for line in &lines {
            assert!(
                line.starts_with("--locked ") && line.matches("--locked").count() == 1,
                "{line}"
            );
        }
    }

    #[test]
    fn a_job_that_cannot_run_its_units_fails_saying_why() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        // A repository of no commit: no revision.
        let bare = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(bare.path(), &[]);
        let (outcome, _) = ran(
            Sanitizer::Thread,
            &setting(Sanitizer::Thread, bare.path(), results.path()),
        );
        assert!(
            matches!(outcome, Outcome::Failed(why) if why.starts_with("git names no revision"))
        );
        let repository = repository();
        let root = repository.path();
        // The results directory a file.
        let file = results.path().join("file");
        std::fs::write(&file, "").expect("written");
        let (outcome, _) = ran(Sanitizer::Thread, &setting(Sanitizer::Thread, root, &file));
        assert!(matches!(outcome, Outcome::Failed(why) if why.contains("could not be made")));
        // Its cargo not to be started: neither the planted crate's test nor
        // Cargo's graph.
        for sanitizer in Sanitizer::ALL {
            let absent = Setting {
                cargo: Program::new(results.path().join("no-cargo")),
                ..setting(sanitizer, root, results.path())
            };
            let (outcome, said) = ran(sanitizer, &absent);
            assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
            assert!(said.contains("no-cargo"), "{said}");
        }
        let record = std::fs::read_to_string(results.path().join(RECORD)).expect("the record");
        assert!(
            record.lines().all(|line| line.ends_with("\tfailed")),
            "{record}"
        );
        // A target no compiler knows: the build fails, the target named.
        let unknown = Setting {
            target: "x86_64-unknown-linux-none".to_owned(),
            ..setting(Sanitizer::Thread, root, results.path())
        };
        let (outcome, said) = ran(Sanitizer::Thread, &unknown);
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the crates' tests do not build for x86_64-unknown-linux-none")),
            "{said}"
        );
        // A record that cannot be written: the run is one the import never
        // reads, and the job fails, whether its units ran or not.
        let unrecordable = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(unrecordable.path().join(RECORD)).expect("made");
        let (outcome, said) = ran(
            Sanitizer::Thread,
            &setting(Sanitizer::Thread, root, unrecordable.path()),
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the run's line could not be added to sanitizers.tsv")),
            "{said}"
        );
        assert!(said.contains("unit(s) run: "), "{said}");
        let (outcome, said) = ran(
            Sanitizer::Thread,
            &Setting {
                results: Some(unrecordable.path().to_owned()),
                ..unknown
            },
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.contains(" do not build for x86_64-unknown-linux-none") && why.contains("; the run's line could not be added")),
            "{said}"
        );
        // The planted crate's place a file, where the build before made a
        // directory.
        if root.join(super::BUILD).is_dir() {
            std::fs::remove_dir_all(root.join(super::BUILD)).expect("removed");
        }
        std::fs::create_dir_all(root.join("target")).expect("made");
        std::fs::write(root.join(super::BUILD), "").expect("written");
        let (outcome, _) = ran(
            Sanitizer::Address,
            &setting(Sanitizer::Address, root, results.path()),
        );
        assert!(
            matches!(outcome, Outcome::Failed(why) if why.starts_with("the planted crate could not be written"))
        );
        std::fs::remove_file(root.join(super::BUILD)).expect("removed");
        // Asked to end before it starts a program.
        let stopped = Setting {
            stop: {
                let stop = Stop::new();
                stop.set();
                Arc::new(stop)
            },
            ..setting(Sanitizer::Address, root, results.path())
        };
        assert_eq!(ran(Sanitizer::Address, &stopped).0, Outcome::Cancelled);
    }

    /// A report of `runtime`, of `kind`, whose one frame is `function` at
    /// `file`.
    fn report(runtime: Runtime, kind: &str, function: &str, file: &str) -> Report {
        super::report::read(
            &format!(
                "==1==ERROR: {runtime}: {kind} on address 0x1\n    #0 0x2 in {function} {file}:3:4\nSUMMARY: {runtime}: {kind} {file}:3:4 in {function}\n"
            ),
            "/r",
        )
        .remove(0)
    }

    /// Verifies: REQ-CI-436. Technique: boundary -- a fuzz target's input
    /// past the clock's bound, between an input that ran and one after it.
    /// Oracle: the replay stage's rule -- a target past its bound once is
    /// past it on each input that drives it into the same loop: the job
    /// stops the target there, says so and how many inputs it left, and
    /// gives the unit no verdict.
    #[test]
    fn a_fuzz_target_past_its_bound_stops_at_that_input() {
        let repository = repository();
        let root = repository.path();
        write(root, "fuzz/corpus/read_x/hangs", "hangs");
        git(root, &["add", "fuzz/corpus/read_x/hangs"]);
        git(root, &["commit", "-q", "-m", "test: an input that hangs"]);
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let bounds = Bounds {
            clock: atomos_testkit::timeout::Timeout::Answer.duration(),
            ..BOUNDS
        };
        let (outcome, said) = ran_within(
            Sanitizer::Address,
            &setting(Sanitizer::Address, root, results.path()),
            bounds,
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
        assert!(
            said.contains(
                "  note  fuzz/read_x stops at its first input past its bound, as the replay stage \
                 stops it: 1 input(s) of its corpus not run"
            ),
            "{said}"
        );
        // Its first input's report was read, and the stage went on.
        assert!(said.contains("in fuzz/read_x: "), "{said}");
        assert!(
            said.contains("1 fuzz target(s) run over their corpora"),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of the
    /// ways a run's reports cannot be kept -- a report that cannot be read,
    /// its finds that cannot be written, a unit's directory that cannot be
    /// made -- each brought about by the stand-in once it has written its
    /// report. Oracle: the job fails saying which, and records its run as
    /// failed.
    #[test]
    fn a_job_whose_reports_cannot_be_kept_fails_saying_why() {
        let repository = repository();
        for (breaks, said_why) in [
            ("reading", "the reports could not be read: "),
            ("writing", "finds.tsv could not be written: "),
            ("making", "fuzz/read_x could not be made: "),
            ("keeping", "what the tests said could not be kept in "),
        ] {
            let results = tempfile::tempdir().expect("a directory of the test's own");
            let setting = Setting {
                cargo: Program::cargo().env("STAND_IN_BREAKS", breaks),
                ..setting(Sanitizer::Address, repository.path(), results.path())
            };
            let (outcome, said) = ran(Sanitizer::Address, &setting);
            assert!(
                matches!(&outcome, Outcome::Failed(why) if why.contains(said_why)),
                "{breaks}: {outcome:?} {said}"
            );
            let record = std::fs::read_to_string(results.path().join(RECORD)).expect("the record");
            assert!(
                record.trim_end().ends_with("\tfailed"),
                "{breaks}: {record}"
            );
        }
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of what
    /// the log says of the breaker: seen, unseen. Oracle: the module's log
    /// form.
    #[test]
    fn the_log_says_whether_the_breaker_was_seen() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        for (seen, says) in [(true, "its breaker seen"), (false, "its breaker unseen")] {
            let mut log = std::fs::File::create(&path).expect("a log");
            let judged = Judged {
                seen,
                ..Judged::of(Sanitizer::Address)
            };
            logged(&mut log, &judged, 1);
            let said = std::fs::read_to_string(&path).expect("the log");
            assert!(said.trim_end().ends_with(says), "{said}");
        }
    }

    /// Verifies: REQ-CI-6236. Technique: equivalence partitioning of the
    /// finds -- none, one said by two reports, two at other places -- and
    /// of the units that failed with no report: a crate's, its tests
    /// counted by cause, and the planted crate's, whose are not. Oracle:
    /// the job's verdict names each find by its kind, place and unit once
    /// (assurance-r4-2: the line the job left named none), and the log
    /// says each unit's count and the run's by cause. Escape: ESC-61.
    #[test]
    fn the_verdict_names_each_find_and_the_log_counts_the_unjudged_tests() {
        let stack = report(Runtime::Address, "stack-overflow", "a::descend", "/r/a.rs");
        let freed = report(
            Runtime::Address,
            "heap-use-after-free",
            "b::read",
            "/r/b.rs",
        );
        let judged = Judged {
            finds: vec![
                ("atomos-a".to_owned(), stack.clone()),
                ("atomos-a".to_owned(), stack),
                ("fuzz/read_b".to_owned(), freed),
            ],
            seen: true,
            unreported: vec![
                (
                    "atomos-c".to_owned(),
                    Some(super::Unjudged::of(
                        "     Running tests/w.rs (target/w)\nrunning 1 test\ntest waits ... FAILED\n\
                         failures:\n---- waits stdout ----\nAnswer's bound\n",
                    )),
                ),
                ("planted".to_owned(), None),
            ],
            ..Judged::of(Sanitizer::Address)
        };
        assert_eq!(
            judged.outcome(),
            Outcome::Failed(
                "3 report(s) of the sanitizer, 2 find(s): stack-overflow at a.rs:3 in atomos-a, \
                 heap-use-after-free at b.rs:3 in fuzz/read_b"
                    .to_owned()
            )
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let mut log = std::fs::File::create(&path).expect("a log");
        logged(&mut log, &judged, 4);
        let said = std::fs::read_to_string(&path).expect("the log");
        assert!(
            said.contains(
                "  note  atomos-c failed with no report of the sanitizer: stage 2 judges its tests \
                 on their own target; 1 test(s) it could not judge: 1 a wait past its bound\n  \
                 note  planted failed with no report of the sanitizer: stage 2 judges its tests \
                 on their own target\n"
            ),
            "{said}"
        );
        assert!(
            said.contains(
                "4 unit(s) run: 3 find(s), 0 report(s) in foreign libraries, 2 unit(s) failed \
                 with no report (1 test(s) it could not judge: 1 a wait past its bound), its \
                 breaker seen"
            ),
            "{said}"
        );
        assert_eq!(Judged::of(Sanitizer::Address).finds.len(), 0);
    }

    /// Verifies: REQ-CI-790. Technique: decision table over a report --
    /// its unit, its runtime, its kind, the function it names -- and the
    /// sanitizer. Oracle: each sanitizer's breaker is seen only by its own
    /// report of the planted unit -- AddressSanitizer's stack overflow in
    /// `planted::descend`, ThreadSanitizer's allocation past its bound in
    /// `planted::reserve` -- and any other report is judged as any report.
    #[test]
    fn the_breaker_is_seen_by_its_own_report_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let unit = |name: &str, text: &str| {
            let path = directory.path().join(name);
            std::fs::create_dir_all(&path).expect("made");
            std::fs::write(path.join("report.1"), text).expect("written");
            Unit {
                name: name.to_owned(),
                directory: path,
                passed: false,
                unjudged: None,
            }
        };
        let judge = |sanitizer: Sanitizer, name: &str, text: &str| {
            judged(sanitizer, &[unit(name, text)], "/r").expect("read")
        };
        let address = "==1==ERROR: AddressSanitizer: stack-overflow on address 0x1 (pc 0x2 bp 0x3 sp 0x4 T1)\n    #0 0x5 in planted::descend /r/target/sanitizers/planted/src/lib.rs:9:9\nSUMMARY: AddressSanitizer: stack-overflow /r/target/sanitizers/planted/src/lib.rs:9:9 in planted::descend\n";
        let thread = "==2==ERROR: ThreadSanitizer: requested allocation size 0x20000000000 exceeds maximum supported size of 0x10000000000\n    #0 planted::reserve /r/target/sanitizers/planted/src/lib.rs:20:25 (planted+0x1)\nSUMMARY: ThreadSanitizer: allocation-size-too-big /r/target/sanitizers/planted/src/lib.rs:20:25 in planted::reserve\n";
        let seen = judge(Sanitizer::Address, "planted", address);
        assert!(seen.seen && seen.finds.is_empty() && seen.unreported.is_empty());
        assert_eq!(seen.outcome(), Outcome::Passed);
        let seen = judge(Sanitizer::Thread, "planted", thread);
        assert!(seen.seen && seen.finds.is_empty());
        assert_eq!(seen.outcome(), Outcome::Passed);
        for (sanitizer, name, text) in [
            (
                Sanitizer::Address,
                "planted",
                address.replace("planted::descend", "atomos_x::descend"),
            ),
            (
                Sanitizer::Address,
                "planted",
                address.replace("stack-overflow", "heap-use-after-free"),
            ),
            (Sanitizer::Address, "atomos-x", address.to_owned()),
            (Sanitizer::Address, "planted", thread.to_owned()),
            (Sanitizer::Thread, "planted", address.to_owned()),
            (
                Sanitizer::Thread,
                "planted",
                thread.replace("planted::reserve", "atomos_x::reserve"),
            ),
        ] {
            let unseen = judge(sanitizer, name, &text);
            assert!(!unseen.seen, "{sanitizer:?} {name}: {text}");
            assert_eq!(unseen.finds.len(), 1, "{sanitizer:?} {name}: {text}");
        }
        // A unit's directory that is none: no report, read as such.
        let absent = Unit {
            name: "absent".to_owned(),
            directory: directory.path().join("absent"),
            passed: true,
            unjudged: None,
        };
        assert_eq!(
            judged(Sanitizer::Thread, &[absent], "/r").expect("read"),
            Judged::of(Sanitizer::Thread)
        );
        // A report that is no file of a directory cannot be read.
        let file = Unit {
            name: "file".to_owned(),
            directory: directory.path().join("planted").join("report.1"),
            passed: true,
            unjudged: None,
        };
        assert_eq!(
            judged(Sanitizer::Thread, std::slice::from_ref(&file), "/r").expect("read"),
            Judged::of(Sanitizer::Thread)
        );
        let unreadable = Unit {
            directory: directory.path().join("planted"),
            ..file
        };
        std::fs::create_dir(directory.path().join("planted").join("report.2")).expect("made");
        let error = judged(Sanitizer::Thread, &[unreadable], "/r").expect_err("a directory");
        assert!(
            atomos_error::said(&error).contains("planted/report.2 could not be read"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of the
    /// `PATH`'s directories: none holding the symboliser, one holding it,
    /// two holding it -- the first's found, as the runtimes' own search finds
    /// it -- and one holding a directory of its name, which is no program.
    /// Oracle: the runtimes' search of the `PATH` for `llvm-symbolizer`
    /// (measurement 0390), and `ci/tools.tsv`'s row `llvm`, which brings it.
    #[test]
    fn the_symboliser_is_the_first_the_path_holds() {
        let place = tempfile::tempdir().expect("a directory of the test's own");
        let [empty, first, second, named] =
            ["empty", "first", "second", "named"].map(|name| place.path().join(name));
        for directory in [&empty, &first, &second, &named] {
            std::fs::create_dir(directory).expect("made");
        }
        std::fs::write(first.join(SYMBOLISER), "").expect("written");
        std::fs::write(second.join(SYMBOLISER), "").expect("written");
        std::fs::create_dir(named.join(SYMBOLISER)).expect("made");
        assert_eq!(symboliser(&[]), None);
        assert_eq!(symboliser(&[empty.clone(), named.clone()]), None);
        assert_eq!(
            symboliser(&[empty.clone(), named, second.clone(), first.clone()]),
            Some(second.join(SYMBOLISER))
        );
        assert_eq!(
            symboliser(&[first.clone(), second]),
            Some(first.join(SYMBOLISER))
        );
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of the
    /// options, the names and the record's lines. Oracle: the runtimes'
    /// documented flags (`log_path`, `detect_leaks`,
    /// `allocator_may_return_null`, `external_symbolizer_path`) and the
    /// results' layout the module states.
    #[test]
    fn the_runtime_s_options_and_the_run_s_names_are_as_the_layout_states() {
        let unit = Path::new("/results/sanitizers/run/atomos-syscall");
        assert_eq!(
            options(Sanitizer::Address, unit, false, None),
            "log_path=/results/sanitizers/run/atomos-syscall/report:detect_leaks=0:allocator_may_return_null=1"
        );
        assert_eq!(
            options(Sanitizer::Thread, unit, true, None),
            "log_path=/results/sanitizers/run/atomos-syscall/report:allocator_may_return_null=0"
        );
        let found = Some(Path::new("/usr/bin/llvm-symbolizer"));
        assert_eq!(
            options(Sanitizer::Address, unit, false, found),
            "log_path=/results/sanitizers/run/atomos-syscall/report:detect_leaks=0:allocator_may_return_null=1:external_symbolizer_path=/usr/bin/llvm-symbolizer"
        );
        assert_eq!(
            options(Sanitizer::Thread, unit, true, found),
            "log_path=/results/sanitizers/run/atomos-syscall/report:allocator_may_return_null=0:external_symbolizer_path=/usr/bin/llvm-symbolizer"
        );
        let began: Timestamp = "2026-12-25T12:00:30Z".parse().expect("a time");
        assert_eq!(
            run_name(
                Sanitizer::Thread,
                "0123456789abcdef0123456789abcdef01234567",
                began
            ),
            "thread-0123456789ab-20261225T1200"
        );
        assert_eq!(
            run_name(Sanitizer::Address, "0123", began),
            "address-0123-20261225T1200"
        );
        // A run of the same name later in the minute: a directory of its own.
        let runs = tempfile::tempdir().expect("a directory of the test's own");
        let made: Vec<String> = (0..3)
            .map(|_| {
                fresh(
                    &runs.path().join("sanitizers"),
                    "address-0123-20261225T1200",
                )
                .expect("made")
            })
            .collect();
        assert_eq!(
            made,
            [
                "address-0123-20261225T1200",
                "address-0123-20261225T1200-2",
                "address-0123-20261225T1200-3"
            ]
        );
        let cut = super::report::read(
            "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n",
            "/r",
        );
        assert_eq!(
            said("atomos-a", &cut[0]),
            "AddressSanitizer: SEGV at unknown in atomos-a, the report cut short: SEGV on unknown address 0x0"
        );
        let found = report(
            Runtime::Address,
            "double-free",
            "atomos_a::f",
            "/r/crates/atomos-a/src/lib.rs",
        );
        assert_eq!(
            said("atomos-a", &found),
            "AddressSanitizer: double-free at crates/atomos-a/src/lib.rs:3 in atomos-a: double-free crates/atomos-a/src/lib.rs:3:4 in atomos_a::f"
        );
        // The run's finds: a report once a kind, place and unit, however
        // many of its programs wrote it, of whichever code -- a find first;
        // one cut short says its header.
        let judged = Judged {
            finds: vec![
                ("atomos-a".to_owned(), found.clone()),
                ("atomos-a".to_owned(), found.clone()),
            ],
            foreign: vec![
                ("atomos-b".to_owned(), cut[0].clone()),
                ("atomos-a".to_owned(), found),
            ],
            ..Judged::of(Sanitizer::Address)
        };
        let day = "2026-12-25".parse().expect("a day");
        let rows: Vec<String> = judged
            .rows(Sanitizer::Address, "0123456", day)
            .iter()
            .map(|find| find.line().expect("a line"))
            .collect();
        assert_eq!(
            rows,
            [
                "address\tSEGV\tunknown\tforeign\tatomos-b\t2026-12-25\t0123456\tSEGV on unknown address 0x0\n",
                "address\tdouble-free\tcrates/atomos-a/src/lib.rs:3\trust\tatomos-a\t2026-12-25\t0123456\tdouble-free crates/atomos-a/src/lib.rs:3:4 in atomos_a::f\n",
            ]
        );
    }

    // Requirement: the sanitizers' targets' check is a job of the driver's
    // own (REQ-CI-6198). Technique: scenario -- a repository of no commit,
    // then a manifest cargo cannot read added. Oracle: specification --
    // nothing a build for the sanitizers' targets is made by changed, so it
    // passes, counts no work and says so in its log; the manifest is checked,
    // and fails as cargo's graph of it does.
    #[test]
    fn the_sanitizers_targets_check_is_a_job_of_the_driver_s_own() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let repository = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(repository.path(), &[]);
        let within = crate::task::Within {
            tier: crate::model::Tier::Feature,
            strict: false,
            run: directory.path().join("run"),
            history: directory.path().join("history"),
            driver: std::path::PathBuf::from("/driver"),
            base: None,
            handed: crate::base::Handed::default(),
            cores: None,
            record: None,
            built_only: false,
        };
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let (outcome, counted) = crate::task::ran(
            &crate::plan::Work::SanitizerTargets,
            repository.path(),
            log,
            &within,
        );
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(counted, None);
        let said = std::fs::read_to_string(directory.path().join("log")).expect("said");
        assert!(
            said.contains("nothing a build for the sanitizers' targets is made by changed since"),
            "{said}"
        );
        // A manifest the change brings is checked: one cargo cannot read fails
        // as cargo's graph of it does.
        std::fs::write(repository.path().join("Cargo.toml"), "no manifest [").expect("written");
        let added = atomos_testkit::run::Run::new("git")
            .args(["add", "Cargo.toml"])
            .current_dir(repository.path())
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("git asked");
        assert!(added.status.success());
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let (outcome, _) = crate::task::ran(
            &crate::plan::Work::SanitizerTargets,
            repository.path(),
            log,
            &within,
        );
        assert!(
            outcome.failure().is_some_and(
                |why| why.starts_with("cargo metadata could not say what the workspace")
            ),
            "{outcome:?}"
        );
    }
}
