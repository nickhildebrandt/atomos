// SPDX-License-Identifier: Apache-2.0

//! The replay stage's job: every fuzz target built as cargo builds it, and
//! run once over every input its committed corpus holds -- through the
//! target's standard-input entry point, without AFL, so that a crash or a
//! hang is an ordinary regression test's failure and no new input is made
//! (§7, decision 0059: "a fixed test, not fuzzing"). The gates run it in
//! stages 2 and 3; fuzzing itself stays the router's (`fuzz`, in no tier).
//!
//! What it holds, each a finding of its own, and all of them said:
//!
//! - every file of `fuzz/targets/` is a target cargo builds by its name --
//!   the build names each, so one that `fuzz/Cargo.toml` does not declare
//!   fails it, and no program an earlier build left is run in its place;
//! - every target has a committed corpus, and every corpus is a target's;
//! - every input of a target's corpus, as the index holds it, runs to its
//!   end and passes: a target that exits otherwise than with status 0, or
//!   that a signal ends, crashed on it; one past [`PROCESSOR`] of the
//!   processor -- the time its code takes, never the clock's, which the
//!   machine's load decides (§7) -- or past [`CLOCK`] of the clock, waiting
//!   without using the processor, is a [`Failure::Timeout`] -- and ends
//!   its target's replay: its later inputs are not run, and the finding
//!   says how many, so that a loop every input drives it into costs the
//!   stage one bound, not one an input.
//!
//! The processor's bound is the kernel's: each target is started by
//! util-linux's `prlimit(1)`, which sets the target's `RLIMIT_CPU`, its
//! address space (`RLIMIT_AS`, [`MEMORY`]) and no core file and then
//! executes it, so that the kernel ends it with `SIGXCPU` at the bound, and
//! an input that would take the machine's memory fails its own allocation
//! -- a crash of its target -- rather than another job to the
//! out-of-memory killer.
//!
//! The bounds are the stage's, constants of the driver with the reason for
//! each, not a test's waits: `atomos_testkit::timeout`'s categories bound
//! what a test waits for, and the driver links no crate of the product.
//!
//! Its rules, as each finding says them (decision 0279's draft of classes,
//! until the registry of rules lands): the pairing of targets and corpora,
//! §7, class P -- each target has the corpus it must have; the replay of
//! every input, §7 and decision 0059, class T -- the targets run as tests.

use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_conformance::Tree;
use atomos_syscall_process::supervision::{self, Exit, Said, Stop, Waited};

use crate::plan::Work;
use crate::process::Program;
use crate::run::Outcome;

/// The fuzz workspace's manifest, from the repository's root.
pub const MANIFEST: &str = "fuzz/Cargo.toml";

/// The directory its build is written to, from the repository's root --
/// or from the directory [`crate::candidate::BUILD_BASE`] names, in a run
/// under a candidate -- whatever `CARGO_TARGET_DIR` names: the fuzz
/// workspace has a lock of its own, and its build is its own (the build
/// directories' sweep sweeps it).
pub const BUILD: &str = "fuzz/target";

/// Where the targets' sources are: one file a target, named as the target.
pub const TARGETS: &str = "fuzz/targets/";

/// Where the corpora are: one directory a target, named as the target.
pub const CORPUS: &str = "fuzz/corpus/";

/// The processor time a target may take on one input, in seconds: the
/// longest AFL lets an execution run before it counts a hang (1 s,
/// `EXEC_TIMEOUT`), times 19, the widest ratio `ci/fuzz-seeds.py` measured
/// between the program AFL runs and this one when it was unoptimised and
/// not instrumented -- on one seed, rounded up; built at the optimisation
/// level 1 since (measurement 0249), it is faster, and the bound wider. The
/// slowest of the 965 inputs of 2026-12-22 took 56 ms; a target past the
/// bound is in a loop no input AFL kept could have driven it into.
pub const PROCESSOR: u64 = 20;

/// The address space a target may take on one input, in bytes: 4 GiB, half
/// the memory the allotment gives the job (`plan::need_of`), and 340 times the
/// largest resident set of the 965 inputs of 2026-12-22, 11.9 MiB.
pub const MEMORY: u64 = 4 << 30;

/// The clock time a target may take on one input: six times the
/// processor's bound, so that only a target that waits -- for an input
/// that never comes, a lock never given back -- reaches it, never one that
/// computes on a loaded machine.
pub const CLOCK: Duration = Duration::from_secs(6 * PROCESSOR);

/// How long the fuzz workspace may take to build: 29 s on a quiet build VM
/// from nothing, 2 min 37 s on a loaded one (2026-12-22), and a laptop's
/// cores an eighth of its.
pub const BUILD_WITHIN: Duration = Duration::from_hours(1);

/// `SIGXCPU`, the signal the kernel ends a process with at its soft limit
/// of processor time: 24 on x86-64 and on arm64, the architectures atomos
/// is built for (signal(7)).
pub const PROCESSOR_EXCEEDED: i32 = 24;

/// The bounds the targets are built and each input is run within.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Of the processor, in whole seconds, as `RLIMIT_CPU` counts them.
    pub processor: u64,
    /// Of the address space, in bytes, as `RLIMIT_AS` counts it.
    pub memory: u64,
    /// Of the clock.
    pub clock: Duration,
    /// Of the clock, for the build of every target.
    pub build: Duration,
}

/// The bounds the stage runs every input within.
pub const BOUNDS: Bounds = Bounds {
    processor: PROCESSOR,
    memory: MEMORY,
    clock: CLOCK,
    build: BUILD_WITHIN,
};

/// Which bound a target ran past.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// The processor's: it computed for good.
    Processor,
    /// The clock's: it waited for good.
    Clock,
}

/// How a target failed on one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// It ended otherwise than with status 0: how, and the last words it
    /// said of why.
    Crashed(String),
    /// It ran past a bound, and was ended.
    Timeout(Bound),
}

/// The verdict on a target's run of one input, as [`Program::output`]
/// answered it within `bounds`: `None` where it passed -- ran to its end,
/// with status 0 -- its failure where it did not; the error of a run that
/// never came to a verdict: the target not started, not waited for, or
/// ended with its job.
///
/// # Errors
///
/// [`supervision::Error::Start`], [`supervision::Error::Wait`],
/// [`supervision::Error::Interrupted`] and [`supervision::Error::Stopped`], as
/// they came.
pub fn verdict(
    answered: Result<Said, supervision::Error>,
) -> Result<Option<Failure>, supervision::Error> {
    let said = match answered {
        Ok(said) => said,
        Err(supervision::Error::Overran { .. }) => return Ok(Some(Failure::Timeout(Bound::Clock))),
        Err(error) => return Err(error),
    };
    let how = match said.exit {
        Exit::Code(0) => return Ok(None),
        Exit::Signal(PROCESSOR_EXCEEDED) => return Ok(Some(Failure::Timeout(Bound::Processor))),
        Exit::Code(code) => format!("exited {code}"),
        Exit::Signal(signal) => format!("was ended by signal {signal}"),
    };
    let words = last_words(&String::from_utf8_lossy(&said.errors));
    Ok(Some(Failure::Crashed(if words.is_empty() {
        how
    } else {
        format!("{how}: {words}")
    })))
}

/// What a program said last of why it failed: a panic's place and its
/// message, or its last line that is no hint of Rust's; at most 200
/// characters.
#[must_use]
pub fn last_words(said: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("note: "))
        .collect();
    let words = lines
        .iter()
        .enumerate()
        .find_map(|(index, line)| {
            let (_, place) = line.split_once(" panicked at ")?;
            let place = place.trim_end_matches(':');
            Some(match lines.get(index + 1) {
                Some(message) => format!("panicked at {place}: {message}"),
                None => format!("panicked at {place}"),
            })
        })
        .or_else(|| lines.last().map(|line| (*line).to_owned()))
        .unwrap_or_default();
    words.chars().take(200).collect()
}

/// The verdict a job of the CI driver's own wrote last in its log `said`,
/// as `atomos_output::Output::error` writes it before the job exits 1: a
/// line labelled `error:` and its later lines, each a hanging step in,
/// joined by a space -- `None` where the log does not end with one, or it
/// says nothing: a line labelled so above another that is not its hanging
/// step is a program's the job ran (cargo's `error: test failed, ...`).
/// Where a job wrote none, [`last_words`] says why it failed.
#[must_use]
pub fn job_verdict(said: &str) -> Option<String> {
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let at = lines.iter().rposition(|line| line.starts_with("error: "))?;
    let hanging = &lines[at + 1..];
    hanging
        .iter()
        .all(|line| line.starts_with(' '))
        .then(|| {
            std::iter::once(&lines[at]["error: ".len()..])
                .chain(hanging.iter().copied())
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|words| !words.is_empty())
}

/// A target, as the index holds it: its name, and its corpus's inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target<'a> {
    /// Its name, its source's and its program's.
    pub name: &'a str,
    /// Its corpus's inputs, each by its path from the root with its bytes,
    /// in the order of their paths.
    pub inputs: Vec<(&'a str, &'a [u8])>,
}

/// What the replay found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A target has no committed input: §7, class P.
    NoCorpus {
        /// The target.
        target: String,
    },
    /// A corpus is no target's: §7, class P.
    NoTarget {
        /// The corpus's directory, from the root.
        corpus: String,
    },
    /// A target crashed on an input: §7 and decision 0059, class T.
    Crashed {
        /// The target.
        target: String,
        /// The input, from the root.
        input: String,
        /// How it ended, and the last words it said of why.
        how: String,
    },
    /// A target ran past a bound on an input, which ended its replay: §7
    /// and decision 0059, class T.
    TimedOut {
        /// The target.
        target: String,
        /// The input, from the root.
        input: String,
        /// The bound it ran past.
        bound: Bound,
        /// The bounds it ran within.
        bounds: Bounds,
        /// How many of its corpus's later inputs were therefore not run.
        unreplayed: usize,
    },
}

impl Finding {
    /// The finding as the job's verdict names it (REQ-CI-6235): as its line
    /// in the log says it, without what to do of it -- the seeds to commit,
    /// the command that reproduces it.
    #[must_use]
    pub fn in_short(&self) -> String {
        match self {
            Self::NoCorpus { target } => {
                format!("fuzz target \"{target}\" has no committed corpus (§7)")
            }
            Self::NoTarget { corpus } => format!(
                "{corpus} is the corpus of no target: there is no {TARGETS}{}.rs",
                corpus.trim_start_matches(CORPUS).trim_end_matches('/')
            ),
            Self::Crashed { target, input, how } => {
                format!("fuzz target \"{target}\" on {input} crashes: it {how}")
            }
            Self::TimedOut {
                target,
                input,
                bound,
                bounds,
                unreplayed,
            } => {
                let past = match bound {
                    Bound::Processor => format!("ran past {} s of the processor", bounds.processor),
                    Bound::Clock => {
                        format!("waited past {} s of the clock", bounds.clock.as_secs())
                    }
                };
                let unreplayed = match unreplayed {
                    0 => String::new(),
                    count => format!(", and its {count} later input(s) were not run"),
                };
                format!("fuzz target \"{target}\" on {input} times out: it {past}{unreplayed}")
            }
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::NoCorpus { target } => format!(": commit its seeds under {CORPUS}{target}/"),
            Self::NoTarget { .. } => String::new(),
            Self::Crashed { target, input, .. } | Self::TimedOut { target, input, .. } => {
                reproduce(target, input)
            }
        };
        write!(formatter, "{}{what}", self.in_short())
    }
}

/// How a finding's target is run again on its input, as the finding ends.
fn reproduce(target: &str, input: &str) -> String {
    format!("; reproduce it: cargo run --manifest-path {MANIFEST} --bin {target} < {input}")
}

/// The targets the index holds -- each file directly under [`TARGETS`]
/// ending in `.rs` -- each with the inputs of its corpus, and what is
/// wrong with how targets and corpora pair.
#[must_use]
pub fn targets(tree: &Tree) -> (Vec<Target<'_>>, Vec<Finding>) {
    let mut targets: Vec<Target<'_>> = tree
        .under(&[TARGETS])
        .filter_map(|(path, _)| {
            let name = path.strip_prefix(TARGETS)?.strip_suffix(".rs")?;
            (!name.contains('/')).then(|| Target {
                name,
                inputs: Vec::new(),
            })
        })
        .collect();
    let mut findings = Vec::new();
    let mut strays: Vec<String> = Vec::new();
    for (path, bytes) in tree.under(&[CORPUS]) {
        // A corpus is a directory named as its target; a file beside the
        // directories is no target's either.
        let corpus = path.strip_prefix(CORPUS).and_then(|rest| {
            rest.split_once('/')
                .map(|(name, _)| (name, &path[..=CORPUS.len() + name.len()]))
        });
        let target =
            corpus.and_then(|(name, _)| targets.iter_mut().find(|target| target.name == name));
        if let Some(target) = target {
            target.inputs.push((path, bytes));
        } else {
            let stray = corpus.map_or(path, |(_, directory)| directory).to_owned();
            if !strays.contains(&stray) {
                strays.push(stray);
            }
        }
    }
    for target in &targets {
        if target.inputs.is_empty() {
            findings.push(Finding::NoCorpus {
                target: target.name.to_owned(),
            });
        }
    }
    findings.extend(
        strays
            .into_iter()
            .map(|corpus| Finding::NoTarget { corpus }),
    );
    (targets, findings)
}

/// Where a job of the driver's own runs, and what its programs are given.
#[derive(Debug)]
pub struct Setting {
    /// The repository's root.
    pub root: std::path::PathBuf,
    /// The directory the fuzz workspace is built into: [`BUILD`] below the
    /// root, or below the candidate's home.
    pub build: std::path::PathBuf,
    /// What every program's environment holds besides the caller's.
    pub environment: Vec<(String, String)>,
    /// The jobserver the build draws its cores from: none where it is the
    /// one this process was handed in its environment, which every program
    /// it starts inherits -- the run's, as `cargo xtask __job replay/corpus` runs it.
    pub jobserver: Option<atomos_syscall_process::jobserver::Server>,
    /// Set once the job is asked to end.
    pub stop: Arc<Stop>,
}

impl Setting {
    /// `program` in the repository's root, with the job's environment.
    pub(crate) fn within(&self, program: Program) -> Program {
        self.environment
            .iter()
            .fold(program.current_dir(&self.root), |program, (name, value)| {
                program.env(name, value)
            })
    }
}

/// The replay over the repository `setting` names, within `bounds`, what
/// it did written to `log`: how the job came out.
#[must_use]
pub fn run(setting: &Setting, log: File, bounds: Bounds) -> Outcome {
    replayed(setting, log, bounds, true)
}

/// Every fuzz target of the repository `setting` names built, as the
/// replay builds them, within `bounds`, and none run -- a run that builds
/// alone ([`crate::building::Building::Stopped`]) -- what it did written to
/// `log`: how the job came out. The pairing of targets and corpora is the
/// replay's check, and is not judged.
#[must_use]
pub fn built_alone(setting: &Setting, log: File, bounds: Bounds) -> Outcome {
    replayed(setting, log, bounds, false)
}

/// [`run`], or where not `replaying` [`built_alone`].
pub(crate) fn replayed(
    setting: &Setting,
    mut log: File,
    bounds: Bounds,
    replaying: bool,
) -> Outcome {
    let began = Instant::now();
    let tree = match crate::repository::index(&setting.root, &[TARGETS, CORPUS]) {
        Ok(tree) => tree,
        Err(error) => {
            return failed(
                &mut log,
                format!(
                    "the index could not be read: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let (targets, mut findings) = targets(&tree);
    if targets.is_empty() {
        return failed(
            &mut log,
            format!("the index holds no fuzz target: no file under {TARGETS} (§7)"),
        );
    }
    match built(setting, &targets, &mut log, bounds.build) {
        Ok(Ok(())) => {}
        Ok(Err(outcome)) => {
            said(&mut log, &findings);
            return outcome;
        }
        Err(error) => {
            said(&mut log, &findings);
            return failed(&mut log, atomos_error::said(&error));
        }
    }
    if !replaying {
        let _ = writeln!(
            log,
            "        {} fuzz target(s) built in {:.1} s, and no input replayed: the run builds alone",
            targets.len(),
            began.elapsed().as_secs_f64()
        );
        return Outcome::Passed;
    }
    let mut replayed = 0;
    for target in &targets {
        let program = setting.build.join("debug").join(target.name);
        for (index, (input, bytes)) in target.inputs.iter().enumerate() {
            // A job asked to end ends the target it runs, and is cancelled
            // (crate::process::Program::until).
            let answered = setting
                .within(bounded(&program, bounds.processor, Some(bounds.memory)))
                .input(bytes.to_vec())
                .until(Arc::clone(&setting.stop))
                .output(bounds.clock);
            let failure = match verdict(answered) {
                Ok(failure) => failure,
                Err(
                    supervision::Error::Interrupted { .. } | supervision::Error::Stopped { .. },
                ) => {
                    said(&mut log, &findings);
                    return Outcome::Cancelled;
                }
                Err(error) => {
                    said(&mut log, &findings);
                    return failed(&mut log, atomos_error::said(&error));
                }
            };
            replayed += 1;
            match failure {
                None => {}
                Some(Failure::Crashed(how)) => findings.push(Finding::Crashed {
                    target: target.name.to_owned(),
                    input: (*input).to_owned(),
                    how,
                }),
                // A target past a bound once is past it on each input that
                // drives it into the same loop: its replay ends here.
                Some(Failure::Timeout(bound)) => {
                    findings.push(Finding::TimedOut {
                        target: target.name.to_owned(),
                        input: (*input).to_owned(),
                        bound,
                        bounds,
                        unreplayed: target.inputs.len() - index - 1,
                    });
                    break;
                }
            }
        }
    }
    said(&mut log, &findings);
    let _ = writeln!(
        log,
        "        {} fuzz target(s) built, {replayed} input(s) of their corpora replayed in {:.1} s, \
         each within {} s of the processor and {} s of the clock: {} finding(s)",
        targets.len(),
        began.elapsed().as_secs_f64(),
        bounds.processor,
        bounds.clock.as_secs(),
        findings.len()
    );
    judged(&findings)
}

/// The job's outcome by its `findings`: passed where there are none, else
/// failed, each named ([`named`]).
fn judged(findings: &[Finding]) -> Outcome {
    if findings.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the fuzz targets and their corpora: {}",
            findings.len(),
            named(findings).join("; ")
        ))
    }
}

/// The findings as the job's verdict names them (REQ-CI-6235): each in
/// short ([`Finding::in_short`]), but a target's crashes of one cause
/// ([`cause`]) -- one panic at its entry fails every input of its corpus,
/// its message naming each input's own offset or length -- once, with how
/// many inputs they are and the first of them and its whole end, so that
/// the verdict grows with the defects, not with the corpus. The log's
/// `FAIL` lines still name every input.
fn named(findings: &[Finding]) -> Vec<String> {
    // Each entry's first finding and how many inputs it stands for.
    let mut entries: Vec<(&Finding, usize)> = Vec::new();
    for finding in findings {
        let alike = entries
            .iter()
            .position(|(first, _)| match (first, finding) {
                (
                    Finding::Crashed { target, how, .. },
                    Finding::Crashed {
                        target: crashed,
                        how: ended,
                        ..
                    },
                ) => target == crashed && cause(how) == cause(ended),
                _ => false,
            });
        match alike.and_then(|at| entries.get_mut(at)) {
            Some((_, count)) => *count += 1,
            None => entries.push((finding, 1)),
        }
    }
    entries
        .into_iter()
        .map(|entry| match entry {
            (Finding::Crashed { target, input, how }, count) if count > 1 => format!(
                "fuzz target \"{target}\" crashes on {count} input(s), first {input}: it {how}"
            ),
            (first, _) => first.in_short(),
        })
        .collect()
}

/// What a crash's `how` ([`last_words`] after the exit) says of its
/// cause: what it says before a panic and the panic's place
/// (`panicked at <file:line:col>`), its message left out, which may name
/// a value of each input; where no program panicked, the whole of it (a
/// signal, an exit and its last line).
fn cause(how: &str) -> (&str, Option<&str>) {
    how.split_once("panicked at ")
        .map_or((how, None), |(before, after)| {
            let place = after.split_once(": ").map_or(after, |(place, _)| place);
            (before, Some(place))
        })
}

/// `program` started by util-linux's `prlimit(1)` within `processor`
/// seconds of the processor (`RLIMIT_CPU`, the kernel's `SIGXCPU` at the
/// bound), within `memory` bytes of address space (`RLIMIT_AS`) where one
/// is given, and with no core file: how a fuzz target runs on one input,
/// here and in the `sanitizers` stage, whose AddressSanitizer reserves its
/// shadow memory in the address space and so takes no such bound.
#[must_use]
pub fn bounded(program: &std::path::Path, processor: u64, memory: Option<u64>) -> Program {
    let limited = Program::new("prlimit").arg(format!("--cpu={processor}:{}", processor + 1));
    memory
        .into_iter()
        .fold(limited, |limited, memory| {
            limited.arg(format!("--as={memory}"))
        })
        .arg("--core=0")
        .arg("--")
        .arg(program)
}

/// Every target built, by its name, within `within`, its build said in
/// `log`: `Ok` where it built, the job's outcome where it did not; the
/// error of a cargo that could not be started or waited for.
fn built(
    setting: &Setting,
    targets: &[Target<'_>],
    log: &mut File,
    within: Duration,
) -> Result<Result<(), Outcome>, std::io::Error> {
    // The cargo that runs the driver, as every cargo the driver starts.
    let mut program = setting
        .within(Program::cargo())
        .args(["build", "--manifest-path", MANIFEST, "--target-dir"])
        .arg(&setting.build);
    for target in targets {
        program = program.arg("--bin").arg(target.name);
    }
    let mut started = program
        .start(log, setting.jobserver.as_ref())
        .map_err(std::io::Error::other)?;
    let why = match started.wait(
        &mut atomos_syscall_process::supervision::Deadline::within(within),
        Some(&setting.stop),
    )? {
        Waited::Exited(exit) if exit.success() => return Ok(Ok(())),
        Waited::Interrupted(_) | Waited::Stopped => return Ok(Err(Outcome::Cancelled)),
        Waited::Exited(exit) => format!(
            "the fuzz targets do not build: cargo ended with status {}; what it said is above",
            exit.status()
        ),
        Waited::Overran | Waited::Excess => format!(
            "the fuzz targets' build ran past {} s and was ended",
            within.as_secs()
        ),
    };
    Ok(Err(failed(log, why)))
}

/// Each finding written to `log`, a line each.
fn said(log: &mut File, findings: &[Finding]) {
    for finding in findings {
        let _ = writeln!(log, "  FAIL  {finding}");
    }
}

/// `why` written to `log` as the job's failure, and the failure.
fn failed(log: &mut File, why: String) -> Outcome {
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

/// `outcome`, and where a job of the driver's own failed, what it said of
/// why -- that the summary names what failed, as the job said it
/// (decision 0154; REQ-CI-6235): where it `exit`ed 1, as such a job fails
/// by its own word, the verdict it wrote last
/// ([`job_verdict`]); otherwise
/// -- it panicked, was ended, or wrote no verdict -- its log's last words
/// ([`last_words`]). A program the job ran says its own
/// panics in the same log -- a test's that panics on purpose among them --
/// and is no word of the job's on itself.
pub(crate) fn reasoned(
    outcome: Outcome,
    exit: Exit,
    work: &Work,
    log: &std::path::Path,
) -> Outcome {
    match outcome {
        Outcome::Failed(how) if work.is_own() => {
            let said = std::fs::read_to_string(log).unwrap_or_default();
            let verdict = if exit == Exit::Code(1) {
                job_verdict(&said)
            } else {
                None
            };
            let words = verdict.unwrap_or_else(|| {
                let words = last_words(&said);
                words.strip_prefix("error: ").unwrap_or(&words).to_owned()
            });
            if words.is_empty() {
                Outcome::Failed(how)
            } else {
                Outcome::Failed(format!("{how}: {words}"))
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use atomos_conformance::{Set, Tree};
    use atomos_syscall_process::supervision::{self, Exit, Said};

    use super::{
        BOUNDS, Bound, CLOCK, Failure, Finding, cause, job_verdict, last_words, named, targets,
        verdict,
    };
    use crate::plan::Work;
    use crate::run::Outcome;

    /// What a target said and how it ended, as `Program::output` answers.
    fn said(exit: Exit, errors: &str) -> Said {
        Said {
            exit,
            output: Vec::new(),
            errors: errors.as_bytes().to_vec(),
        }
    }

    /// Verifies: REQ-CI-9, REQ-CI-10. Technique: equivalence partitioning of
    /// how a run ends. Oracle: the stage's categories -- an input passes only
    /// by ending with status 0; any other end is a crash, the kernel's end at
    /// the processor's bound and the clock's end a timeout, each its own.
    #[test]
    fn each_way_a_target_ends_is_its_own_verdict() {
        assert_eq!(verdict(Ok(said(Exit::Code(0), ""))).ok(), Some(None));
        assert_eq!(
            verdict(Ok(said(Exit::Signal(super::PROCESSOR_EXCEEDED), ""))).ok(),
            Some(Some(Failure::Timeout(Bound::Processor)))
        );
        let overran = Err(supervision::Error::Overran {
            program: "prlimit".to_owned(),
            within: CLOCK,
            said: Vec::new(),
        });
        assert_eq!(
            verdict(overran).ok(),
            Some(Some(Failure::Timeout(Bound::Clock)))
        );
        let panicked = "\nthread 'main' (4711) panicked at targets/read_tar.rs:12:5:\n\
                        a member past its archive\nnote: run with `RUST_BACKTRACE=1` \
                        environment variable to display a backtrace\n";
        assert_eq!(
            verdict(Ok(said(Exit::Code(101), panicked))).ok(),
            Some(Some(Failure::Crashed(
                "exited 101: panicked at targets/read_tar.rs:12:5: a member past its archive"
                    .to_owned()
            )))
        );
        // A signal of its own -- a stack overflow's abort, a fault -- and
        // nothing said.
        assert_eq!(
            verdict(Ok(said(Exit::Signal(6), ""))).ok(),
            Some(Some(Failure::Crashed("was ended by signal 6".to_owned())))
        );
        // Ended with its job, or never started: no verdict on the input.
        for error in [
            supervision::Error::Stopped {
                program: "prlimit".to_owned(),
            },
            supervision::Error::Interrupted {
                program: "prlimit".to_owned(),
                signal: 15,
            },
        ] {
            assert!(verdict(Err(error)).is_err());
        }
    }

    /// Verifies: REQ-CI-9. Technique: equivalence partitioning of what a
    /// program says (a panic with its message, one without, a last line,
    /// nothing) and a boundary (200 characters). Oracle: Rust's panic message
    /// format -- a finding names why a target failed in its own words.
    #[test]
    fn the_last_words_are_the_panic_or_the_last_line() {
        assert_eq!(
            last_words("thread 'main' panicked at src/lib.rs:1:1:\n"),
            "panicked at src/lib.rs:1:1"
        );
        assert_eq!(
            last_words("read_tar: could not read the input from stdin\n"),
            "read_tar: could not read the input from stdin"
        );
        assert_eq!(last_words("\n  \nnote: a hint\n"), "");
        assert_eq!(last_words(&"x".repeat(300)).len(), 200);
    }

    /// Verifies: REQ-CI-6235. Technique: equivalence partitioning of a
    /// run's findings -- two inputs of one target that crash alike, one of
    /// it that crashes otherwise, another target's, a timeout -- with the
    /// breaker each input named apart. Oracle: the verdict grows with the
    /// defects, not the corpus (assurance-r4's interdiff review: one panic
    /// at a parser's entry fails each of its 44 inputs on average).
    #[test]
    fn a_target_s_crashes_that_end_alike_are_named_once_with_their_count() {
        let crashed = |target: &str, input: &str, how: &str| Finding::Crashed {
            target: target.to_owned(),
            input: format!("fuzz/corpus/{target}/{input}"),
            how: how.to_owned(),
        };
        let panic = "exited 101: panicked at targets/read_tar.rs:12:5: boom";
        let findings = [
            crashed("read_tar", "a", panic),
            crashed("read_tar", "b", panic),
            crashed("read_tar", "c", "was ended by signal 11"),
            crashed("read_zip", "a", panic),
            Finding::NoCorpus {
                target: "read_gz".to_owned(),
            },
        ];
        assert_eq!(
            named(&findings),
            [
                format!(
                    "fuzz target \"read_tar\" crashes on 2 input(s), first \
                     fuzz/corpus/read_tar/a: it {panic}"
                ),
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/c crashes: it was ended by \
                 signal 11"
                    .to_owned(),
                format!("fuzz target \"read_zip\" on fuzz/corpus/read_zip/a crashes: it {panic}"),
                "fuzz target \"read_gz\" has no committed corpus (§7)".to_owned(),
            ]
        );
        // The breaker: each input named apart is one entry an input.
        let apart: Vec<String> = findings.iter().map(Finding::in_short).collect();
        assert_eq!(apart.len(), named(&findings).len() + 1);
    }

    /// Verifies: REQ-CI-6235. Technique: equivalence partitioning of a
    /// crash's end -- panics at one place whose messages name each input's
    /// own value, a panic at another place, a panic with no message, two
    /// alike signals, an exit with no panic -- with the breaker a key on the
    /// whole end. Oracle: one panic at a parser's entry is one defect
    /// however its message reads per input (assurance-r4's second interdiff
    /// review: `Truncated { at: 517 }`, the index past a length).
    #[test]
    fn a_target_s_crashes_at_one_panic_s_place_are_one_entry_whatever_their_messages() {
        let crashed = |input: &str, how: &str| Finding::Crashed {
            target: "read_tar".to_owned(),
            input: format!("fuzz/corpus/read_tar/{input}"),
            how: how.to_owned(),
        };
        let at = "exited 101: panicked at targets/read_tar.rs:40:9";
        let findings = [
            crashed("a", &format!("{at}: Truncated {{ at: 517 }}")),
            crashed("b", &format!("{at}: Truncated {{ at: 12 }}")),
            crashed(
                "c",
                "exited 101: panicked at targets/read_tar.rs:41:9: Truncated { at: 517 }",
            ),
            crashed("d", at),
            crashed("e", "was ended by signal 11"),
            crashed("f", "was ended by signal 11"),
            crashed("g", "exited 1: error: no tar"),
        ];
        assert_eq!(
            named(&findings),
            [
                format!(
                    "fuzz target \"read_tar\" crashes on 3 input(s), first \
                     fuzz/corpus/read_tar/a: it {at}: Truncated {{ at: 517 }}"
                ),
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/c crashes: it exited 101: \
                 panicked at targets/read_tar.rs:41:9: Truncated { at: 517 }"
                    .to_owned(),
                "fuzz target \"read_tar\" crashes on 2 input(s), first \
                 fuzz/corpus/read_tar/e: it was ended by signal 11"
                    .to_owned(),
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/g crashes: it exited 1: error: \
                 no tar"
                    .to_owned(),
            ]
        );
        assert_eq!(
            cause("exited 101: panicked at targets/read_tar.rs:40:9: Truncated { at: 517 }"),
            ("exited 101: ", Some("targets/read_tar.rs:40:9"))
        );
        assert_eq!(
            cause(at),
            ("exited 101: ", Some("targets/read_tar.rs:40:9"))
        );
        assert_eq!(
            cause("exited 1: error: no tar"),
            ("exited 1: error: no tar", None)
        );
    }

    /// Verifies: REQ-CI-6235. Technique: equivalence partitioning of a
    /// job's log's end -- its verdict alone, wrapped to hanging lines, below
    /// a program's panic; a program's `error:` line and lines not its own
    /// after it; cargo's `error:` line and its indented lines; a label that
    /// says nothing; none. Oracle: `atomos_output::Output::error`'s form,
    /// the label and its hanging step, which a job writes last. Escape:
    /// ESC-61.
    #[test]
    fn a_job_s_verdict_is_its_last_labelled_line_and_its_hanging_step() {
        assert_eq!(
            job_verdict("  FAIL  a finding\nerror: 1 finding(s)\n").as_deref(),
            Some("1 finding(s)")
        );
        assert_eq!(
            job_verdict(
                "thread 'x' (1) panicked at a.rs:1:1:\non purpose\nerror: 2 find(s): a.rs:1 \
                 in\n       atomos-x, b.rs:2 in fuzz/y\n\n"
            )
            .as_deref(),
            Some("2 find(s): a.rs:1 in atomos-x, b.rs:2 in fuzz/y")
        );
        // A program's label, the job's panic after it: no verdict.
        assert_eq!(
            job_verdict("error: test failed\nthread 'main' (1) panicked at a.rs:1:1:\n"),
            None
        );
        // Cargo's label and its indented lines read alike: why the driver
        // asks for the verdict only of a job that exited 1.
        assert_eq!(
            job_verdict("error: 2 targets failed:\n    `-p atomos-zfs --lib`\n").as_deref(),
            Some("2 targets failed: `-p atomos-zfs --lib`")
        );
        assert_eq!(job_verdict("on purpose\nerror: \n"), None);
        assert_eq!(job_verdict("no label\n"), None);
    }

    /// A tree of the files `paths`, each holding its own path.
    fn tree(paths: &[&str]) -> Tree {
        let mut tree = Tree::new();
        for path in paths {
            tree.insert(*path, path.as_bytes());
        }
        tree
    }

    /// Verifies: REQ-CI-11. Technique: equivalence partitioning of how targets
    /// and corpora pair (paired, a target alone, a corpus alone, a file beside
    /// the corpora, a file that is no target's source). Oracle: the pairing by
    /// name of `fuzz/targets/<name>.rs` and `fuzz/corpus/<name>/`.
    #[test]
    fn targets_and_corpora_pair_by_name() {
        let tree = tree(&[
            "fuzz/targets/read_tar.rs",
            "fuzz/targets/read_zip.rs",
            "fuzz/targets/README.md",
            "fuzz/targets/nested/read_deb.rs",
            "fuzz/corpus/read_tar/empty",
            "fuzz/corpus/read_tar/members/two",
            "fuzz/corpus/read_gone/seed",
            "fuzz/corpus/read_gone/other",
            "fuzz/corpus/stray",
        ]);
        let (paired, findings) = targets(&tree);
        let named: Vec<(&str, Vec<&str>)> = paired
            .iter()
            .map(|target| {
                (
                    target.name,
                    target.inputs.iter().map(|(path, _)| *path).collect(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                (
                    "read_tar",
                    vec![
                        "fuzz/corpus/read_tar/empty",
                        "fuzz/corpus/read_tar/members/two"
                    ]
                ),
                ("read_zip", vec![])
            ]
        );
        assert_eq!(
            paired[0].inputs[0].1, b"fuzz/corpus/read_tar/empty",
            "each input with its bytes"
        );
        assert_eq!(
            findings,
            [
                Finding::NoCorpus {
                    target: "read_zip".to_owned()
                },
                Finding::NoTarget {
                    corpus: "fuzz/corpus/read_gone/".to_owned()
                },
                Finding::NoTarget {
                    corpus: "fuzz/corpus/stray".to_owned()
                },
            ]
        );
        assert_eq!(targets(&Tree::new()), (Vec::new(), Vec::new()));
    }

    /// Verifies: REQ-CI-9, REQ-CI-10, REQ-CI-11, REQ-CI-6235. Technique: one
    /// case of each finding and bound, and the boundary of none left unrun.
    /// Oracle: the stage's sentences -- a finding says what failed, how, and
    /// how to run it again (§10), a timeout how many later inputs of its
    /// target were not run, and the job's verdict each finding without what
    /// to do of it.
    #[test]
    fn a_finding_says_what_failed_and_how_to_run_it_again() {
        let timed_out = |bound, unreplayed| Finding::TimedOut {
            target: "read_tar".to_owned(),
            input: "fuzz/corpus/read_tar/empty".to_owned(),
            bound,
            bounds: BOUNDS,
            unreplayed,
        };
        let reproduce = "; reproduce it: cargo run --manifest-path fuzz/Cargo.toml --bin \
                         read_tar < fuzz/corpus/read_tar/empty";
        assert_eq!(
            Finding::Crashed {
                target: "read_tar".to_owned(),
                input: "fuzz/corpus/read_tar/empty".to_owned(),
                how: "exited 101".to_owned()
            }
            .to_string(),
            format!(
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty crashes: it exited 101{reproduce}"
            )
        );
        assert_eq!(
            timed_out(Bound::Processor, 0).to_string(),
            format!(
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty times out: it ran past 20 s of the processor{reproduce}"
            )
        );
        assert_eq!(
            timed_out(Bound::Clock, 3).to_string(),
            format!(
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty times out: it waited past 120 s of the clock, and its 3 later input(s) were not run{reproduce}"
            )
        );
        assert_eq!(
            Finding::NoCorpus {
                target: "read_zip".to_owned()
            }
            .to_string(),
            "fuzz target \"read_zip\" has no committed corpus (§7): commit its seeds under fuzz/corpus/read_zip/"
        );
        assert_eq!(
            Finding::NoTarget {
                corpus: "fuzz/corpus/read_gone/".to_owned()
            }
            .to_string(),
            "fuzz/corpus/read_gone/ is the corpus of no target: there is no fuzz/targets/read_gone.rs"
        );
        // In the job's verdict, each is said without what to do of it.
        let crashed = Finding::Crashed {
            target: "read_tar".to_owned(),
            input: "fuzz/corpus/read_tar/empty".to_owned(),
            how: "exited 101: panicked at targets/read_tar.rs:12:5: boom".to_owned(),
        };
        assert_eq!(
            crashed.in_short(),
            "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty crashes: it exited 101: \
             panicked at targets/read_tar.rs:12:5: boom"
        );
        assert_eq!(
            crashed.to_string(),
            format!("{}{reproduce}", crashed.in_short())
        );
        assert_eq!(
            timed_out(Bound::Clock, 3).in_short(),
            "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty times out: it waited past 120 \
             s of the clock, and its 3 later input(s) were not run"
        );
        assert_eq!(
            Finding::NoCorpus {
                target: "read_zip".to_owned()
            }
            .in_short(),
            "fuzz target \"read_zip\" has no committed corpus (§7)"
        );
    }

    /// Verifies: REQ-CI-10, REQ-CI-436. Technique: equivalence
    /// partitioning -- a run with an address-space bound, the replay's, and
    /// one without, the sanitizers'. Oracle: prlimit(1)'s options, the
    /// processor's hard limit a second past its soft one.
    #[test]
    fn a_target_is_bounded_by_the_processor_and_where_asked_by_its_address_space() {
        let program = std::path::Path::new("/b/read_x");
        assert_eq!(
            super::bounded(program, 20, Some(4096)).said(),
            "prlimit --cpu=20:21 --as=4096 --core=0 -- /b/read_x"
        );
        assert_eq!(
            super::bounded(program, 40, None).said(),
            "prlimit --cpu=40:41 --core=0 -- /b/read_x"
        );
    }

    // Requirement: a failed job of the driver's own is named by what it
    // said of why, not by a panic a test program it ran said above it on
    // purpose (decision 0154). Technique: error guessing -- a panic above
    // the job's own `error:` line, a log with no such line. Oracle: the
    // job's own verdict, else none and its last words.
    #[test]
    fn a_job_s_last_error_line_is_its_reason_above_any_panic() {
        let tests = "thread 'a' panicked at src/a.rs:1:1:\non purpose\n\
                     error: test failed: b of atomos-b ended with status 101\n\
                     thread 'c' panicked at src/c.rs:2:2:\non purpose\n\
                     error: L1-L2 tests failed\n";
        assert_eq!(
            super::job_verdict(tests).as_deref(),
            Some("L1-L2 tests failed")
        );
        let panicked = "thread 'main' panicked at src/lib.rs:1:1:\nboom\n";
        assert_eq!(super::job_verdict(panicked), None);
        assert_eq!(
            super::last_words(panicked),
            "panicked at src/lib.rs:1:1: boom"
        );
    }

    // Requirement: a failed job of the driver's own is named in the summary
    // by what it said of why, as a thread of the driver's was (decision
    // 0154; review finding 8 of 2026-12-23). Technique: partitions by the
    // job's work (the driver's own, the shell script's), by its outcome,
    // and by its log (a reason last, nothing). Oracle: the log's last line.
    #[test]
    fn a_failed_job_of_the_driver_s_own_is_said_with_its_own_reason() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("lint-rules.log");
        std::fs::write(
            &log,
            "  FAIL  a finding\nerror: 1 finding(s) of the repository's rules\n",
        )
        .expect("written");
        let failed = || Outcome::Failed("it ended with status 1".to_owned());
        let reasoned = Outcome::Failed(
            "it ended with status 1: 1 finding(s) of the repository's rules".to_owned(),
        );
        assert_eq!(
            super::reasoned(failed(), Exit::Code(1), &Work::Rules(Set::Lint), &log),
            reasoned
        );
        assert_eq!(
            super::reasoned(failed(), Exit::Code(1), &Work::Replay, &log),
            reasoned
        );
        // The shell script's stage says its own in its log, above.
        let legacy = Work::Legacy {
            arguments: Vec::new(),
        };
        assert_eq!(
            super::reasoned(failed(), Exit::Code(1), &legacy, &log),
            failed()
        );
        // A log that says nothing, and an outcome that is no failure.
        let silent = directory.path().join("silent.log");
        std::fs::write(&silent, "").expect("written");
        assert_eq!(
            super::reasoned(failed(), Exit::Code(1), &Work::Rules(Set::Lint), &silent),
            failed()
        );
        assert_eq!(
            super::reasoned(
                Outcome::Passed,
                Exit::Code(0),
                &Work::Rules(Set::Lint),
                &log
            ),
            Outcome::Passed
        );
    }

    /// Verifies: REQ-CI-6235. Technique: partitions of how the job ended
    /// (exit 1, its own failure; 101, its panic; a signal) over the logs of
    /// the sanitizers' job and of the replay, as each writes them, with a
    /// breaker each: what the other rule says of the same log. Oracle:
    /// `atomos_output::Output::error`'s form, which a job that fails by its
    /// own word writes last before it exits 1 (assurance-r4-2: the
    /// sanitizers' job, red by four finds, was said by a test's `on
    /// purpose`; the replay's verdict keeps its target's panic). Escape:
    /// ESC-61.
    #[test]
    fn a_failed_job_of_the_driver_s_own_is_said_by_its_verdict_over_a_program_s_panic() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("job.log");
        let said = |exit: Exit, work: &Work, text: &str| {
            std::fs::write(&log, text).expect("written");
            let how = Outcome::Failed("it ended with status 1".to_owned());
            // No failure is said as nothing, which no partition expects.
            super::reasoned(how, exit, work, &log)
                .failure()
                .unwrap_or_default()
                .replacen("it ended with status 1: ", "", 1)
        };
        let sanitizer = Work::Sanitizer(crate::sanitizers::selection::Sanitizer::Address);
        let panic = "thread 'session::tests::a_job' (7) panicked at \
                     crates/atomos-archive-manager/src/session/mod.rs:587:74:\non purpose\n";
        let on_purpose = "panicked at crates/atomos-archive-manager/src/session/mod.rs:587:74: \
                          on purpose";
        let verdict = "1 report(s) of the sanitizer, 1 find(s): stack-overflow at \
                       crates/atomos-jinja/src/compiler/codegen.rs:448 in fuzz/render_template";
        let sanitizers = format!("{panic}test session::tests::a_job ... ok\nerror: {verdict}\n");
        assert_eq!(said(Exit::Code(1), &sanitizer, &sanitizers), verdict);
        // The breaker: the job ended otherwise, its last words name the
        // test's panic.
        assert_eq!(said(Exit::Signal(9), &sanitizer, &sanitizers), on_purpose);
        // The replay's own form: its verdict names its target's panic.
        let crash = "fuzz target \"read_tar\" on fuzz/corpus/read_tar/x crashes: it exited 101: \
                     panicked at targets/read_tar.rs:12:5: boom";
        let replay = format!(
            "  FAIL  {crash}; reproduce it: cargo run --manifest-path fuzz/Cargo.toml --bin \
             read_tar < fuzz/corpus/read_tar/x\nerror: 1 finding(s) of the fuzz targets and their \
             corpora: {crash}\n"
        );
        assert_eq!(
            said(Exit::Code(1), &Work::Replay, &replay),
            format!("1 finding(s) of the fuzz targets and their corpora: {crash}")
        );
        // The job's own panic below cargo's `error:` line: the panic.
        let cargo = format!("error: test failed, to rerun pass `-p atomos-x --lib`\n{panic}");
        assert_eq!(said(Exit::Code(101), &sanitizer, &cargo), on_purpose);
    }

    /// Verifies: REQ-CI-12, REQ-CI-6274. Technique: scenario -- the replay's
    /// job on a fuzz workspace of one target, which leaves a mark where it
    /// runs, in a run that builds alone and then in one that does not. Oracle:
    /// specification (docs/ci.md, "A run that builds alone"): built alone, the
    /// target is built and run on no input -- no mark -- and the job says so and
    /// passes; replayed, the same target runs and leaves its mark.
    #[test]
    fn the_replay_built_alone_builds_every_target_and_replays_no_input() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("workspace");
        let mark = root.join("ran");
        for (path, text) in [
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
                 publish = false\n\n[workspace]\n\n[[bin]]\nname = \"marks\"\n\
                 path = \"targets/marks.rs\"\n",
            ),
            (
                "fuzz/Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\n",
            ),
            (
                "fuzz/targets/marks.rs",
                "fn main() {\n    std::fs::write(concat!(env!(\"CARGO_MANIFEST_DIR\"), \
                 \"/../ran\"), \"ran\").expect(\"written\");\n}\n",
            ),
            ("fuzz/corpus/marks/seed", "a seed"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        atomos_testkit::repository::made(&root, &[]);
        // The replay reads its targets and corpora from the index.
        let added = atomos_testkit::run::Run::new("git")
            .args(["add", "."])
            .current_dir(&root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(added.status.success(), "{added:?}");
        let run = directory.path().join("run");
        std::fs::create_dir_all(&run).expect("the run's directory");
        let replayed = |built_only: bool| {
            let within = crate::task::Within {
                tier: crate::model::Tier::Commit,
                strict: false,
                run: run.clone(),
                history: directory.path().join("history"),
                driver: std::path::PathBuf::from("/driver"),
                base: None,
                handed: crate::base::Handed::default(),
                cores: None,
                record: None,
                built_only,
            };
            let path = directory.path().join("log");
            let log = std::fs::File::create(&path).expect("made");
            let (outcome, _) = crate::task::ran(&crate::plan::Work::Replay, &root, log, &within);
            (outcome, std::fs::read_to_string(&path).expect("its log"))
        };
        let (outcome, said) = replayed(true);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains("1 fuzz target(s) built in ") && said.contains("and no input replayed"),
            "{said}"
        );
        assert!(!mark.exists(), "{said}");
        let (outcome, said) = replayed(false);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(mark.exists(), "{said}");
    }
}
