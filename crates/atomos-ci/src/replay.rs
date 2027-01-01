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
//! Its rules, [`RULES`], each finding naming its own by its id: the pairing
//! of targets and corpora ([`PAIRED`], C-FUZZ-11) -- each target has the
//! corpus it must have -- and the replay of every committed input
//! ([`REPLAYED`], C-FUZZ-12, decision 0059) -- the targets run as tests.

use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use atomos_conformance::{Class, Held, Tree};

use crate::process::{self, Exit, Program, Said, Waited};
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
/// [`process::Error::Start`], [`process::Error::Wait`],
/// [`process::Error::Interrupted`] and [`process::Error::Stopped`], as
/// they came.
pub fn verdict(answered: Result<Said, process::Error>) -> Result<Option<Failure>, process::Error> {
    let said = match answered {
        Ok(said) => said,
        Err(process::Error::Overran { .. }) => return Ok(Some(Failure::Timeout(Bound::Clock))),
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

/// What a job of the driver's own said last of why it failed: its log's
/// last line after its `error:` label, which such a job writes last, else
/// its last words ([`last_words`]) -- not a panic a test program it ran
/// said above it on purpose; at most 200 characters.
#[must_use]
pub fn job_s_last_words(said: &str) -> String {
    said.lines()
        .rev()
        .find_map(|line| line.strip_prefix("error: "))
        .map_or_else(
            || last_words(said),
            |why| why.trim().chars().take(200).collect(),
        )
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

/// The rule of the pairing: each fuzz target has a committed corpus, and
/// each corpus is a target's (CONTRIBUTING §7). Its class is positive: the
/// corpora are matched to the targets the index holds.
pub const PAIRED: Held = Held {
    id: "C-FUZZ-11",
    class: Class::Positive,
};

/// The rule of the replay: every fuzz target runs once over every input of
/// its committed corpus within its bounds, as a regression test of stages
/// 2 and 3 (CONTRIBUTING §7, decision 0059). Its class is the test
/// registry's: the targets run as tests.
pub const REPLAYED: Held = Held {
    id: "C-FUZZ-12",
    class: Class::TestRegistry,
};

/// The rules the replay's job holds ([`crate::plan::Job::holds`]).
pub const RULES: [Held; 2] = [PAIRED, REPLAYED];

/// What the replay found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A target has no committed input ([`PAIRED`]).
    NoCorpus {
        /// The target.
        target: String,
    },
    /// A corpus is no target's ([`PAIRED`]).
    NoTarget {
        /// The corpus's directory, from the root.
        corpus: String,
    },
    /// A target crashed on an input ([`REPLAYED`]).
    Crashed {
        /// The target.
        target: String,
        /// The input, from the root.
        input: String,
        /// How it ended, and the last words it said of why.
        how: String,
    },
    /// A target ran past a bound on an input, which ended its replay
    /// ([`REPLAYED`]).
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
    /// The rule it breaks.
    #[must_use]
    pub fn rule(&self) -> Held {
        match self {
            Self::NoCorpus { .. } | Self::NoTarget { .. } => PAIRED,
            Self::Crashed { .. } | Self::TimedOut { .. } => REPLAYED,
        }
    }
}

/// The finding as its reader is told it, ending with its rule's id.
impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.said(formatter)?;
        write!(formatter, " ({})", self.rule().id)
    }
}

impl Finding {
    /// What is wrong, as its reader is told it, without the rule.
    fn said(&self, formatter: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        match self {
            Self::NoCorpus { target } => write!(
                formatter,
                "fuzz target \"{target}\" has no committed corpus: commit its seeds under \
                 {CORPUS}{target}/"
            ),
            Self::NoTarget { corpus } => write!(
                formatter,
                "{corpus} is the corpus of no target: there is no {TARGETS}{}.rs",
                corpus.trim_start_matches(CORPUS).trim_end_matches('/')
            ),
            Self::Crashed { target, input, how } => write!(
                formatter,
                "fuzz target \"{target}\" on {input} crashes: it {how}{}",
                reproduce(target, input)
            ),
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
                write!(
                    formatter,
                    "fuzz target \"{target}\" on {input} times out: it {past}{unreplayed}{}",
                    reproduce(target, input)
                )
            }
        }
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
    pub stop: Arc<AtomicBool>,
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
pub fn run(setting: &Setting, mut log: File, bounds: Bounds) -> Outcome {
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
                Err(process::Error::Interrupted { .. } | process::Error::Stopped { .. }) => {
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
    if findings.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the fuzz targets and their corpora",
            findings.len()
        ))
    }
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
    let why = match started.wait(within, Some(&setting.stop))? {
        Waited::Exited(exit) if exit.success() => return Ok(Ok(())),
        Waited::Interrupted(_) | Waited::Stopped => return Ok(Err(Outcome::Cancelled)),
        Waited::Exited(exit) => format!(
            "the fuzz targets do not build: cargo ended with status {}; what it said is above",
            exit.status()
        ),
        Waited::Overran => format!(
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

#[cfg(test)]
mod tests {
    use atomos_conformance::Tree;

    use super::{
        BOUNDS, Bound, CLOCK, Failure, Finding, PAIRED, REPLAYED, RULES, last_words, targets,
        verdict,
    };
    use crate::process::{self, Exit, Said};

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
        let overran = Err(process::Error::Overran {
            program: "prlimit".to_owned(),
            within: CLOCK,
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
            process::Error::Stopped {
                program: "prlimit".to_owned(),
            },
            process::Error::Interrupted {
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

    /// Verifies: REQ-CI-9, REQ-CI-10, REQ-CI-11. Technique: one case of each
    /// finding and bound, and the boundary of none left unrun. Oracle: the
    /// stage's sentences -- a finding says what failed, how, and how to run it
    /// again (§10), and a timeout how many later inputs of its target were not
    /// run.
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
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty crashes: it exited 101{reproduce} (C-FUZZ-12)"
            )
        );
        assert_eq!(
            timed_out(Bound::Processor, 0).to_string(),
            format!(
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty times out: it ran past 20 s of the processor{reproduce} (C-FUZZ-12)"
            )
        );
        assert_eq!(
            timed_out(Bound::Clock, 3).to_string(),
            format!(
                "fuzz target \"read_tar\" on fuzz/corpus/read_tar/empty times out: it waited past 120 s of the clock, and its 3 later input(s) were not run{reproduce} (C-FUZZ-12)"
            )
        );
        assert_eq!(
            Finding::NoCorpus {
                target: "read_zip".to_owned()
            }
            .to_string(),
            "fuzz target \"read_zip\" has no committed corpus: commit its seeds under fuzz/corpus/read_zip/ (C-FUZZ-11)"
        );
        assert_eq!(
            Finding::NoTarget {
                corpus: "fuzz/corpus/read_gone/".to_owned()
            }
            .to_string(),
            "fuzz/corpus/read_gone/ is the corpus of no target: there is no fuzz/targets/read_gone.rs (C-FUZZ-11)"
        );
    }

    /// Verifies: C-FUZZ-11, C-FUZZ-12. Technique: exhaustive over the
    /// findings' kinds. Oracle: specification (decision 0279, sections 1
    /// and 2): the pairing's findings name C-FUZZ-11, a positive check, and
    /// the replay's C-FUZZ-12, of the test registry; the job holds both.
    #[test]
    fn each_finding_names_its_rule_and_the_job_holds_both() {
        let input = || "fuzz/corpus/a/b".to_owned();
        for (finding, rule) in [
            (
                Finding::NoCorpus {
                    target: "a".to_owned(),
                },
                PAIRED,
            ),
            (Finding::NoTarget { corpus: input() }, PAIRED),
            (
                Finding::Crashed {
                    target: "a".to_owned(),
                    input: input(),
                    how: "exited 101".to_owned(),
                },
                REPLAYED,
            ),
            (
                Finding::TimedOut {
                    target: "a".to_owned(),
                    input: input(),
                    bound: Bound::Clock,
                    bounds: BOUNDS,
                    unreplayed: 0,
                },
                REPLAYED,
            ),
        ] {
            assert_eq!(finding.rule(), rule);
            assert!(finding.to_string().ends_with(&format!(" ({})", rule.id)));
        }
        assert_eq!(
            RULES.map(|rule| (rule.id, rule.class.letter())),
            [("C-FUZZ-11", 'P'), ("C-FUZZ-12", 'T')]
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
    // job's own line, else its last words.
    #[test]
    fn a_job_s_last_error_line_is_its_reason_above_any_panic() {
        let tests = "thread 'a' panicked at src/a.rs:1:1:\non purpose\n\
                     error: test failed: b of atomos-b ended with status 101\n\
                     thread 'c' panicked at src/c.rs:2:2:\non purpose\n\
                     error: L1-L2 tests failed\n";
        assert_eq!(super::job_s_last_words(tests), "L1-L2 tests failed");
        assert_eq!(
            super::job_s_last_words("thread 'main' panicked at src/lib.rs:1:1:\nboom\n"),
            "panicked at src/lib.rs:1:1: boom"
        );
    }
}
