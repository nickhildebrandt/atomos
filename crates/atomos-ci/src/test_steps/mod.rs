// SPDX-License-Identifier: Apache-2.0

//! The workspace's tests of the affected and mechanism stages: one build of
//! every test program, the steps chosen from what was built and what each
//! program lists, and every step's programs run side by side by the
//! driver's runner (decision 0144; decision 0200's slice CI-6, roadmap
//! M0.87, piece 6b). Ported from `ci/legacy.sh`'s `stage_affected`,
//! `stage_mechanism` and the test steps they recorded one `cargo test` at
//! a time.
//!
//! **The scope.** The mechanism stage tests every crate; the affected stage
//! the crates the change since its base reaches ([`crate::affected`]), the
//! base resolved as every job resolves it ([`crate::base::resolved`]): a
//! change with no base fails the job, saying how to give one, and is never
//! taken for every crate.
//!
//! **One build** ([`built`], REQ-CI-6156). The scope's test programs are
//! built once, by one `cargo test` whose runner is the driver's recorder
//! (`cargo xtask __programs record`), with every feature the scope's crates
//! declare but those of the suites no stage of a block runs -- `qemu`,
//! `kms` and `real-world` (§5d rule 33), and any feature that turns one on
//! ([`features`]): the product's features, whose test functions the shell
//! built once more a set at a time (the feature-gated suite), and `network`,
//! whose targets it built once more a crate at a time. One build links each
//! crate's binaries once, so that no step's build replaces a binary another
//! step's tests start (`CARGO_BIN_EXE_<name>`), which the shell's steps
//! had to build again before they ran (`test_steps_clash`). `kms` is left
//! out because it compiles tests into a library's own program
//! (`atomos-syscall`'s), which only a machine with a KMS device of its own
//! passes; `qemu` and `real-world` gate only targets the effect and
//! measurements stages build.
//!
//! **The steps** ([`chosen`]), each a set of the recorded programs, by the
//! suite their target is in ([`crate::suites`]):
//!
//! - the L1-L2 tests: every program of a target of the ordinary suite --
//!   the libraries, programs and test targets no feature of rule 33 gates
//!   -- each in a network of its own;
//! - each crate's tests over the network: its targets behind `network`, on
//!   the machine's network, skipped by name where Debian's archive or the
//!   registry is out of reach; a crate's whose tests read the PDF corpus in
//!   a network of their own, handed the corpus laid before them
//!   ([`corpus::handed`], REQ-PDF-247);
//! - each oracle group of `ci/oracles.tsv` of the scope's crates, by what
//!   the crate's programs list as ignored ([`oracles`], REQ-CI-6157).
//!
//! **The run.** Every step's programs together, by the runner
//! ([`crate::programs::schedule`]), each step to the deadline the CI's rule
//! draws from its runs in the tree's history (`steps.tsv`), each program to
//! its own; each step then said as the shell said it ([`said`]): its
//! output where it failed, its skips, the tests it counted.
//!
//! **What the judging reads.** Each step's recording is kept in the run's
//! directory ([`crate::verdict::STARTS`]), so that the driver's verdict
//! runs a failed test again under the start cargo gave its program.

pub mod corpus;
pub mod oracles;
pub mod said;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::affected::{self, Selection};
use crate::base;
use crate::deadline;
use crate::history;
use crate::model::{Stage, Tier};
use crate::process::Program;
use crate::programs::bound::{MachineBound, Network};
use crate::programs::forking::{self, Forking};
use crate::programs::pool::{self, Admission};
use crate::programs::recorded::{self, Recorded};
use crate::programs::schedule::{self, StepLine};
use crate::programs::targets;
use crate::run::Outcome;
use crate::suites::{self, Suite};
use crate::task::Within;

/// The features of rule 33 whose suites no stage of a block runs, which
/// the build leaves out with every feature that turns one on.
pub const LEFT_OUT: [&str; 3] = [suites::QEMU, suites::KMS, suites::REAL_WORLD];

/// The hosts the tests over the network reach, each asked on its HTTPS
/// port before their steps run.
pub const REACHED: [&str; 2] = ["deb.debian.org", "registry-1.docker.io"];

/// The port a host of [`REACHED`] is asked on: HTTPS's.
pub const HTTPS: u16 = 443;

/// How long a host of [`REACHED`] may take to answer.
pub const REACH_WITHIN: Duration = Duration::from_secs(10);

/// How long the build of the test programs may take.
pub const BUILT_WITHIN: Duration = Duration::from_hours(2);

/// How long a question to cargo or Git may take.
const ASKED_WITHIN: Duration = Duration::from_mins(2);

/// The programs the mechanism stage's tests start of the machine's own --
/// the software TPM of every machine a test starts and its manufacturer
/// (decision 0063), the compositor and the font the Desktop's UI tests
/// draw with and the messages of the C library's `C.UTF-8` they read
/// (decision 0104), PipeWire's daemon and `pw-link` the Camera's window
/// tests start (decision 0223), and `setpriv`, which every test program
/// is started through -- each required, as `ci/host-setup.sh` installs
/// them.
pub const NEEDED: [&str; 8] = [
    "/usr/bin/swtpm",
    "/usr/bin/swtpm_setup",
    "/usr/bin/weston",
    "/usr/bin/setpriv",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/lib/locale/C.utf8/LC_MESSAGES/SYS_LC_MESSAGES",
    "/usr/bin/pipewire",
    "/usr/bin/pw-link",
];

/// The least deadline of a step, and the deadline of one never measured.
pub const STEP_BOUNDS: deadline::Bounds = deadline::STEP;

/// The results a step's history counts for its deadline.
pub const COUNTED: &str = "ok hung";

/// The crates a run tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every crate.
    Every,
    /// These crates, by name, none of them left.
    Crates(BTreeSet<String>),
}

/// A step: a set of recorded programs run together, said as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// What it is called, as its times are kept by it.
    pub name: String,
    /// What it says where it runs no test.
    pub nothing: String,
    /// Whether a run that counts no test fails it, rather than skipping:
    /// a step that names what it runs, where nothing found means the name
    /// names nothing any more.
    pub nothing_fails: bool,
    /// The network its programs run in.
    pub network: Network,
    /// Its programs, as cargo starts them.
    pub programs: Vec<Recorded>,
    /// Why it does not run, where it does not: a skip, said by its name.
    pub skipped: Option<String>,
    /// Why it fails before it runs, where it does: a failure, said.
    pub refused: Option<String>,
}

impl Step {
    /// A step of `programs` called `name`, run in `network`.
    #[must_use]
    pub fn of(name: String, nothing: &str, network: Network, programs: Vec<Recorded>) -> Self {
        Self {
            name,
            nothing: nothing.to_owned(),
            nothing_fails: false,
            network,
            programs,
            skipped: None,
            refused: None,
        }
    }
}

atomos_error::error! {
    /// Why the tests could not be run, as the job's failure says it.
    #[derive(Debug)]
    pub enum Error {
        /// A program the tests start is not on the machine.
        #[error(
            "L1-L2 tests: {0} is not installed, and the workspace's tests start it: run \
             ci/host-setup.sh"
        )]
        Uninstalled(String),
        /// The change has no base: said whole, its cause and how to give one.
        #[error("{}", .0.reported())]
        Baseless(base::Baseless),
        /// The crates the change reaches could not be said.
        #[error("affected tests: the crates the change reaches could not be said")]
        Unselected(#[from] affected::Error),
        /// cargo could not be asked.
        #[error("cargo could not be asked {what}")]
        Unasked {
            /// What it was asked.
            what: &'static str,
            /// Why.
            #[source]
            source: atomos_syscall_process::supervision::Error,
        },
        /// cargo named no host.
        #[error("cargo -vV names no host")]
        Hostless,
        /// The workspace's crates could not be read.
        #[error("the workspace's crates could not be read")]
        Members(#[from] crate::deps::metadata::Error),
        /// The test programs did not build.
        #[error("the test programs did not build")]
        Unbuilt,
        /// The build ran programs past the recorder, or ran doc tests.
        #[error("{0}")]
        Unrecorded(String),
        /// A recording could not be made, read or written.
        #[error(transparent)]
        Recorded(#[from] recorded::Error),
        /// cargo's messages named no target of a program.
        #[error(transparent)]
        Targets(#[from] targets::Error),
        /// The suites of the workspace's targets could not be read.
        #[error("the suites of the workspace's targets could not be read")]
        Suites(#[from] suites::Error),
        /// A program's target is in no suite.
        #[error("{0}")]
        Unsuited(String),
        /// Git could not read the crates.
        #[error(transparent)]
        Git(#[from] crate::repository::Error),
        /// A file of the run could not be made or written.
        #[error("{} could not be written", path.display())]
        Written {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The list of the tests that need the machine, or of those that start
        /// a process, could not be read.
        #[error(transparent)]
        Bound(#[from] crate::programs::bound::Error),
        /// The run's jobserver could not be drawn on.
        #[error(transparent)]
        Pool(#[from] pool::Error),
        /// The job was told to draw on the run's jobserver, and none is named.
        #[error(
            "told to draw on the run's jobserver, and none of {} names one",
            atomos_syscall_process::jobserver::VARIABLES.join(", ")
        )]
        Unpooled,
        /// The runner could not run the steps.
        #[error(transparent)]
        Schedule(#[from] schedule::Error),
        /// The descriptors the job was started with could not be kept from the
        /// programs.
        #[error("the descriptors the job was started with could not be kept from its programs")]
        Descriptors(#[source] atomos_syscall_process::Errno),
        /// The oracle groups could not be resolved.
        #[error(transparent)]
        Oracles(#[from] oracles::Error),
        /// The list of the skips allowed is no list.
        #[error(transparent)]
        Skips(#[from] crate::skips::Unreadable),
    }
}

/// The job of `stage` -- affected or mechanism -- over the repository at
/// `root`, in the run `within`, what it says written to `log`.
#[must_use]
pub fn run(root: &Path, stage: Stage, log: File, within: &Within) -> Outcome {
    let mut log = log;
    let mut say = |line: &str| {
        let _ = writeln!(log, "{line}");
    };
    match ran(root, stage, within, &mut say) {
        Ok(outcome) => outcome,
        Err(error) => {
            let said = atomos_error::said(&error);
            say(&format!("  FAIL  {said}"));
            Outcome::Failed(said)
        }
    }
}

/// What a job of the tests is handed beside its scope.
struct Asked {
    /// The words handed every program: `--skip` and each test
    /// `ci/obsolete.tsv` leaves out (`ATOMOS_CI_LEFT_OUT`).
    left_out: Vec<String>,
    /// How many programs run at once, at most
    /// (`ATOMOS_TEST_PROGRAMS_JOBS`, else a quarter of the processors).
    jobs: usize,
}

/// [`run`]'s work, each line said to `say`.
fn ran(
    root: &Path,
    stage: Stage,
    within: &Within,
    say: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    let asked = asked(&|name| std::env::var(name).ok())?;
    if stage == Stage::Mechanism {
        installed(&NEEDED, &|path| Path::new(path).exists())?;
    }
    let Some(scope) = scope(root, stage, within, say)? else {
        return Ok(Outcome::Passed);
    };
    let cargo = Program::cargo();
    // The workspace's crates as cargo's metadata says them, read once: the
    // features and the selection's libraries both from it.
    let members = crate::deps::metadata::members(root, "the workspace", &cargo)?;
    // The steps' recordings and files, in the run's directory, removed as
    // the job ends.
    let directory = tempfile::Builder::new()
        .prefix("tests-")
        .tempdir_in(&within.run)
        .map_err(|source| Error::Written {
            path: within.run.clone(),
            source,
        })?;
    let features = features(&members, &scope);
    let programs = built(
        &Built {
            root,
            driver: &within.driver,
            cargo: &cargo,
            recording: &directory.path().join("built.recorded"),
            selection: &selection(&scope, &members),
            features: &features,
            left_out: &asked.left_out,
        },
        say,
    )?;
    if within.built_only {
        say(&said::built_alone(programs.len()));
        return Ok(Outcome::Passed);
    }
    let crates = crate::repository::working(root, &["crates/"])?;
    let inventory = suites::asked(root, &cargo, &crates)?;
    let mut steps = chosen(&scope, &programs, &inventory)?;
    steps.extend(oracles::steps(
        &oracles::Setting {
            root,
            scope: &scope,
            programs: &programs,
            inventory: &inventory,
            crates: &crates,
            left_out: &asked.left_out,
            cargo: &cargo,
        },
        say,
    )?);
    reach(&mut steps, &REACHED, &reached);
    let kept = kept_tier(within.tier, std::env::var("ATOMOS_CI_KEPT").ok());
    let history = within.history.join(format!("{}.tsv", crate::corpora::NAME));
    corpus::handed(
        &mut steps,
        &crate::corpora::readers(&members),
        within.tier,
        &mut || {
            crate::corpora::store(&atomos_directories::Directories::of_this_process())
                .and_then(|store| {
                    crate::corpora::laid(
                        (root, &cargo),
                        &crate::corpora::Placed {
                            store,
                            history: Some((history.clone(), kept.clone())),
                            tier: Some(within.tier),
                        },
                        &members.target_directory,
                        crate::corpora::BOUNDS,
                    )
                })
                .map_err(|error| atomos_error::said(&error))
        },
    );
    let ran = run_steps(root, within, &asked, &steps, directory.path())?;
    kept_for_judging(&within.run, directory.path(), &steps);
    let said: Vec<said::Said> = steps
        .iter()
        .enumerate()
        .map(|(number, step)| said::step(step, number, &ran, &read_or_nothing))
        .collect();
    kept_times(within, &steps, &said, say);
    let allowed = allowed_in(root)?;
    Ok(said::concluded(&said, &allowed, within.strict, say))
}

/// The text of the file at `path`; nothing where it cannot be read -- a
/// log the runner named and never wrote.
fn read_or_nothing(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The skips the repository at `root` allows ([`crate::skips::LIST`]);
/// none where it has no list.
///
/// # Errors
///
/// [`Error::Skips`]: the list is no list.
fn allowed_in(root: &Path) -> Result<crate::skips::Allowed, Error> {
    match std::fs::read_to_string(root.join(crate::skips::LIST)) {
        Ok(text) => Ok(crate::skips::Allowed::read(&text)?),
        Err(_) => Ok(crate::skips::Allowed::default()),
    }
}

/// Each step's time kept in the steps' history, under the tier the run's
/// times are kept under and the tree the run gates (`ATOMOS_CI_TREE`; `-`
/// outside a run), as the shell's `keep_time` kept it: a time that cannot
/// be kept is said, and fails nothing -- times are kept for the deadlines,
/// and are no test.
fn kept_times(within: &Within, steps: &[Step], said: &[said::Said], say: &mut dyn FnMut(&str)) {
    let path = step_times(&within.history);
    let tier = kept_tier(within.tier, std::env::var("ATOMOS_CI_KEPT").ok());
    let tree = std::env::var("ATOMOS_CI_TREE").unwrap_or_else(|_| "-".to_owned());
    let when = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string();
    for (step, said) in steps.iter().zip(said) {
        let Some((seconds, result)) = said.kept else {
            continue;
        };
        let row = history::Row {
            when: when.clone(),
            tier: tier.clone(),
            tree: tree.clone(),
            seconds,
            result: result.to_owned(),
            name: step.name.clone(),
            processor: None,
            work: None,
            load: None,
        };
        if let Err(error) = history::append(&path, &row) {
            say(&format!(
                "        the time of {} could not be kept in {}: {}",
                step.name,
                path.display(),
                atomos_error::said(&error)
            ));
        }
    }
}

/// What the job is handed, as `variable` reads the environment.
fn asked(variable: &dyn Fn(&str) -> Option<String>) -> Result<Asked, Error> {
    let left_out = variable("ATOMOS_CI_LEFT_OUT").map_or_else(Vec::new, |words| {
        words
            .lines()
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect()
    });
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let jobs = match variable("ATOMOS_TEST_PROGRAMS_JOBS") {
        None => processors.div_ceil(4),
        Some(word) => word
            .parse::<usize>()
            .ok()
            .filter(|jobs| *jobs >= 1 && word.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| {
                Error::Unrecorded(format!(
                    "ATOMOS_TEST_PROGRAMS_JOBS is \"{word}\", not a count of programs at once of \
                     at least 1"
                ))
            })?,
    };
    Ok(Asked { left_out, jobs })
}

/// Every path of `needed` that `exists` finds, or the first it does not.
///
/// # Errors
///
/// [`Error::Uninstalled`] naming the first missing.
pub fn installed(needed: &[&str], exists: &dyn Fn(&str) -> bool) -> Result<(), Error> {
    match needed.iter().find(|path| !exists(path)) {
        Some(missing) => Err(Error::Uninstalled((*missing).to_owned())),
        None => Ok(()),
    }
}

/// The crates the job of `stage` tests in `within`'s tier, said to `say`: none
/// where the change reaches no crate's test, or where the after-landing
/// tier leaves them to coverage ([`left_to_coverage`]); every crate in a run
/// that builds alone, whose programs hold any change's, if not always with
/// its features. The affected stage's selection is kept in the run's
/// evidence beside it ([`affected::Reached`]), the base's tree laid out
/// beneath the run's target directory.
fn scope(
    root: &Path,
    stage: Stage,
    within: &Within,
    say: &mut dyn FnMut(&str),
) -> Result<Option<Scope>, Error> {
    if stage != Stage::Affected || within.built_only {
        return Ok(Some(Scope::Every));
    }
    let base = base::resolved(root, within.base.as_deref()).map_err(Error::Baseless)?;
    let since = base.commit().unwrap_or("the start").to_owned();
    let target = crate::verdict::base::target_directory_of(&within.run);
    let (selection, _) = affected::selected(root, base.compared(), &target)?;
    let reached = affected::Reached::of(&selection, &since).line()?;
    handed(
        std::env::var_os(crate::partition::DIVISION).map(PathBuf::from),
        &reached,
    )?;
    if within.tier == Tier::AfterLanding {
        let every: BTreeSet<String> = affected::members(root, &Program::cargo())?
            .into_keys()
            .collect();
        if left_to_coverage(&selection, &every, &since, say) {
            return Ok(None);
        }
    }
    Ok(scoped(&selection, &since, say))
}

/// Whether the after-landing tier leaves `selection`, a range since
/// `since`, to the coverage stage's instrumented run, said to `say`: where
/// it puts every crate of `every` in scope, the tests are judged once, by
/// coverage's run, whose verdict names each failed test as this stage's
/// would; their plain run is the release tier's. The tier then stays
/// within its wall: this stage took 58 minutes beside coverage's 50 in a
/// run of 8,564 s (posttier's tier run 3, 2026-12-29; the coordinator's
/// ruling of that day, point 1).
#[must_use]
pub fn left_to_coverage(
    selection: &Selection,
    every: &BTreeSet<String>,
    since: &str,
    say: &mut dyn FnMut(&str),
) -> bool {
    let all = match selection {
        Selection::Every(_) => true,
        Selection::Crates(crates) => !crates.is_empty() && crates.keys().eq(every),
    };
    if all {
        say(&format!(
            "        affected tests: every crate is in scope since {since}: judged once, by the \
             coverage stage's instrumented run (the after-landing tier)"
        ));
    }
    all
}

/// The scope of `selection`, a change since `since`, said to `say` a line
/// each as the selection tells it ([`affected::told`]).
#[must_use]
pub fn scoped(selection: &Selection, since: &str, say: &mut dyn FnMut(&str)) -> Option<Scope> {
    for line in affected::told(selection, since) {
        say(&format!("        {line}"));
    }
    match selection {
        Selection::Every(_) => Some(Scope::Every),
        Selection::Crates(crates) if crates.is_empty() => None,
        Selection::Crates(crates) => Some(Scope::Crates(crates.keys().cloned().collect())),
    }
}

/// What `cargo test` is asked to build the scope's programs with: the
/// workspace less the crates out of scope, rather than the crates by name
/// -- cargo refuses `--lib` for a crate named that has no library, and
/// tolerates it across a workspace as long as one crate left has one --
/// and `--lib` only where a crate of the scope has one, as cargo's metadata
/// `members` says it ([`crate::deps::metadata::Package::is_library`]), the
/// first answer's one answer too.
#[must_use]
pub fn selection(scope: &Scope, members: &crate::deps::metadata::Members) -> Vec<String> {
    let mut words = vec!["--workspace".to_owned()];
    let library = match scope {
        Scope::Every => true,
        Scope::Crates(crates) => {
            let left: BTreeSet<&str> = members
                .members()
                .map(|package| package.name.as_str())
                .filter(|name| !crates.contains(*name))
                .collect();
            for name in left {
                words.extend(["--exclude".to_owned(), name.to_owned()]);
            }
            members
                .members()
                .any(|package| crates.contains(&package.name) && package.is_library())
        }
    };
    if library {
        words.push("--lib".to_owned());
    }
    words.extend(["--bins".to_owned(), "--tests".to_owned()]);
    words
}

/// The features the one build turns on, `--features` a word each as
/// `<crate>/<feature>`: every feature each crate of `scope` declares, but
/// those of [`LEFT_OUT`] and every one whose closure among its crate's own
/// features names one of them -- as its own feature, or a dependency's,
/// `dependency/feature` or `dependency?/feature`.
#[must_use]
pub fn features(members: &crate::deps::metadata::Members, scope: &Scope) -> Vec<String> {
    let mut words = Vec::new();
    for package in members.members() {
        if let Scope::Crates(crates) = scope
            && !crates.contains(&package.name)
        {
            continue;
        }
        for feature in package.features.keys() {
            if !turns_on_left_out(&package.features, feature) {
                words.push(format!("{}/{feature}", package.name));
            }
        }
    }
    words
}

/// Whether `feature`, among `declared` -- a crate's features, each with
/// what it turns on -- turns on one of [`LEFT_OUT`], itself or through
/// the features it names, its own or a dependency's.
fn turns_on_left_out(declared: &BTreeMap<String, Vec<String>>, feature: &str) -> bool {
    let named_left_out = |word: &str| {
        let feature = word.rsplit('/').next().unwrap_or(word);
        LEFT_OUT.contains(&feature)
    };
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut pending = vec![feature];
    while let Some(next) = pending.pop() {
        if !seen.insert(next) {
            continue;
        }
        if named_left_out(next) {
            return true;
        }
        for turned in declared.get(next).into_iter().flatten() {
            if turned.contains('/') {
                if named_left_out(turned) {
                    return true;
                }
            } else if let Some(own) = turned.strip_prefix("dep:") {
                pending.push(own);
            } else {
                pending.push(turned);
            }
        }
    }
    false
}

/// What [`built`] builds with.
#[derive(Debug)]
pub struct Built<'a> {
    /// The repository's root, where cargo is started.
    pub root: &'a Path,
    /// The driver's own program, the recorder.
    pub driver: &'a Path,
    /// Cargo, as the run starts it.
    pub cargo: &'a Program,
    /// Where the recorder notes each program.
    pub recording: &'a Path,
    /// The targets, as [`selection`] says them.
    pub selection: &'a [String],
    /// The features, as [`features`] says them.
    pub features: &'a [String],
    /// What every program is handed.
    pub left_out: &'a [String],
}

/// The host's target triple, as `cargo` names it (`cargo -vV`).
fn host(root: &Path, cargo: &Program) -> Result<String, Error> {
    let said = cargo
        .clone()
        .arg("-vV")
        .current_dir(root)
        .output(ASKED_WITHIN)
        .map_err(|source| Error::Unasked {
            what: "its version",
            source,
        })?;
    String::from_utf8_lossy(&said.output)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or(Error::Hostless)
}

/// The scope's test programs built once, as [`Built`] says, each recorded
/// as cargo starts it with its target, what cargo said of the build said
/// to `say` where it failed.
///
/// # Errors
///
/// The build failed; it ran a program past the recorder, or doc tests;
/// cargo's messages named no target of a program.
pub fn built(setting: &Built<'_>, say: &mut dyn FnMut(&str)) -> Result<Vec<Recorded>, Error> {
    let host = host(setting.root, setting.cargo)?;
    let runner = recorded::runner(&host, setting.driver, setting.recording);
    let mut cargo = setting
        .cargo
        .clone()
        .args(["--config", &runner, "test"])
        // The compiler's diagnostics rendered on the errors; cargo's
        // messages of what it built, which name each program's target, on
        // the output.
        .arg("--message-format=json-render-diagnostics")
        .args(setting.selection);
    if !setting.features.is_empty() {
        cargo = cargo.arg("--features").arg(setting.features.join(","));
    }
    if !setting.left_out.is_empty() {
        cargo = cargo.arg("--").args(setting.left_out);
    }
    std::fs::write(setting.recording, "").map_err(|source| Error::Written {
        path: setting.recording.to_owned(),
        source,
    })?;
    let building = std::time::Instant::now();
    let said = cargo
        .current_dir(setting.root)
        .output(BUILT_WITHIN)
        .map_err(|source| Error::Unasked {
            what: "to build the test programs",
            source,
        })?;
    let errors = String::from_utf8_lossy(&said.errors);
    if !said.exit.success() {
        say(errors.trim_end());
        return Err(Error::Unbuilt);
    }
    let programs = recorded::read(setting.recording)?;
    if let Some(refused) = unrecorded(&errors, programs.len()) {
        say(errors.trim_end());
        return Err(Error::Unrecorded(refused));
    }
    let programs = targets::targeted(&programs, &String::from_utf8_lossy(&said.output))?;
    say(&format!(
        "        the test programs: {} built and recorded in {} s, one build with {} feature(s)",
        programs.len(),
        building.elapsed().as_secs(),
        setting.features.len()
    ));
    Ok(programs)
}

/// Why a build is refused by what cargo said on its errors, `errors`, and
/// the `recorded` programs its recorder noted: doc tests run -- rustdoc
/// runs them whatever the runner does, so they ran past it, unbounded --
/// or more or fewer programs run than the recorder noted -- one another
/// runner took ran unbounded here, and would not be run again. None where
/// neither.
#[must_use]
pub fn unrecorded(errors: &str, recorded: usize) -> Option<String> {
    let lines = || errors.lines().map(str::trim_start);
    if lines().any(|line| line.starts_with("Doc-tests ")) {
        return Some(
            "doc tests are run by rustdoc, not by the driver's runner: a step does not run them"
                .to_owned(),
        );
    }
    let started = lines().filter(|line| line.starts_with("Running ")).count();
    (started != recorded).then(|| {
        format!(
            "cargo ran {started} program(s), and its runner recorded {recorded}: another runner \
             took them"
        )
    })
}

/// The suite of `program`'s target, as `inventory` places it.
fn suite_of(inventory: &suites::Inventory, program: &Recorded) -> Option<Suite> {
    let package = program.package()?;
    let written = program.target.as_ref()?.to_string();
    let (what, name) = written.split_once('/')?;
    inventory
        .units
        .iter()
        .find(|unit| unit.package == package && unit.what == what && unit.name == name)
        .map(|unit| unit.suite)
}

/// The steps of the ordinary and the network suites over `programs` of
/// `scope`, by the suite `inventory` places each program's target in.
///
/// # Errors
///
/// [`Error::Unsuited`]: a program's target is in no suite.
pub fn chosen(
    scope: &Scope,
    programs: &[Recorded],
    inventory: &suites::Inventory,
) -> Result<Vec<Step>, Error> {
    let mut ordinary = Vec::new();
    let mut network: BTreeMap<String, Vec<Recorded>> = BTreeMap::new();
    for program in programs {
        match suite_of(inventory, program) {
            Some(Suite::Ordinary) => ordinary.push(program.clone()),
            Some(Suite::Network) => network
                .entry(program.package().unwrap_or_default().to_owned())
                .or_default()
                .push(program.clone()),
            // Built with a feature of the scope's that compiles them, and
            // run by the stages of their suites.
            Some(_) => {}
            None => {
                return Err(Error::Unsuited(format!(
                    "{} {}: its target is in no suite the driver reads (cargo xtask suite list)",
                    program.package().unwrap_or("?"),
                    program
                        .target
                        .as_ref()
                        .map_or_else(|| "?".to_owned(), ToString::to_string)
                )));
            }
        }
    }
    let (name, nothing) = match scope {
        Scope::Every => ("L1-L2 tests".to_owned(), "no crate has a test yet"),
        Scope::Crates(crates) => (
            format!(
                "L1-L2 tests of {}",
                crates
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            "none of them has a test yet",
        ),
    };
    let mut steps = vec![Step::of(name, nothing, Network::Own, ordinary)];
    for (package, programs) in network {
        let mut step = Step::of(
            format!("{package}'s tests over the network"),
            "they ran no test",
            Network::Machine,
            programs,
        );
        step.nothing_fails = true;
        steps.push(step);
    }
    Ok(steps)
}

/// Whether `step` is yet to run: neither skipped nor refused.
fn unjudged(step: &Step) -> bool {
    step.skipped.is_none() && step.refused.is_none()
}

/// Each step of `steps` on the machine's network skipped, by its name,
/// where a host of `hosts` is not `reachable`; one refused stays refused.
pub fn reach(steps: &mut [Step], hosts: &[&str], reachable: &dyn Fn(&str) -> bool) {
    if !steps
        .iter()
        .any(|step| step.network == Network::Machine && unjudged(step))
    {
        return;
    }
    let Some(unreached) = hosts.iter().find(|host| !reachable(host)) else {
        return;
    };
    for step in steps
        .iter_mut()
        .filter(|step| step.network == Network::Machine && unjudged(step))
    {
        step.skipped = Some(format!(
            "{}: {unreached} is not reachable from here",
            step.name
        ));
    }
}

/// Whether `host` answers on its HTTPS port within [`REACH_WITHIN`]: what
/// a group of the network asks of each host it reaches ([`reachable`]).
fn reached(host: &str) -> bool {
    reachable(host, HTTPS, REACH_WITHIN)
}

/// Whether `host` answers on `port` within `within`: its name resolved
/// and a connection made on a thread of its own, given up on past the
/// bound.
#[must_use]
pub fn reachable(host: &str, port: u16, within: Duration) -> bool {
    use std::net::{TcpStream, ToSocketAddrs as _};
    let (sender, receiver) = std::sync::mpsc::channel();
    let asked = format!("{host}:{port}");
    let spawned = std::thread::Builder::new()
        .name("reach".to_owned())
        .spawn(move || {
            let reached = asked.to_socket_addrs().is_ok_and(|mut addresses| {
                addresses.any(|address| TcpStream::connect_timeout(&address, within).is_ok())
            });
            let _ = sender.send(reached);
        });
    spawned.is_ok() && receiver.recv_timeout(within).unwrap_or(false)
}

/// The machine's history of the test programs, beside its stages':
/// `<history>/programs.tsv`.
#[must_use]
pub fn machine_programs(history: &Path) -> PathBuf {
    history.join("programs.tsv")
}

/// The tree's history of the test programs, under the machine's key, the
/// last name of the machine's history: `<root>/target/test-times/<key>/
/// programs.tsv`.
#[must_use]
pub fn tree_programs(root: &Path, history: &Path) -> PathBuf {
    root.join("target/test-times")
        .join(history.file_name().unwrap_or_default())
        .join("programs.tsv")
}

/// The steps' history, `<history>/steps.tsv`.
#[must_use]
pub fn step_times(history: &Path) -> PathBuf {
    history.join("steps.tsv")
}

/// How each step ran, as the runner wrote its files.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ran {
    /// Each step's `.done` line, by its number; none for one that did not
    /// run or that the runner wrote none of.
    pub done: BTreeMap<usize, String>,
    /// What each step's programs said (`.ran`), by its number.
    pub said: BTreeMap<usize, String>,
    /// Each step's deadline, by its number.
    pub deadlines: BTreeMap<usize, u64>,
    /// What the runner said where it ended before a step was done.
    pub runner: Option<String>,
}

/// The deadline of each of `names` by the steps' history at `path`, kept
/// under `tier`: the CI's rule over each step's runs that passed or hung
/// ([`deadline::said`]).
#[must_use]
pub fn deadlines(path: &Path, tier: &str, names: &[String]) -> Vec<u64> {
    let bytes = history::read(path).map_or_else(|_| Vec::new(), |read| read.kept);
    let asked = names.join("\n");
    let said = deadline::said(
        &history::fields(&bytes),
        tier,
        COUNTED,
        asked.as_bytes(),
        STEP_BOUNDS,
    );
    let unmeasured = STEP_BOUNDS.unmeasured.as_secs();
    String::from_utf8_lossy(&said)
        .lines()
        .map(|line| {
            line.split('\t')
                .next()
                .and_then(|seconds| seconds.parse().ok())
                .unwrap_or(unmeasured)
        })
        .collect()
}

/// Every step of `steps` that runs, recorded in `directory` and run
/// together by the runner, each step's files read back.
fn run_steps(
    root: &Path,
    within: &Within,
    asked: &Asked,
    steps: &[Step],
    directory: &Path,
) -> Result<Ran, Error> {
    let kept = kept_tier(within.tier, std::env::var("ATOMOS_CI_KEPT").ok());
    let names: Vec<String> = steps.iter().map(|step| step.name.clone()).collect();
    let deadlines = deadlines(&step_times(&within.history), &kept, &names);
    let mut lines = Vec::new();
    let mut numbers = Vec::new();
    let mut ran = Ran::default();
    for (number, (step, deadline)) in steps.iter().zip(&deadlines).enumerate() {
        ran.deadlines.insert(number, *deadline);
        if step.skipped.is_some() || step.refused.is_some() {
            continue;
        }
        let path = directory.join(format!("{number}.recorded"));
        recorded::write(&path, &step.programs)?;
        numbers.push(number);
        lines.push(StepLine {
            number: number.to_string(),
            deadline: Duration::from_secs(*deadline),
            recorded: path,
            network: step.network,
        });
    }
    if lines.is_empty() {
        return Ok(ran);
    }
    // What the job was started with beyond its standard streams -- the
    // run's jobserver -- is no test program's: each starts with its
    // standard streams alone, the runner drawing on the jobserver itself.
    atomos_syscall_process::process::close_on_exec_from(3).map_err(Error::Descriptors)?;
    let pool = pool::Pool::of_environment()?.ok_or(Error::Unpooled)?;
    let commit = abbreviated(crate::repository::named_commit(root, "HEAD"));
    let setting = schedule::Setting {
        jobs: asked.jobs,
        floor: STEP_BOUNDS.floor,
        ceiling: STEP_BOUNDS.unmeasured,
        history: machine_programs(&within.history),
        times: tree_programs(root, &within.history),
        tier: kept,
        kept_with: Some(commit),
        results: directory.to_owned(),
        driver: within.driver.clone(),
        bound: MachineBound::read(&root.join(crate::flakes::bound::LIST))?,
        order: schedule::Order::Slowest,
        ends_at_red: false,
        forking: Forking::read(&root.join(forking::LIST))?,
    };
    let ended = schedule::run(
        &setting,
        &lines,
        &mut Admission::new(Some(pool)),
        &atomos_output::Output::new(false),
    );
    for number in numbers {
        let read = |extension: &str| {
            std::fs::read_to_string(directory.join(format!("{number}.{extension}"))).ok()
        };
        ran.done
            .extend(read("done").map(|done| (number, done.trim_end().to_owned())));
        ran.said.extend(read("ran").map(|said| (number, said)));
    }
    // Each program's event, green run or red, handed to the run's events
    // (archreview-r76 R76-10).
    let events: String = lines
        .iter()
        .filter_map(|line| {
            std::fs::read_to_string(directory.join(format!(
                "{}{}",
                line.number,
                schedule::PROGRAM_EVENTS
            )))
            .ok()
        })
        .collect();
    handed(
        std::env::var_os(crate::partition::DIVISION).map(PathBuf::from),
        &events,
    )?;
    ran.runner = ended.err().map(|error| atomos_error::said(&error));
    Ok(ran)
}

/// The commit `commit` as a run's times name it: its first eleven
/// characters, `-` for none.
fn abbreviated(commit: Option<String>) -> String {
    commit.map_or_else(
        || "-".to_owned(),
        |commit| commit.chars().take(11).collect(),
    )
}

/// `events`, lines of JSON, appended to the file the run named for its
/// job's events (`into`, [`crate::partition::DIVISION`]), which the run
/// writes into its own as the job ends; nothing where it named none -- a
/// job started by hand.
///
/// # Errors
///
/// [`Error::Written`]: the file could not be written.
pub fn handed(into: Option<PathBuf>, events: &str) -> Result<(), Error> {
    let Some(path) = into.filter(|path| !path.as_os_str().is_empty()) else {
        return Ok(());
    };
    crate::evidence::appended(&path, crate::evidence::Absent::Made, events)
        .map_err(|source| Error::Written { path, source })
}

/// The tier a run's times are kept under, `kept` (`ATOMOS_CI_KEPT`) where
/// it names one, else `tier`, the one it behaves as.
fn kept_tier(tier: Tier, kept: Option<String>) -> String {
    match kept {
        Some(kept) if !kept.is_empty() => kept,
        _ => tier.word().to_owned(),
    }
}

/// Each step's recording kept in the run's directory `run`, where the
/// driver's verdict reads how each program was started: a file of the
/// steps' programs, its name this job's.
fn kept_for_judging(run: &Path, directory: &Path, steps: &[Step]) {
    let starts = run.join(crate::verdict::STARTS);
    if std::fs::create_dir_all(&starts).is_err() {
        return;
    }
    for number in 0..steps.len() {
        let from = directory.join(format!("{number}.recorded"));
        if from.is_file() {
            let _ = std::fs::copy(
                &from,
                starts.join(format!("{}-tests-{number}.recorded", std::process::id())),
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use atomos_conformance::lists::identity::Target;

    use super::said::{self, Done, Said};
    use super::{
        Ran, Scope, Step, chosen, deadlines, features, installed, left_to_coverage, reach, scoped,
        selection, unrecorded,
    };
    use crate::affected::Selection;
    use crate::programs::bound::Network;
    use crate::programs::recorded::Recorded;
    use crate::run::Outcome;
    use crate::skips::Allowed;
    use crate::suites::{Inventory, Suite, Unit};

    /// A program of `package`'s target `target` (`<kind>/<name>`), as
    /// cargo starts it.
    pub(super) fn program(package: &str, target: &str) -> Recorded {
        let mut program = Recorded::new(
            format!("/t/{package}/{}", target.replace('/', "-")),
            Vec::new(),
            format!("/w/crates/{package}"),
            BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]),
        );
        program.target = Target::of(target);
        program
    }

    /// A unit of `package`'s target `what`/`name` in `suite`.
    fn unit(package: &str, what: &'static str, name: &str, suite: Suite) -> Unit {
        Unit {
            package: package.to_owned(),
            name: name.to_owned(),
            what,
            gates: BTreeSet::new(),
            suite,
        }
    }

    /// Verifies: REQ-CI-6196. Technique: equivalence partitioning over an
    /// after-landing range's selection -- every crate by a change outside
    /// crates/, every crate by name, none, some. Oracle: the coordinator's
    /// ruling of 2026-12-29 on posttier, point 1 -- every crate in scope is
    /// left to coverage's instrumented run, said; any other selection is
    /// the stage's own.
    #[test]
    fn an_after_landing_range_of_every_crate_is_left_to_coverage() {
        use crate::affected::{Cause, Every, Reach, Why};

        let every = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
        let held = |names: &[&str]| -> BTreeMap<String, Cause> {
            names
                .iter()
                .map(|name| {
                    let cause = Cause {
                        path: format!("crates/{name}/src/lib.rs"),
                        reach: Reach::Holds,
                    };
                    ((*name).to_owned(), cause)
                })
                .collect()
        };
        let mut lines = Vec::new();
        let mut say = |line: &str| lines.push(line.to_owned());
        let all = Selection::Every(Every {
            path: "rust-toolchain.toml".to_owned(),
            why: Why::Maker,
        });
        assert!(left_to_coverage(&all, &every, "abc", &mut say));
        assert!(left_to_coverage(
            &Selection::Crates(held(&["a", "b"])),
            &every,
            "abc",
            &mut say
        ));
        assert!(!left_to_coverage(
            &Selection::Crates(BTreeMap::new()),
            &BTreeSet::new(),
            "abc",
            &mut say
        ));
        assert!(!left_to_coverage(
            &Selection::Crates(held(&["a"])),
            &every,
            "abc",
            &mut say
        ));
        assert_eq!(
            lines,
            ["        affected tests: every crate is in scope since abc: judged once, by the \
                 coverage stage's instrumented run (the after-landing tier)"; 2]
        );
    }

    /// Verifies: REQ-CI-484. Technique: equivalence partitioning over a
    /// change's selection -- every crate, none, some. Oracle: the
    /// selection's own telling ([`crate::affected::told`]): every crate
    /// said with the path that made it, none a pass said, some named in
    /// order with each path that took them.
    #[test]
    fn a_selection_is_the_scope_said_with_its_causes() {
        use crate::affected::{Cause, Every, Reach, Why};

        let mut lines = Vec::new();
        let every = Selection::Every(Every {
            path: "rust-toolchain.toml".to_owned(),
            why: Why::Maker,
        });
        assert_eq!(
            scoped(&every, "abc", &mut |line| lines.push(line.to_owned())),
            Some(Scope::Every)
        );
        assert_eq!(
            scoped(
                &Selection::Crates(BTreeMap::new()),
                "the start",
                &mut |line| lines.push(line.to_owned())
            ),
            None
        );
        let held = |reach: Reach| Cause {
            path: "crates/a/src/lib.rs".to_owned(),
            reach,
        };
        let some = BTreeMap::from([
            ("b".to_owned(), held(Reach::Through("a".to_owned()))),
            ("a".to_owned(), held(Reach::Holds)),
        ]);
        assert_eq!(
            scoped(&Selection::Crates(some), "abc", &mut |line| lines
                .push(line.to_owned())),
            Some(Scope::Crates(BTreeSet::from([
                "a".to_owned(),
                "b".to_owned()
            ])))
        );
        assert_eq!(
            lines,
            [
                "        affected tests: rust-toolchain.toml changed since abc, which every crate \
                 is built with: every crate",
                "        affected tests: nothing changed since the start that a crate's test reads",
                "        affected tests since abc: a b",
                "          crates/a/src/lib.rs, built from a: b",
                "          crates/a/src/lib.rs, in it: a",
            ]
        );
    }

    /// Verifies: REQ-CI-6156. Technique: equivalence partitioning -- every
    /// crate, crates with a library, crates without. Oracle: cargo's rule
    /// -- `--lib` is refused for a selection of no library, so it is asked
    /// only where one crate left has one; the rest excluded by name.
    #[test]
    fn the_build_selects_the_scope_by_excluding_the_rest() {
        // A library's target and a program's, as cargo's metadata says
        // them, listed out of their names' order.
        let answer = r#"{"packages":[{"id":"b 0.1.0","name":"b","version":"0.1.0",
            "source":null,"manifest_path":"/w/b/Cargo.toml","license":null,"categories":[],
            "links":null,"dependencies":[],"targets":[{"name":"b","kind":["bin"],
            "src_path":"/w/b/src/main.rs"}],"metadata":null,"features":{}},
            {"id":"a 0.1.0","name":"a","version":"0.1.0","source":null,
            "manifest_path":"/w/a/Cargo.toml","license":null,"categories":[],"links":null,
            "dependencies":[],"targets":[{"name":"a","kind":["lib"],
            "src_path":"/w/a/src/lib.rs"}],"metadata":null,"features":{}}],
            "workspace_members":["b 0.1.0","a 0.1.0"],"workspace_root":"/w",
            "target_directory":"/w/target"}"#;
        let members: crate::deps::metadata::Members =
            atomos_json::from_slice(answer.as_bytes()).expect("read");
        assert_eq!(
            selection(&Scope::Every, &members),
            ["--workspace", "--lib", "--bins", "--tests"]
        );
        assert_eq!(
            selection(&Scope::Crates(BTreeSet::from(["a".to_owned()])), &members),
            [
                "--workspace",
                "--exclude",
                "b",
                "--lib",
                "--bins",
                "--tests"
            ]
        );
        assert_eq!(
            selection(&Scope::Crates(BTreeSet::from(["b".to_owned()])), &members),
            ["--workspace", "--exclude", "a", "--bins", "--tests"]
        );
    }

    /// Verifies: REQ-CI-6156, REQ-CI-6126. Technique: differential -- a
    /// workspace of the test's own, one crate whose manifest puts its
    /// library at another path (`[lib] path = "src/other.rs"`, no
    /// `src/lib.rs`) beside a crate of a program alone, read by cargo
    /// itself. Oracle: cargo's metadata, the one answer: the tests job and
    /// the first answer both ask `--lib` for the crate of the library at
    /// another path, and neither for the program's crate alone.
    #[test]
    fn a_library_at_another_path_is_built_by_the_tests_job_and_the_first_answer_alike() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let root = directory.path();
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"elsewhere\", \"program\"]\nresolver = \"3\"\n",
            ),
            (
                "elsewhere/Cargo.toml",
                "[package]\nname = \"elsewhere\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [lib]\npath = \"src/other.rs\"\n",
            ),
            ("elsewhere/src/other.rs", ""),
            (
                "program/Cargo.toml",
                "[package]\nname = \"program\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("program/src/main.rs", "fn main() {}\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        assert!(!root.join("elsewhere/src/lib.rs").exists());
        let found = crate::deps::metadata::members(
            root,
            "the workspace",
            &crate::process::Program::cargo(),
        )
        .expect("cargo said the workspace's crates");
        let first = crate::first_answer::members(&found, root);
        for (chosen, left, library) in [
            ("elsewhere", "program", true),
            ("program", "elsewhere", false),
        ] {
            let mut expected = vec!["--workspace", "--exclude", left];
            if library {
                expected.push("--lib");
            }
            expected.extend(["--bins", "--tests"]);
            assert_eq!(
                selection(&Scope::Crates(BTreeSet::from([chosen.to_owned()])), &found),
                expected,
                "the tests job, {chosen}"
            );
            assert_eq!(
                crate::first_answer::words(&first, &[chosen.to_owned()]),
                expected,
                "the first answer, {chosen}"
            );
        }
    }

    /// Verifies: REQ-CI-6156. Technique: decision table over a feature --
    /// the product's, `network`, each of rule 33's left out, one turning
    /// one on by its own name, a dependency's, an optional dependency's,
    /// by `dep:`, two that turn each other on -- and a crate out of scope.
    /// Oracle: the one build's rule -- every feature but those of the
    /// suites a block's stages do not run, and any that turns one on.
    #[test]
    fn the_build_turns_on_every_feature_but_those_of_suites_left_out() {
        let answer = r#"{"packages":[{"id":"a 0.1.0","name":"a","version":"0.1.0",
            "source":null,"manifest_path":"/w/a/Cargo.toml","license":null,"categories":[],
            "links":null,"dependencies":[],"targets":[],"metadata":null,"features":{
            "harness":[],"network":[],"kms":[],"qemu":[],"real-world":[],
            "all":["harness","kms"],"through":["x/kms"],"maybe":["x?/real-world"],
            "via":["dep:x"],"plain":["x/harness"],"loop":["round"],"round":["loop"]}},
            {"id":"b 0.1.0","name":"b","version":"0.1.0","source":null,
            "manifest_path":"/w/b/Cargo.toml","license":null,"categories":[],"links":null,
            "dependencies":[],"targets":[],"metadata":null,"features":{"other":[]}}],
            "workspace_members":["a 0.1.0","b 0.1.0"],"workspace_root":"/w",
            "target_directory":"/w/target"}"#;
        let members: crate::deps::metadata::Members =
            atomos_json::from_slice(answer.as_bytes()).expect("read");
        assert_eq!(
            features(&members, &Scope::Every),
            [
                "a/harness",
                "a/loop",
                "a/network",
                "a/plain",
                "a/round",
                "a/via",
                "b/other"
            ]
        );
        assert_eq!(
            features(&members, &Scope::Crates(BTreeSet::from(["b".to_owned()]))),
            ["b/other"]
        );
    }

    /// Verifies: REQ-CI-6156. Technique: fault injection -- doc tests run,
    /// a program run past the recorder, none -- and boundary: as many run
    /// as recorded. Oracle: the shell's refusals, word for word.
    #[test]
    fn a_build_that_ran_past_the_recorder_is_refused() {
        let ran = "   Compiling a\n     Running unittests src/lib.rs (/t/a)\n     Running tests/x.rs (/t/x)\n";
        assert_eq!(unrecorded(ran, 2), None);
        assert_eq!(
            unrecorded(ran, 1).as_deref(),
            Some("cargo ran 2 program(s), and its runner recorded 1: another runner took them")
        );
        assert_eq!(
            unrecorded("   Doc-tests a\n", 0).as_deref(),
            Some(
                "doc tests are run by rustdoc, not by the driver's runner: a step does not run \
                 them"
            )
        );
    }

    /// Verifies: REQ-CI-588. Technique: partition by suite -- the ordinary
    /// suite, the network's of two crates, the acceptance tests', a target
    /// in none. Oracle: the stages of each suite -- the ordinary one step
    /// on a network of each program's own, each crate's network targets a
    /// step on the machine's that fails where it runs no test, the
    /// acceptance tests none of these stages', a target in no suite a
    /// failure that names it.
    #[test]
    fn the_programs_are_parted_into_steps_by_their_targets_suites() {
        let inventory = Inventory {
            units: vec![
                unit("a", "lib", "a", Suite::Ordinary),
                unit("a", "test", "net", Suite::Network),
                unit("a", "test", "boot", Suite::Acceptance),
                unit("b", "test", "net", Suite::Network),
            ],
            findings: Vec::new(),
            measured: std::collections::BTreeMap::new(),
            roots: std::collections::BTreeMap::new(),
        };
        let programs = [
            program("a", "lib/a"),
            program("a", "test/net"),
            program("a", "test/boot"),
            program("b", "test/net"),
        ];
        let steps = chosen(&Scope::Every, &programs, &inventory).expect("chosen");
        let shape: Vec<(String, Network, bool, usize)> = steps
            .iter()
            .map(|step| {
                (
                    step.name.clone(),
                    step.network,
                    step.nothing_fails,
                    step.programs.len(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                ("L1-L2 tests".to_owned(), Network::Own, false, 1),
                (
                    "a's tests over the network".to_owned(),
                    Network::Machine,
                    true,
                    1
                ),
                (
                    "b's tests over the network".to_owned(),
                    Network::Machine,
                    true,
                    1
                ),
            ]
        );
        let of_crates = chosen(
            &Scope::Crates(BTreeSet::from(["a".to_owned()])),
            &programs[..1],
            &inventory,
        )
        .expect("chosen");
        assert_eq!(of_crates[0].name, "L1-L2 tests of a");
        let unsuited =
            chosen(&Scope::Every, &[program("c", "test/x")], &inventory).expect_err("refused");
        assert_eq!(
            atomos_error::said(&unsuited),
            "c test/x: its target is in no suite the driver reads (cargo xtask suite list)"
        );
    }

    /// Verifies: REQ-CI-588. Technique: equivalence partitioning -- every
    /// host reached, one not. Oracle: the shell's network steps -- each
    /// step on the machine's network skipped, named with the host, where
    /// one is not reached; the others untouched.
    #[test]
    fn a_host_out_of_reach_skips_the_steps_over_the_network_by_name() {
        let steps = || {
            vec![
                Step::of("L1-L2 tests".to_owned(), "", Network::Own, Vec::new()),
                Step::of(
                    "a's tests over the network".to_owned(),
                    "",
                    Network::Machine,
                    Vec::new(),
                ),
            ]
        };
        let mut own = vec![steps().remove(0)];
        reach(&mut own, &["one"], &|_| false);
        assert_eq!(
            own[0].skipped, None,
            "no step on the machine's network asks"
        );
        let mut reached = steps();
        reach(&mut reached, &["one", "two"], &|_| true);
        assert!(reached.iter().all(|step| step.skipped.is_none()));
        let mut unreached = steps();
        let mut refused = steps().remove(1);
        refused.name = "b's tests over the network".to_owned();
        refused.refused = Some("b: no ignored test is named x any more".to_owned());
        unreached.push(refused);
        reach(&mut unreached, &["one", "two"], &|host| host == "one");
        assert_eq!(unreached[0].skipped, None);
        assert_eq!(unreached[2].skipped, None, "a refusal stays one");
        assert_eq!(
            unreached[1].skipped.as_deref(),
            Some("a's tests over the network: two is not reachable from here")
        );
    }

    /// Verifies: REQ-CI-561. Technique: boundary -- a step never measured,
    /// one measured fast, one measured slow. Oracle: the CI's one rule of
    /// a deadline (decision 0144 point 4): the bound of the never measured,
    /// the floor, three times the slowest of the last runs.
    #[test]
    fn a_step_s_deadline_is_drawn_from_its_runs_in_the_history() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let path = directory.path().join("steps.tsv");
        for (seconds, name) in [(10.0, "fast"), (400.0, "slow")] {
            crate::history::append(
                &path,
                &crate::history::Row {
                    when: "1797800000".to_owned(),
                    tier: "feature".to_owned(),
                    tree: "-".to_owned(),
                    seconds,
                    result: "ok".to_owned(),
                    name: name.to_owned(),
                    processor: None,
                    work: None,
                    load: None,
                },
            )
            .expect("kept");
        }
        assert_eq!(
            deadlines(
                &path,
                "feature",
                &["new".to_owned(), "fast".to_owned(), "slow".to_owned()]
            ),
            [1800, 300, 1200]
        );
    }

    /// Verifies: REQ-CI-6156. Technique: equivalence partitioning -- every
    /// path there, one missing. Oracle: the shell's check -- the first
    /// missing named, as `ci/host-setup.sh` installs it.
    #[test]
    fn a_program_the_tests_start_that_is_not_installed_fails_named() {
        assert!(installed(&["/a", "/b"], &|_| true).is_ok());
        let missing = installed(&["/a", "/b"], &|path| path == "/a").expect_err("refused");
        assert_eq!(
            atomos_error::said(&missing),
            "L1-L2 tests: /b is not installed, and the workspace's tests start it: run \
             ci/host-setup.sh"
        );
    }

    /// The runs of `ran` with step 0's `.done` line `done` and `.ran` text
    /// `log`.
    fn ran_with(done: &str, log: &str) -> Ran {
        Ran {
            done: BTreeMap::from([(0, done.to_owned())]),
            said: BTreeMap::from([(0, log.to_owned())]),
            ..Ran::default()
        }
    }

    /// A step called `name`, on `network`, that `fails` where it counts no
    /// test.
    fn step_of(name: &str, network: Network, fails: bool) -> Step {
        let mut step = Step::of(name.to_owned(), "they ran no test", network, Vec::new());
        step.nothing_fails = fails;
        step
    }

    /// Verifies: REQ-CI-561. Technique: state transition over a step's
    /// end -- passed with tests, passed with none (a skip, or a failure
    /// for a step that names what it runs), a program's `skipped:` line,
    /// failed, past its deadline. Oracle: the shell's `test_step_said`,
    /// line for line.
    #[test]
    fn a_step_is_said_as_the_shell_said_it() {
        // The log the runner names, read: nothing where it wrote none.
        let nothing = super::read_or_nothing;
        let passed = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n\
                      test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n\
                      skipped: no swtpm\n";
        let ok = said::step(
            &step_of("L1-L2 tests", Network::Own, false),
            0,
            &ran_with("ok 12.0 5.5 2 300 - 0 -", passed),
            &nothing,
        );
        assert_eq!(
            ok,
            Said {
                lines: vec![
                    "        L1-L2 tests passed (5 tests in 2 program(s), 12.0 s together, the \
                     slowest 5.5 s)"
                        .to_owned()
                ],
                failure: None,
                skips: vec!["L1-L2 tests: no swtpm".to_owned()],
                kept: Some((12.0, "ok")),
            }
        );
        let none = ran_with("ok 0.1 0.1 1 300 - 0 -", "test result: ok. 0 passed;\n");
        let skipped = said::step(&step_of("x", Network::Own, false), 0, &none, &nothing);
        assert_eq!(skipped.skips, ["x: they ran no test"]);
        assert_eq!(skipped.failure, None);
        let refused = said::step(&step_of("x", Network::Own, true), 0, &none, &nothing);
        assert_eq!(refused.failure.as_deref(), Some("x: they ran no test"));
        let failed = said::step(
            &step_of("x", Network::Own, false),
            0,
            &ran_with("failed 1.0 1.0 1 300 - 0 -", "test a ... FAILED\n"),
            &nothing,
        );
        assert_eq!(failed.lines, ["test a ... FAILED"]);
        assert_eq!(failed.failure.as_deref(), Some("x failed"));
        assert_eq!(failed.kept, Some((1.0, "failed")));
        let hung = said::step(
            &step_of("x", Network::Own, false),
            0,
            &ran_with(
                "hung 300.0 300.0 1 300 300.0 0 /t/late.log",
                "test a ... ok\n",
            ),
            &|log| {
                assert_eq!(log, "/t/late.log");
                "     Running /t/p\ntest slow ... ".to_owned()
            },
        );
        assert_eq!(
            hung.failure.as_deref(),
            Some("x ran past its deadline of 300 s, still running slow")
        );
        assert_eq!(hung.kept, Some((300.0, "hung")));
        // The runner's second line, what the late program's deadline was
        // drawn from, said as the shell's DEADLINE line said it.
        let drawn = said::step(
            &step_of("x", Network::Own, false),
            0,
            &ran_with(
                "hung 300.0 300.0 1 300 300.0 0 /t/late.log\nnever measured here",
                "test a ... ok\n",
            ),
            &|_| "     Running /t/p\ntest slow ... ".to_owned(),
        );
        assert_eq!(
            drawn.failure.as_deref(),
            Some("x ran past its deadline of 300 s (never measured here), still running slow")
        );
    }

    /// Verifies: REQ-CI-561. Technique: state transition over a step's
    /// end -- ended by a signal, a registry's limit, not run by the
    /// runner, skipped and refused before it ran. Oracle: the shell's
    /// `test_step_said`, line for line.
    #[test]
    fn a_step_cut_short_or_never_run_is_said_as_the_shell_said_it() {
        // The log the runner names, read: nothing where it wrote none.
        let nothing = super::read_or_nothing;
        let ended = said::step(
            &step_of("x", Network::Own, false),
            0,
            &ran_with("ended 9.0 9.0 3 300 9.0 2 -", ""),
            &nothing,
        );
        assert_eq!(
            ended.failure.as_deref(),
            Some(
                "x was ended with the steps run beside it, by a signal to the job: no program of \
                 it was running then; 2 of its 3 program(s) not started"
            )
        );
        let limited = said::step(
            &step_of("a's tests over the network", Network::Machine, true),
            0,
            &ran_with("failed 1.0 1.0 1 300 - 0 -", "the registry answered 429\n"),
            &nothing,
        );
        assert_eq!(
            limited.skips,
            [
                "a's tests over the network: the registry is rate-limiting anonymous callers right now"
            ]
        );
        let unreported = said::step(
            &step_of("x", Network::Own, false),
            0,
            &Ran::default(),
            &nothing,
        );
        assert_eq!(unreported.failure.as_deref(), Some("x failed"));
        assert_eq!(
            unreported.lines,
            ["x: the driver's runner said nothing of this step"]
        );
        let mut aside = step_of("x", Network::Own, false);
        aside.skipped = Some("x: msgfmt not installed".to_owned());
        assert_eq!(
            said::step(&aside, 0, &Ran::default(), &nothing).skips,
            ["x: msgfmt not installed"]
        );
        aside.skipped = None;
        aside.refused = Some("x: no ignored test is named y any more".to_owned());
        assert_eq!(
            said::step(&aside, 0, &Ran::default(), &nothing)
                .failure
                .as_deref(),
            Some("x: no ignored test is named y any more")
        );
    }

    /// Verifies: REQ-CI-561. Technique: equivalence partitioning of a log
    /// cut off -- a test without its result, tests said to run long, a
    /// program started, nothing. Oracle: the shell's `still_running`.
    #[test]
    fn what_a_run_cut_off_was_still_running_is_named() {
        assert_eq!(
            said::still_running("test a ... ok\ntest b ... "),
            "still running b"
        );
        assert_eq!(
            said::still_running(
                "test a has been running for over 60 seconds\ntest b has been running for over \
                 60 seconds\ntest b ... ok\n"
            ),
            "still running a"
        );
        assert_eq!(said::still_running("     Running /t/p\n"), "still in /t/p");
        assert_eq!(said::still_running(""), "still building or starting");
        assert_eq!(Done::of("ok 1 x"), None);
        assert_eq!(Done::of(""), None);
    }

    /// Verifies: REQ-CI-561. Technique: decision table over the steps'
    /// failures and skips, a skip allowed or not, a run strict or not.
    /// Oracle: the driver's one judging of skips -- failed naming each
    /// failure, a skip no row allows refused, a strict run's every skip
    /// refused, every skip allowed a skipped job.
    #[test]
    fn the_job_s_outcome_is_its_steps_failures_and_its_skips_judged() {
        let allowed = Allowed::read("# kind: exceptions\n# columns:\treason\twhy\nx: *\twhy not\n")
            .expect("read");
        let skip = |reason: &str| Said {
            skips: vec![reason.to_owned()],
            ..Said::default()
        };
        let fail = Said {
            lines: vec!["test y ... FAILED".to_owned()],
            failure: Some("y failed".to_owned()),
            ..Said::default()
        };
        let mut lines = Vec::new();
        let mut say = |line: &str| lines.push(line.to_owned());
        assert_eq!(
            said::concluded(&[], &allowed, false, &mut say),
            Outcome::Passed
        );
        assert_eq!(
            said::concluded(&[skip("x: a")], &allowed, false, &mut say),
            Outcome::Skipped(vec!["x: a".to_owned()])
        );
        assert!(matches!(
            said::concluded(&[skip("z: a")], &allowed, false, &mut say),
            Outcome::Failed(_)
        ));
        assert!(matches!(
            said::concluded(&[skip("x: a")], &allowed, true, &mut say),
            Outcome::Failed(_)
        ));
        assert_eq!(
            said::concluded(&[fail, skip("x: a")], &allowed, false, &mut say),
            Outcome::Failed("y failed".to_owned())
        );
        assert!(lines.contains(&"  FAIL  y failed".to_owned()), "{lines:?}");
        assert!(lines.contains(&"test y ... FAILED".to_owned()), "{lines:?}");
    }

    /// The one build of the workspace at `root`, each crate's library,
    /// its recorder `true`, which records nothing: what it returned, and
    /// what it said.
    fn built_in(root: &Path) -> (Result<Vec<Recorded>, super::Error>, String) {
        let recording = root.join("recorded");
        let selection = vec!["--workspace".to_owned(), "--lib".to_owned()];
        let cargo = crate::process::Program::cargo();
        let setting = super::Built {
            root,
            driver: Path::new("true"),
            cargo: &cargo,
            recording: &recording,
            selection: &selection,
            features: &[],
            left_out: &[],
        };
        let mut said = String::new();
        let built = super::built(&setting, &mut |line| said.push_str(line));
        (built, said)
    }

    /// A workspace of two at `root`, b using a, and its lock as cargo
    /// writes it: by `generate-lockfile`, the one call that writes a lock,
    /// which starts cargo without [`crate::process::Program::cargo`]'s
    /// `--locked`.
    fn locked_workspace(root: &std::path::Path) {
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"3\"\n",
            ),
            (
                "a/Cargo.toml",
                "[package]\nname = \"atomos-lock-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("a/src/lib.rs", ""),
            (
                "b/Cargo.toml",
                "[package]\nname = \"atomos-lock-b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [dependencies]\natomos-lock-a = { path = \"../a\" }\n",
            ),
            ("b/src/lib.rs", ""),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let written = crate::process::Program::new(cargo)
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Build.duration())
            .expect("cargo ran");
        assert!(written.exit.success(), "{written:?}");
    }

    /// Verifies: REQ-CI-6160. Technique: breaker -- a workspace given a
    /// member its lock does not hold, built by the one build of the tests
    /// job, and the same tree after the lock's writer wrote it anew.
    /// Oracle: specification -- the driver's cargo resolves nothing anew:
    /// the build is refused by cargo's own message, and passes the lock
    /// once its writer wrote it.
    #[test]
    fn a_manifest_changed_without_its_lock_is_refused_by_cargo_s_own_message() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        locked_workspace(root);
        std::fs::create_dir_all(root.join("c/src")).expect("made");
        std::fs::write(
            root.join("c/Cargo.toml"),
            "[package]\nname = \"atomos-lock-c\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("written");
        std::fs::write(root.join("c/src/lib.rs"), "").expect("written");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"b\", \"c\"]\nresolver = \"3\"\n",
        )
        .expect("written");
        let lock = std::fs::read(root.join("Cargo.lock")).expect("the lock");
        let (refused, said) = built_in(root);
        assert!(matches!(refused, Err(super::Error::Unbuilt)), "{refused:?}");
        assert!(
            said.contains("because --locked was passed"),
            "cargo's own refusal: {said}"
        );
        assert_eq!(
            std::fs::read(root.join("Cargo.lock")).expect("the lock"),
            lock,
            "the lock left as it was"
        );
        let cargo_of = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let written = crate::process::Program::new(cargo_of)
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Build.duration())
            .expect("cargo ran");
        assert!(written.exit.success(), "{written:?}");
        let (built, said) = built_in(root);
        assert!(
            !said.contains("--locked was passed"),
            "the tree read once the lock holds it: {said}"
        );
        assert!(
            matches!(built, Err(super::Error::Unrecorded(_))),
            "built, and its programs run past a recorder that records nothing: {built:?}"
        );
    }

    /// The run of a test's own in `run`, the machine's history in
    /// `history`.
    fn within(run: &Path, history: &Path) -> crate::task::Within {
        crate::task::Within {
            tier: crate::model::Tier::Feature,
            strict: false,
            run: run.to_owned(),
            history: history.to_owned(),
            driver: std::path::PathBuf::from("/nonexistent/atomos-xtask"),
            base: None,
            handed: crate::base::Handed::default(),
            cores: None,
            record: None,
            built_only: false,
        }
    }

    /// Git asked in `root`, which must agree, as a committer of no name.
    pub(crate) fn git(root: &Path, arguments: &[&str]) {
        let said = crate::process::Program::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    }

    /// The job of `stage` run over `root` in `within`: its outcome, and
    /// what it said, kept in the run's history's directory, outside the
    /// repository.
    fn job(
        root: &Path,
        stage: crate::model::Stage,
        within: &crate::task::Within,
    ) -> (Outcome, String) {
        let log = within.history.with_extension("log");
        let file = std::fs::File::create(&log).expect("its log");
        let outcome = super::run(root, stage, file, within);
        (outcome, std::fs::read_to_string(&log).expect("its log"))
    }

    /// Verifies: REQ-CI-6154. Technique: state transition over a job's
    /// start -- the affected stage given a base no commit is, the
    /// mechanism stage, the affected stage over a change of nothing, and
    /// over a change whose run cannot hold the job's files. Oracle:
    /// specification -- a change with no base fails the job, said; the
    /// mechanism stage tests every crate, and fails where it cannot run; a
    /// change that reaches no crate's test passes; the files the job
    /// cannot make fail it, named; after a landing, a range of every crate
    /// passes, left to coverage.
    #[test]
    fn the_job_fails_said_until_it_has_a_scope_and_a_place_for_its_files() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let repository = root.join("repository");
        locked_workspace(&repository);
        atomos_testkit::repository::made(&repository, &["-b", "develop"]);
        // The job's run, which cannot be made: no job of these builds.
        let unmade = within(&root.join("nonexistent/run"), &root.join("history"));
        let absent = crate::task::Within {
            base: Some("absent".to_owned()),
            ..unmade.clone()
        };
        let (outcome, said) = job(&repository, crate::model::Stage::Affected, &absent);
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the change has no base")),
            "{outcome:?}"
        );
        assert!(said.starts_with("  FAIL  the change has no base"), "{said}");
        let (outcome, said) = job(&repository, crate::model::Stage::Mechanism, &unmade);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(said.starts_with("  FAIL  "), "{said}");
        assert_eq!(
            super::scope(root, crate::model::Stage::Mechanism, &unmade, &mut |_| {})
                .expect("a scope"),
            Some(Scope::Every)
        );
        git(&repository, &["add", "."]);
        git(&repository, &["commit", "-q", "-m", "first"]);
        let based = crate::task::Within {
            base: Some("HEAD".to_owned()),
            ..unmade
        };
        let (outcome, said) = job(&repository, crate::model::Stage::Affected, &based);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(said.contains("nothing changed since"), "{said}");
        // The workspace's manifest changed in a comment alone: nothing.
        let manifest = std::fs::read_to_string(repository.join("Cargo.toml")).expect("read");
        std::fs::write(
            repository.join("Cargo.toml"),
            format!("{manifest}# Changed.\n"),
        )
        .expect("changed");
        let (outcome, said) = job(&repository, crate::model::Stage::Affected, &based);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(said.contains("nothing changed since"), "{said}");
        // What every crate is built with changed: every crate tested.
        std::fs::create_dir_all(repository.join(".cargo")).expect("made");
        std::fs::write(repository.join(".cargo/config.toml"), "# Changed.\n").expect("written");
        let (outcome, said) = job(&repository, crate::model::Stage::Affected, &based);
        assert!(
            said.contains(".cargo/config.toml changed since"),
            "{outcome:?}: {said}"
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.contains("nonexistent/run could not be written")),
            "{outcome:?}: {said}"
        );
        // After a landing, the same range is left to coverage's run.
        let after = crate::task::Within {
            tier: crate::model::Tier::AfterLanding,
            ..based
        };
        let (outcome, said) = job(&repository, crate::model::Stage::Affected, &after);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains("judged once, by the coverage stage's instrumented run"),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6156. Technique: equivalence partitioning of what
    /// the job is handed -- nothing, tests left out among empty lines, a
    /// count of programs at once, none, a word, a sign. Oracle: the
    /// shell's reading: a word a line, empty lines none; a quarter of the
    /// processors where no count is given; a count of at least one, else
    /// refused by name.
    #[test]
    fn what_the_job_is_handed_is_read_or_refused() {
        let handed = |left: Option<&str>, jobs: Option<&str>| {
            let (left, jobs) = (left.map(str::to_owned), jobs.map(str::to_owned));
            super::asked(&move |name| {
                if name == "ATOMOS_CI_LEFT_OUT" {
                    left.clone()
                } else {
                    jobs.clone()
                }
            })
        };
        let none = handed(None, None).expect("read");
        assert_eq!(none.left_out, Vec::<String>::new());
        assert!(none.jobs >= 1);
        let some = handed(Some("--skip\n\nslow\n"), Some("3")).expect("read");
        assert_eq!(some.left_out, ["--skip", "slow"]);
        assert_eq!(some.jobs, 3);
        for word in ["0", "x", "+2"] {
            let refused = handed(None, Some(word)).err().expect("refused");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "ATOMOS_TEST_PROGRAMS_JOBS is \"{word}\", not a count of programs at once \
                     of at least 1"
                )
            );
        }
    }

    /// A cargo of a test's own at `path`: it says the host where asked
    /// `-vV` -- and removes itself after, where `once` -- and otherwise
    /// writes what it is asked to `<path>.asked` and fails, saying so.
    fn cargo_at(path: &Path, once: bool) -> crate::process::Program {
        let removed = if once { "rm -- \"$0\"; " } else { "" };
        atomos_testkit::executable::write(
            path,
            format!(
                "#!/bin/sh\ncase \"$1\" in\n-vV) echo 'host: x86_64-unknown-linux-gnu'; \
                 {removed}exit 0 ;;\nesac\necho \"$*\" > \"$0.asked\"\necho 'error: no build' >&2\n\
                 exit 101\n"
            ),
            0o755,
        );
        crate::process::Program::new(path)
    }

    /// Verifies: REQ-CI-6156. Technique: fault injection into the one
    /// build -- cargo not there, its recording not writable, cargo gone
    /// once it named the host, the build failing with features and tests
    /// left out. Oracle: the shell's build -- each failure said by what
    /// failed; the features and the words handed every program in cargo's
    /// command, as the build's own.
    #[test]
    fn the_build_fails_said_by_what_failed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let selection = ["--workspace".to_owned()];
        let features = ["a/x".to_owned(), "b/y".to_owned()];
        let left_out = ["--skip".to_owned(), "slow".to_owned()];
        let build = |cargo: &crate::process::Program, recording: &Path| {
            let setting = super::Built {
                root,
                driver: Path::new("/nonexistent/atomos-xtask"),
                cargo,
                recording,
                selection: &selection,
                features: &features,
                left_out: &left_out,
            };
            let mut said = String::new();
            let built = super::built(&setting, &mut |line| said.push_str(line));
            (built.map(|programs| programs.len()), said)
        };
        let recording = root.join("recorded");
        let (absent, _) = build(
            &crate::process::Program::new("/nonexistent/cargo"),
            &recording,
        );
        assert!(
            atomos_error::said(&absent.expect_err("refused"))
                .starts_with("cargo could not be asked its version"),
        );
        let failing = cargo_at(&root.join("cargo"), false);
        let (unwritten, _) = build(&failing, &root.join("nonexistent/recorded"));
        assert!(
            atomos_error::said(&unwritten.expect_err("refused")).starts_with(&format!(
                "{} could not be written",
                root.join("nonexistent/recorded").display()
            )),
        );
        let (unbuilt, said) = build(&failing, &recording);
        assert!(matches!(unbuilt, Err(super::Error::Unbuilt)), "{unbuilt:?}");
        assert_eq!(said, "error: no build");
        let asked =
            std::fs::read_to_string(root.join("cargo.asked")).expect("what cargo was asked");
        assert!(
            asked.ends_with(
                "test --message-format=json-render-diagnostics --workspace --features a/x,b/y \
                 -- --skip slow\n"
            ),
            "{asked}"
        );
        let (gone, _) = build(&cargo_at(&root.join("once"), true), &recording);
        assert!(
            atomos_error::said(&gone.expect_err("refused"))
                .starts_with("cargo could not be asked to build the test programs"),
        );
    }

    /// Verifies: REQ-CI-588. Technique: equivalence partitioning of a host
    /// -- one listening, a name no resolver knows (RFC 6761's `.invalid`).
    /// Oracle: TCP's connection: reached where a connection is made within
    /// the bound, never where no address is.
    #[test]
    fn a_host_is_reached_where_a_connection_is_made() {
        let within = atomos_testkit::timeout::Timeout::Answer.duration();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        assert!(super::reachable("127.0.0.1", port, within));
        assert!(!super::reachable("atomos-unreached.invalid", port, within));
        // A name no resolver answers, on the port a group asks of a host.
        assert!(!super::reached("atomos-unreached.invalid"));
    }

    /// Verifies: REQ-CI-561. Technique: state transition -- every step
    /// skipped or refused before it runs. Oracle: the runner is started
    /// for no step: each step's deadline drawn, nothing run, nothing read.
    #[test]
    fn steps_that_do_not_run_start_no_runner() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let mut skipped = step_of("x", Network::Own, false);
        skipped.skipped = Some("x: msgfmt not installed".to_owned());
        let mut refused = step_of("y", Network::Own, false);
        refused.refused = Some("y: gone".to_owned());
        let asked = super::Asked {
            left_out: Vec::new(),
            jobs: 1,
        };
        let ran = super::run_steps(
            root,
            &within(root, &root.join("history")),
            &asked,
            &[skipped, refused],
            root,
        )
        .expect("ran");
        assert_eq!(
            ran,
            Ran {
                deadlines: BTreeMap::from([(0, 1800), (1, 1800)]),
                ..Ran::default()
            }
        );
    }

    /// Verifies: REQ-CI-6158, REQ-CI-561. Technique: equivalence
    /// partitioning -- a commit and none; a tier kept, an empty one, none;
    /// a file of events named, named empty, not named, not writable; a log
    /// written and not; a list of skips, a malformed one, none. Oracle:
    /// specification -- a commit by its first eleven characters, `-` for
    /// none; the tier kept, else the run's; events appended where a file
    /// is named, a file that cannot be written failing the job; a log the
    /// runner never wrote read as nothing; the skips the list allows, none
    /// without one, a list out of its form refused.
    #[test]
    fn what_the_run_hands_and_keeps_is_read_as_it_names_it() {
        assert_eq!(super::abbreviated(None), "-");
        assert_eq!(
            super::abbreviated(Some("f6554b6e204b474d9fb315c8658a646abcd81201".to_owned())),
            "f6554b6e204"
        );
        let feature = crate::model::Tier::Feature;
        assert_eq!(super::kept_tier(feature, None), "feature");
        assert_eq!(super::kept_tier(feature, Some(String::new())), "feature");
        assert_eq!(
            super::kept_tier(feature, Some("release".to_owned())),
            "release"
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        super::handed(None, "{}\n").expect("nothing named");
        super::handed(Some(std::path::PathBuf::new()), "{}\n").expect("named empty");
        let events = root.join("events.jsonl");
        super::handed(Some(events.clone()), "{\"a\":1}\n").expect("appended");
        super::handed(Some(events.clone()), "{\"b\":2}\n").expect("appended");
        assert_eq!(
            std::fs::read_to_string(&events).expect("the events"),
            "{\"a\":1}\n{\"b\":2}\n"
        );
        let unwritten =
            super::handed(Some(root.join("nonexistent/events")), "{}\n").expect_err("refused");
        assert!(
            matches!(unwritten, super::Error::Written { .. }),
            "{unwritten:?}"
        );
        assert_eq!(
            super::read_or_nothing(&events.display().to_string()),
            "{\"a\":1}\n{\"b\":2}\n"
        );
        assert_eq!(super::read_or_nothing("/nonexistent/log"), "");
        assert_eq!(super::allowed_in(root).expect("none"), Allowed::default());
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join(crate::skips::LIST),
            "# kind: exceptions\n# columns:\treason\twhy\nx: *\twhy not\n",
        )
        .expect("written");
        assert_eq!(
            super::allowed_in(root).expect("read"),
            Allowed::read("# kind: exceptions\n# columns:\treason\twhy\nx: *\twhy not\n")
                .expect("read")
        );
        std::fs::write(root.join(crate::skips::LIST), "no list\n").expect("written");
        assert!(super::allowed_in(root).is_err());
    }

    /// Verifies: REQ-CI-561. Technique: equivalence partitioning -- a step
    /// that ran, one that did not, a history that cannot be written; a
    /// run's directory, one that cannot be made, a step recorded and one
    /// not. Oracle: the shell's `keep_time`: the time of each step that
    /// ran kept, one that cannot be kept said and failing nothing; each
    /// recording kept for the verdict, none where the directory cannot be.
    #[test]
    fn the_steps_times_and_recordings_are_kept_where_they_can_be() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let steps = [
            step_of("ran", Network::Own, false),
            step_of("aside", Network::Own, false),
        ];
        let said = [
            Said {
                kept: Some((2.0, "ok")),
                ..Said::default()
            },
            Said::default(),
        ];
        let mut lines = Vec::new();
        let mut say = |line: &str| lines.push(line.to_owned());
        super::kept_times(
            &within(root, &root.join("history")),
            &steps,
            &said,
            &mut say,
        );
        let kept = std::fs::read_to_string(super::step_times(&root.join("history")))
            .expect("the steps' history");
        assert_eq!(
            kept.lines().filter(|line| !line.starts_with('#')).count(),
            1,
            "{kept}"
        );
        assert!(kept.contains("\tran"), "{kept}");
        std::fs::write(root.join("file"), "").expect("written");
        super::kept_times(&within(root, &root.join("file")), &steps, &said, &mut say);
        // The one line said: the second history's, the first kept.
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("        the time of ran could not be kept in "),
            "{lines:?}"
        );
        let recorded = root.join("recorded");
        std::fs::create_dir_all(&recorded).expect("made");
        std::fs::write(recorded.join("0.recorded"), "a line\n").expect("written");
        super::kept_for_judging(&root.join("file"), &recorded, &steps);
        let run = root.join("run");
        super::kept_for_judging(&run, &recorded, &steps);
        let starts: Vec<String> = std::fs::read_dir(run.join(crate::verdict::STARTS))
            .expect("the starts")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(starts, [format!("{}-tests-0.recorded", std::process::id())]);
    }

    /// Verifies: REQ-CI-561. Technique: state transition over a step's
    /// end -- never reported while the runner said why it ended, ended
    /// with a program running, cut off where a test was said to run long
    /// twice. Oracle: the shell's `test_step_said` and `still_running`:
    /// the runner's words; the program that had run longest, named by
    /// what it still ran; each test running long named once.
    #[test]
    fn a_step_the_runner_left_names_what_it_said_and_what_still_ran() {
        let left = Ran {
            runner: Some("the pool ran dry".to_owned()),
            ..Ran::default()
        };
        let unreported = said::step(
            &step_of("x", Network::Own, false),
            0,
            &left,
            &super::read_or_nothing,
        );
        assert_eq!(
            unreported.lines,
            ["x: the driver's runner ended before this step was done, saying: the pool ran dry"]
        );
        let ended = said::step(
            &step_of("x", Network::Own, false),
            0,
            &ran_with("ended 9.0 9.0 3 300 7.5 1 /t/late.log", ""),
            &|log| {
                assert_eq!(log, "/t/late.log");
                "test a ... ok\ntest slow ... ".to_owned()
            },
        );
        assert_eq!(
            ended.failure.as_deref(),
            Some(
                "x was ended with the steps run beside it, by a signal to the job: the program \
                 that had run longest of those still running, for 7.5 s, was still running \
                 slow; 1 of its 3 program(s) not started"
            )
        );
        assert_eq!(
            said::still_running(
                "test a has been running for over 60 seconds\ntest a has been running for over \
                 60 seconds\n"
            ),
            "still running a"
        );
    }

    mod groups {
        use std::path::{Path, PathBuf};

        use atomos_conformance::oracles::groups::Group;

        use super::super::oracles::{
            Resolved, chosen_programs, label, listed, resolved, unharnessed,
        };
        use super::program;

        /// A group of `krate` needing `programs`, naming its tests by
        /// `filter`.
        fn group(krate: &str, programs: &str, filter: &str) -> Group {
            Group {
                line: 1,
                crate_name: krate.to_owned(),
                programs: programs.to_owned(),
                filter: filter.to_owned(),
                why: "why".to_owned(),
            }
        }

        /// Verifies: REQ-CI-6157. Technique: decision table over a group --
        /// every need had, one lacking, pinned and laid with its program
        /// inside, pinned and laid without, pinned and not laid. Oracle:
        /// the shell's `oracle_group_resolved` -- run; skipped naming the
        /// need; run with its environment; failed naming the need and the
        /// row to add; failed naming the task to run.
        #[test]
        fn a_group_s_needs_decide_whether_it_runs_is_skipped_or_fails() {
            // An unpinned group lays nothing out: were it asked, its group
            // would fail, as one whose environment could not be laid out.
            let mut unpinned = Option::<PathBuf>::default;
            assert_eq!(
                resolved(&group("a", "dot file=/x", ""), &mut unpinned, &|_| true),
                Resolved::Had { pinned: None }
            );
            assert_eq!(
                resolved(
                    &group("a", "dot python3/jinja", ""),
                    &mut unpinned,
                    &|need| { need == atomos_conformance::oracles::groups::Need::Program("dot") }
                ),
                Resolved::Lacking(vec!["python3's jinja".to_owned()])
            );
            let directory = tempfile::tempdir().expect("the test's own files");
            std::fs::create_dir_all(directory.path().join("usr/sbin")).expect("made");
            std::fs::write(directory.path().join("usr/sbin/sfdisk"), "").expect("written");
            let laid = directory.path().to_owned();
            let mut pinned = || Some(laid.clone());
            assert_eq!(
                resolved(&group("a", "pinned sfdisk", ""), &mut pinned, &|_| false),
                Resolved::Had {
                    pinned: Some(directory.path().to_owned())
                }
            );
            assert_eq!(
                resolved(
                    &group("a", "pinned /usr/sbin/sfdisk", ""),
                    &mut pinned,
                    &|_| false
                ),
                Resolved::Had {
                    pinned: Some(directory.path().to_owned())
                }
            );
            assert!(matches!(
                resolved(&group("a", "pinned unshare", "f"), &mut pinned, &|_| false),
                Resolved::Failed(why) if why.starts_with("a oracle tests (f): unshare neither")
            ));
            let mut unlaid = || None::<PathBuf>;
            assert!(matches!(
                resolved(&group("a", "pinned dot", ""), &mut unlaid, &|_| true),
                Resolved::Failed(why) if why.contains("could not be laid out")
            ));
        }

        /// Verifies: REQ-CI-6157. Technique: equivalence partitioning over
        /// a crate's groups -- one naming its tests, its general group,
        /// measurements among the ignored, a program holding none. Oracle:
        /// libtest's filters -- a named group runs the programs holding a
        /// test its filter names, handed it; the general group the
        /// programs holding one no other group names, handed a `--skip`
        /// for each other group's filter; every group a `--skip` for each
        /// measurement; a program holding none of them not started.
        #[test]
        fn a_group_runs_the_programs_that_list_its_tests() {
            let listed = vec![
                (program("a", "lib/a"), vec!["tests::named_one".to_owned()]),
                (
                    program("a", "test/x"),
                    vec!["general_one".to_owned(), "measure_disk".to_owned()],
                ),
                (program("a", "test/y"), vec!["measure_disk".to_owned()]),
                (program("a", "test/z"), Vec::new()),
            ];
            let measurements = vec!["measure_disk".to_owned()];
            let (named, words) =
                chosen_programs(&group("a", "dot", "named_"), &listed, &[], &measurements);
            assert_eq!(
                named
                    .iter()
                    .map(|program| program.program.as_str())
                    .collect::<Vec<_>>(),
                ["/t/a/lib-a"]
            );
            assert_eq!(words, ["--ignored", "named_", "--skip", "measure_disk"]);
            let (general, words) =
                chosen_programs(&group("a", "dot", ""), &listed, &["named_"], &measurements);
            assert_eq!(
                general
                    .iter()
                    .map(|program| program.program.as_str())
                    .collect::<Vec<_>>(),
                ["/t/a/test-x"]
            );
            assert_eq!(
                words,
                ["--ignored", "--skip", "named_", "--skip", "measure_disk"]
            );
            assert_eq!(label(&group("a", "dot", "f")), "a oracle tests (f)");
            assert_eq!(label(&group("a", "dot", "")), "a oracle tests");
        }

        /// Verifies: REQ-CI-6157. Technique: equivalence partitioning over a
        /// manifest -- a library of no harness by its package's name and by
        /// its own, a program and a test of none, one with a harness.
        /// Oracle: cargo's naming of targets; TOML's grammar.
        #[test]
        fn the_targets_of_no_harness_are_read_from_the_manifest() {
            let manifest = "[package]\nname = \"atomos-a\"\n[lib]\nharness = false\n\
                            [[bin]]\nname = \"b\"\nharness = false\n\
                            [[test]]\nname = \"t\"\nharness = false\n\
                            [[test]]\nname = \"u\"\n";
            assert_eq!(
                unharnessed(Path::new("Cargo.toml"), manifest)
                    .expect("read")
                    .into_iter()
                    .collect::<Vec<_>>(),
                ["atomos_a", "b", "t"]
            );
            assert_eq!(
                unharnessed(
                    Path::new("Cargo.toml"),
                    "[lib]\nname = \"own\"\nharness = false\n"
                )
                .expect("read")
                .into_iter()
                .collect::<Vec<_>>(),
                ["own"]
            );
            assert!(unharnessed(Path::new("Cargo.toml"), "[lib\n").is_err());
        }

        /// Verifies: REQ-CI-6157. Technique: syntax -- a list of two groups,
        /// a row short of its columns. Oracle: the list's header, read by
        /// the one reader of its rows (`atomos_conformance::oracles::groups`).
        #[test]
        fn the_list_of_groups_is_read_by_its_one_reader() {
            let header = "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n";
            let groups = listed(&format!(
                "{header}atomos-a\tdot\tGraphviz\natomos-a\tmsgfmt\tfilter: one_\tgettext\n"
            ))
            .expect("read");
            assert_eq!(
                groups
                    .iter()
                    .map(|group| (group.crate_name.as_str(), group.filter.as_str()))
                    .collect::<Vec<_>>(),
                [("atomos-a", ""), ("atomos-a", "one_")]
            );
            assert!(listed(&format!("{header}atomos-a\n")).is_err());
        }
    }

    mod oracle_steps {
        use std::collections::BTreeMap;
        use std::fmt::Write as _;
        use std::path::{Path, PathBuf};

        use atomos_conformance::Tree;
        use atomos_conformance::lists::identity::Target;

        use super::super::oracles::{self, Setting};
        use super::super::{Scope, Step};
        use super::unit;
        use crate::process::Program;
        use crate::programs::recorded::Recorded;
        use crate::suites::{Inventory, Suite};

        /// The list's header.
        const HEADER: &str = "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n";

        /// `text` written at `path`, its directory made.
        fn write(path: &Path, text: &str) {
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }

        /// A test program of `package`'s target `target` in `root`'s
        /// `crates/<directory>`, as cargo starts it: a script that lists
        /// `listing` where asked what it ignores, and fails otherwise.
        fn listing(
            root: &Path,
            directory: &str,
            package: &str,
            target: &str,
            listed: &str,
        ) -> Recorded {
            std::fs::create_dir_all(root.join("bin")).expect("made");
            let path = root
                .join("bin")
                .join(format!("{package}-{}", target.replace('/', "-")));
            atomos_testkit::executable::write(
                &path,
                format!(
                    "#!/bin/sh\n[ \"$*\" = '--list --ignored --format terse' ] || exit 9\n\
                     printf '%s' '{listed}'\n"
                ),
                0o755,
            );
            let mut program = Recorded::new(
                path.display().to_string(),
                Vec::new(),
                root.join("crates").join(directory).display().to_string(),
                BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]),
            );
            program.target = Target::of(target);
            program
        }

        /// The base name of each program of `step`.
        fn names(step: &Step) -> Vec<String> {
            step.programs
                .iter()
                .map(|program| {
                    Path::new(&program.program)
                        .file_name()
                        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
                })
                .collect()
        }

        /// A cargo of a test's own in `root` that says `said` and ends
        /// with `status`.
        fn cargo(root: &Path, said: &str, status: i32) -> Program {
            let path = root.join(format!("cargo-{status}"));
            atomos_testkit::executable::write(
                &path,
                format!("#!/bin/sh\necho '{said}'\necho 'error: no lay' >&2\nexit {status}\n"),
                0o755,
            );
            Program::new(path)
        }

        /// The groups, programs, suites and sources of the decision table
        /// below, in `root`: the list and the crates' manifests written, a
        /// directory to lay out, the programs listing what they ignore.
        fn fixture(root: &Path) -> (Vec<Recorded>, Inventory, Tree) {
            write(
                &root.join(oracles::LIST),
                &format!(
                    "{HEADER}atomos-a\tsh\tgeneral\natomos-a\tsh\tfilter: named_\tnamed\n\
                     atomos-a\tsh\tfilter: gone_\tgone\natomos-b\tatomos-absent-program\tlacking\n\
                     atomos-c\tpinned sh\tpinned\natomos-d\tsh\tout of scope\n\
                     atomos-e\tsh network\tover the network\natomos-f\tsh\tno programs\n\
                     atomos-n\tsh network\tnetwork\n"
                ),
            );
            write(
                &root.join("crates/a/Cargo.toml"),
                "[package]\nname = \"atomos-a\"\n",
            );
            write(
                &root.join("crates/c/Cargo.toml"),
                "[package]\nname = \"atomos-c\"\n\n[[test]]\nname = \"window\"\nharness = false\n",
            );
            write(
                &root.join("crates/e/Cargo.toml"),
                "[package]\nname = \"atomos-e\"\n",
            );
            write(
                &root.join("crates/n/Cargo.toml"),
                "[package]\nname = \"atomos-n\"\n",
            );
            std::fs::create_dir_all(root.join("laid")).expect("made");
            let mut stale = listing(root, "e", "atomos-e", "test/net", "net_one: test\n");
            stale
                .built
                .insert("/nonexistent/binary".to_owned(), "then".to_owned());
            let programs = vec![
                listing(
                    root,
                    "a",
                    "atomos-a",
                    "lib/atomos_a",
                    "tests::named_one: test\ngeneral_one: test\nmeasure_disk: test\n",
                ),
                listing(root, "a", "atomos-a", "test/x", "general_two: test\n"),
                listing(root, "a", "atomos-a", "test/boot", "booted: test\n"),
                listing(root, "c", "atomos-c", "lib/atomos_c", "oracle_c: test\n"),
                listing(root, "c", "atomos-c", "test/window", ""),
                stale,
                listing(root, "n", "atomos-n", "test/net", "net_two: test\n"),
            ];
            let inventory = Inventory {
                units: vec![
                    unit("atomos-a", "lib", "atomos_a", Suite::Ordinary),
                    unit("atomos-a", "test", "x", Suite::Ordinary),
                    unit("atomos-a", "test", "boot", Suite::Acceptance),
                    unit("atomos-c", "lib", "atomos_c", Suite::Ordinary),
                    unit("atomos-c", "test", "window", Suite::Ordinary),
                    unit("atomos-e", "test", "net", Suite::Network),
                    unit("atomos-n", "test", "net", Suite::Network),
                ],
                findings: Vec::new(),
                measured: std::collections::BTreeMap::new(),
                roots: std::collections::BTreeMap::new(),
            };
            let mut crates = Tree::new();
            crates.insert(
                "crates/a/src/lib.rs",
                "#[test]\n#[ignore = \"a measurement: run it with --ignored when asked\"]\n\
             fn measure_disk() {}\n",
            );
            crates.insert(
                "crates/a/tests/t.rs",
                "#[test]\n#[ignore = \"a measurement: run it with --ignored when asked\"]\n\
                 fn measure_disk() {}\n",
            );
            crates.insert("crates/a/README.md", "No Rust.\n");
            (programs, inventory, crates)
        }

        /// A step as the table below says it: its name, its programs'
        /// names, its network, and whether nothing fails it, it is
        /// skipped or refused, and why.
        fn shape(step: &Step) -> String {
            let mut said = format!(
                "{}: {}; {:?}",
                step.name,
                names(step).join(" "),
                step.network
            );
            if step.nothing_fails {
                said.push_str("; nothing fails");
            }
            if let Some(skipped) = &step.skipped {
                let _ = write!(said, "; skipped: {skipped}");
            }
            if let Some(refused) = &step.refused {
                let _ = write!(said, "; refused: {refused}");
            }
            said
        }

        /// Verifies: REQ-CI-6157. Technique: decision table over a crate's
        /// groups -- its general group, one naming its tests, one naming
        /// tests no program holds, a group lacking a program, a pinned
        /// group laid out, a group over the network whose program was built
        /// again, a group of a crate of no programs, a crate out of scope;
        /// a program of `harness = false`, one of another suite, a test
        /// ignored as a measurement. Oracle: the shell's `oracle_tests`,
        /// each group's step -- its programs by what they list, handed
        /// `--ignored` and its filter or a `--skip` for each other's, every
        /// measurement skipped; a program of no harness in every group of
        /// its crate; skipped where a program lacks or nothing is ignored;
        /// failed where its named tests are gone, a binary was built again;
        /// a pinned group's programs handed its environment.
        #[test]
        fn each_group_is_a_step_of_the_programs_that_list_its_tests() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let (programs, inventory, crates) = fixture(root);
            let scope = Scope::Crates(
                [
                    "atomos-a", "atomos-b", "atomos-c", "atomos-e", "atomos-f", "atomos-n",
                ]
                .map(str::to_owned)
                .into(),
            );
            let laid = root.join("laid").display().to_string();
            let lays = cargo(root, &laid, 0);
            let setting = Setting {
                root,
                scope: &scope,
                programs: &programs,
                inventory: &inventory,
                crates: &crates,
                left_out: &[],
                cargo: &lays,
            };
            let mut said = Vec::new();
            let steps =
                oracles::steps(&setting, &mut |line| said.push(line.to_owned())).expect("chosen");
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(
                steps.iter().map(shape).collect::<Vec<_>>(),
                [
                    "atomos-a oracle tests: atomos-a-lib-atomos_a atomos-a-test-x; Own",
                    "atomos-a oracle tests (named_): atomos-a-lib-atomos_a; Own; nothing fails",
                    "atomos-a oracle tests (gone_): ; Own; nothing fails; refused: atomos-a \
                     oracle tests (gone_): no ignored test is named gone_ any more",
                    "atomos-b oracle tests: ; Own; skipped: atomos-b oracle tests: \
                     atomos-absent-program not installed",
                    "atomos-c oracle tests: atomos-c-lib-atomos_c atomos-c-test-window; Own",
                    "atomos-e oracle tests: ; Own; refused: atomos-e oracle tests: a binary its \
                     programs start was built again since they were recorded",
                    "atomos-f oracle tests: ; Own; skipped: atomos-f oracle tests: none are \
                     marked #[ignore] yet",
                    "atomos-n oracle tests: atomos-n-test-net; Machine",
                ]
            );
            assert_eq!(
                steps[0].programs[0].arguments,
                [
                    "--ignored",
                    "--skip",
                    "named_",
                    "--skip",
                    "gone_",
                    "--skip",
                    "measure_disk"
                ]
            );
            assert_eq!(
                steps[1].programs[0].arguments,
                ["--ignored", "named_", "--skip", "measure_disk"]
            );
            assert_eq!(steps[0].programs[0].environment.get(oracles::ORACLES), None);
            assert!(steps[4].programs.iter().all(|program| {
                program.environment.get(oracles::ORACLES) == Some(&laid)
                    && program.arguments == ["--ignored"]
            }));
            let unlaid = cargo(root, "", 1);
            let everything = Setting {
                scope: &Scope::Every,
                cargo: &unlaid,
                ..setting
            };
            let mut said = Vec::new();
            let steps = oracles::steps(&everything, &mut |line| said.push(line.to_owned()))
                .expect("chosen");
            assert_eq!(said, ["error: no lay"]);
            let pinned = steps
                .iter()
                .find(|step| step.name == "atomos-c oracle tests")
                .expect("the pinned group");
            assert!(
                pinned
                    .refused
                    .as_deref()
                    .is_some_and(|why| why.contains("could not be laid out")),
                "{pinned:?}"
            );
            assert!(
                steps
                    .iter()
                    .any(|step| step.name == "atomos-d oracle tests")
            );
        }

        /// Verifies: REQ-CI-6157. Technique: fault injection -- no list, a
        /// crate's program without a manifest, a manifest of no TOML, a
        /// program that fails to list, one not there, one listing out of
        /// libtest's form, a source of no UTF-8 and one the compiler does
        /// not lex. Oracle: each refused, naming what could not be read.
        #[test]
        fn what_the_groups_cannot_read_refuses_them_by_name() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let inventory = Inventory {
                units: vec![unit("atomos-g", "lib", "atomos_g", Suite::Ordinary)],
                findings: Vec::new(),
                measured: std::collections::BTreeMap::new(),
                roots: std::collections::BTreeMap::new(),
            };
            let programs = [listing(root, "g", "atomos-g", "lib/atomos_g", "x: test\n")];
            let crates = Tree::new();
            let none = Program::new("/nonexistent/cargo");
            let setting = Setting {
                root,
                scope: &Scope::Every,
                programs: &programs,
                inventory: &inventory,
                crates: &crates,
                left_out: &[],
                cargo: &none,
            };
            let refused = |setting: &Setting<'_>| {
                atomos_error::said(&oracles::steps(setting, &mut |_| {}).expect_err("refused"))
            };
            assert!(
                refused(&setting)
                    .starts_with("ci/oracles.tsv, the oracle groups, could not be read")
            );
            write(
                &root.join(oracles::LIST),
                &format!("{HEADER}atomos-g\tsh\tg\n"),
            );
            let manifest = root.join("crates/g/Cargo.toml");
            assert!(
                refused(&setting).starts_with(&format!("{} could not be read", manifest.display())),
                "{}",
                refused(&setting)
            );
            write(&manifest, "[package\n");
            assert!(
                refused(&setting).starts_with(&format!("{} could not be read", manifest.display()))
            );
            let mut failing = listing(root, "g", "atomos-g", "lib/atomos_h", "");
            let fails = root.join("bin/fails");
            atomos_testkit::executable::write(&fails, "#!/bin/sh\nexit 9\n", 0o755);
            failing.program = fails.display().to_string();
            assert!(
                atomos_error::said(&oracles::ignored_of(&failing).expect_err("refused"))
                    .ends_with("could not list its ignored tests: it ended with status 9"),
            );
            let mut absent = failing.clone();
            absent.program = "/nonexistent/program".to_owned();
            assert!(
                atomos_error::said(&oracles::ignored_of(&absent).expect_err("refused"))
                    .starts_with("/nonexistent/program could not list its ignored tests: "),
            );
            let malformed = listing(root, "g", "atomos-g", "lib/atomos_g", "not a listing\n");
            assert!(oracles::ignored_of(&malformed).is_err());
            assert_eq!(
                oracles::ignored_of(&listing(
                    root,
                    "g",
                    "atomos-g",
                    "test/i",
                    "one: test\nb: bench\n"
                ))
                .expect("listed"),
                ["one"]
            );
            let mut unread = Tree::new();
            unread.insert("crates/g/src/lib.rs", vec![0xff_u8, 0xfe]);
            assert!(
                atomos_error::said(
                    &oracles::measurements(&unread, "crates/g").expect_err("refused")
                )
                .starts_with("crates/g/src/lib.rs is no Rust the compiler lexes"),
            );
            let mut unlexed = Tree::new();
            unlexed.insert("crates/g/src/lib.rs", "fn f() { \"open\n");
            assert!(oracles::measurements(&unlexed, "crates/g").is_err());
        }

        /// Verifies: REQ-CI-6157. Technique: fault injection into the
        /// pinned environment's layout -- the program not there, failing,
        /// naming no directory, naming one -- and a decision table over
        /// which program lays it out: the tasks' program a recorded program
        /// starts, none recorded, one recorded but gone. Oracle: decision
        /// 0077's task -- its directory where it laid one; none otherwise,
        /// what went wrong said; run as the build built it, else by cargo's
        /// `run` in the job's build, never by `cargo xtask`.
        #[test]
        fn the_pinned_environment_is_the_directory_its_task_names() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let mut said = Vec::new();
            let mut say = |line: &str| said.push(line.to_owned());
            assert_eq!(
                oracles::lay(root, &Program::new("/nonexistent/cargo"), &mut say),
                None
            );
            assert_eq!(oracles::lay(root, &cargo(root, "", 1), &mut say), None);
            assert_eq!(
                oracles::lay(root, &cargo(root, "/nonexistent/laid", 0), &mut say),
                None
            );
            let laid = root.join("laid");
            std::fs::create_dir_all(&laid).expect("made");
            let named = laid.display().to_string();
            // The tasks' program the build built, started by a program of
            // it, lays out alone; without one, cargo runs it in the job's
            // own build -- never `cargo xtask` (the review of 6b, finding 5).
            let tasks = root.join("built/atomos-manual-build");
            std::fs::create_dir_all(root.join("built")).expect("made");
            atomos_testkit::executable::write(
                &tasks,
                format!("#!/bin/sh\n[ \"$*\" = 'build oracles' ] || exit 9\necho '{named}'\n"),
                0o755,
            );
            let cargo_runs = root.join("cargo-runs");
            atomos_testkit::executable::write(
                &cargo_runs,
                format!(
                    "#!/bin/sh\n[ \"$*\" = 'run --quiet --package atomos-manual-build -- build oracles' ] \
                     || exit 9\necho '{named}'\n"
                ),
                0o755,
            );
            let started_by = |binary: &Path| {
                let mut program = listing(root, "m", "atomos-manual-build", "test/tasks", "");
                program.environment.insert(
                    "CARGO_BIN_EXE_atomos-manual-build".to_owned(),
                    binary.display().to_string(),
                );
                program
            };
            let unbuilt = Program::new("/nonexistent/cargo");
            for (programs, cargo) in [
                (vec![started_by(&tasks)], &unbuilt),
                (Vec::new(), &Program::new(&cargo_runs)),
                (
                    vec![started_by(&root.join("built/gone"))],
                    &Program::new(&cargo_runs),
                ),
            ] {
                assert_eq!(
                    oracles::lay(root, &oracles::layer(&programs, cargo), &mut say),
                    Some(PathBuf::from(&named))
                );
            }
            assert_eq!(said.len(), 2, "{said:?}");
            assert!(
                said[0].starts_with("        the pinned environment could not be laid out: "),
                "{said:?}"
            );
            assert_eq!(said[1], "error: no lay");
        }
    }
}
