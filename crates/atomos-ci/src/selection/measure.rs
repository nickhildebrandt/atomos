// SPDX-License-Identifier: Apache-2.0

//! The per-test function map measured: every test of a step's recorded
//! programs (`programs record`, [`crate::programs::recorded`]) run alone,
//! in the network its program runs in ([`crate::programs::bound`]), its
//! programs built for coverage as the coverage stage builds them, its
//! processes' profiles kept apart in a directory of its own -- LLVM's
//! continuous mode, `%c`, so that a process a test ends by a signal counts
//! all the same.
//!
//! **What a test ran** is read from its profiles by the profiles' one
//! reader ([`crate::conservation::profile`]): every function whose
//! counters are not all nought. A profile names a function by the MD5 of
//! its name, and the driver links no MD5; so each program's names are
//! asked of LLVM's own reader once, `llvm-profdata show --all-functions`
//! of a profile of it, which lists them in the order of its records, and
//! paired with the records by that order -- each pair's structural hash
//! the same on both sides, or the program's names are none
//! ([`names_in_order`]). Where each function lies, and which lines the
//! build compiled, is asked of llvm-cov once, over every program
//! (`llvm-cov export -format=lcov`), read by the coverage stage's reader of
//! that export ([`crate::coverage::lcov`]); and each function is placed in
//! the body of the innermost function of the tree's syntax around its
//! first line (`atomos_conformance::bodies`) -- a closure in the function
//! it is written in.
//!
//! **A test's run is whole** where it passed within its bound, and every
//! profile it left is whole and of a program of the map's. One that
//! failed alone -- a fixture it lacks, an order it needs -- may have
//! stopped before what it runs where it passes; one cut short, one whose
//! profile was torn, or one that started a program built elsewhere -- a
//! test's own `cargo build` of the workspace -- ran what the map cannot
//! name; each runs whenever its crate does. So does every test of a
//! program started in a directory where, during the runs, a process left
//! a profile by LLVM's default name: one that cleared its environment,
//! whose functions no test's profiles hold.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use atomos_conformance::bodies::{self, Bodies};
use atomos_conformance::lists::identity::TestIdentity;
use atomos_output::Output;

use super::map::{Function, Map, Test};
use crate::conservation::profile;
use crate::coverage::lcov;
use crate::process::Program;
use crate::programs::bound::{MachineBound, Network, asked};
use crate::programs::forking::{Forking, Unlisted};
use crate::programs::network;
use crate::programs::recorded::Recorded;

/// How long LLVM's tools may take over one program's profile.
const TOOL: Duration = Duration::from_secs(600);

/// How long llvm-cov may take over every program at once.
const EXPORT: Duration = Duration::from_secs(3600);

/// How long a program may take to list its tests.
const LISTING: Duration = Duration::from_secs(120);

/// What a measurement is given.
#[derive(Debug, Clone)]
pub struct Setting {
    /// The repository's root: the tree measured.
    pub root: PathBuf,
    /// The directory the tests' profiles are kept in while they are read:
    /// made anew, never one already there.
    pub run: PathBuf,
    /// The directory of LLVM's tools of the toolchain the programs were
    /// built with: `llvm-profdata` and `llvm-cov`.
    pub tools: PathBuf,
    /// The driver's own program, the stage each test is started through.
    pub driver: PathBuf,
    /// How many tests run at once.
    pub jobs: usize,
    /// How long one test may run.
    pub bound: Duration,
}

atomos_error::error! {
    /// Why a measurement could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// A file or a directory could not be read, written or made.
        #[error("{} could not be {what}", path.display())]
        File {
            /// It.
            path: PathBuf,
            /// What was asked of it.
            what: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A program could not be started, or ran past its bound.
        #[error(transparent)]
        Process(#[from] atomos_syscall_process::supervision::Error),
        /// A recorded program has no target or crate.
        #[error("{0} was recorded without the target and crate cargo built it of")]
        Untargeted(String),
        /// An LLVM tool refused.
        #[error("{tool} refused: {said}")]
        Refused {
            /// Which, with its arguments.
            tool: String,
            /// Its first lines of error.
            said: String,
        },
        /// The tree's files could not be read.
        #[error(transparent)]
        Repository(#[from] crate::repository::Error),
        /// LLVM's listing of a profile names a function without its hash.
        #[error("LLVM's listing names a function without its hash")]
        NameWithoutHash,
        /// A profile's records and the names LLVM lists of it do not pair.
        #[error("the profile's records and the names LLVM lists of it do not pair")]
        Unpaired,
        /// A program's profile could not be kept for llvm-cov's export.
        #[error("the profile could not be kept for llvm-cov's export")]
        Kept(#[source] std::io::Error),
    }
}

/// A test to run: its program and its name.
#[derive(Debug, Clone)]
struct Asked {
    /// The program, as cargo starts it.
    program: usize,
    /// Its identity.
    identity: TestIdentity,
    /// The network its program's list says it runs in.
    network: crate::programs::bound::Network,
}

/// What a test's run left.
#[derive(Debug, Clone, Default)]
struct Ran {
    /// The seconds it took.
    seconds: f64,
    /// Whether it is whole (the module's documentation).
    whole: bool,
    /// The names it ran, by their number in [`Names`].
    names: BTreeSet<u32>,
}

/// The names of every function seen, each once, by a number.
#[derive(Debug, Default)]
struct Names {
    /// Each name's number.
    numbers: BTreeMap<String, u32>,
    /// Each number's name.
    names: Vec<String>,
}

impl Names {
    /// The number of `name`, given it where it has none.
    fn number(&mut self, name: &str) -> u32 {
        if let Some(&number) = self.numbers.get(name) {
            return number;
        }
        let number = u32::try_from(self.names.len()).unwrap_or(u32::MAX);
        self.names.push(name.to_owned());
        self.numbers.insert(name.to_owned(), number);
        number
    }
}

/// A program's functions by their name's hash and structural hash: the
/// number of each one's name; none where LLVM's listing of them did not
/// pair with the records.
type Table = Option<BTreeMap<(u64, u64), u32>>;

/// Each program's functions, by its build ID, each asked once.
#[derive(Debug, Default)]
struct Tables {
    /// Each build ID's, once asked.
    tables: Mutex<BTreeMap<Vec<u8>, Arc<OnceLock<Table>>>>,
    /// How many programs' profiles are kept: each kept under its number.
    kept: AtomicUsize,
}

/// The names and structural hashes `listing`, `llvm-profdata show
/// --all-functions`'s answer, lists, in its order: a function's name on a
/// line of its own, two spaces in, ending in a colon, its structural hash
/// on the next, `Hash: 0x<hex>`, four spaces in. None where a name has no
/// hash after it.
#[must_use]
pub fn names_in_order(listing: &str) -> Option<Vec<(String, u64)>> {
    let mut found = Vec::new();
    let mut lines = listing.lines();
    while let Some(line) = lines.next() {
        let Some(name) = line
            .strip_prefix("  ")
            .filter(|name| !name.starts_with(' '))
            .and_then(|name| name.strip_suffix(':'))
        else {
            continue;
        };
        let hash = lines
            .next()?
            .strip_prefix("    Hash: 0x")
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())?;
        found.push((name.to_owned(), hash));
    }
    Some(found)
}

/// The table of the profile `records` -- its functions, in the order of
/// their records -- from `listed`, LLVM's listing of the same profile's
/// names in the same order: each record given its name's number where
/// both say the same structural hash at every place; none where they
/// differ in number or in any hash.
#[must_use]
pub fn paired(
    records: &[profile::Function],
    listed: &[(String, u64)],
    names: &mut impl FnMut(&str) -> u32,
) -> Table {
    if records.len() != listed.len() {
        return None;
    }
    let mut table = BTreeMap::new();
    for (record, (name, hash)) in records.iter().zip(listed) {
        if record.hash != *hash {
            return None;
        }
        table.insert((record.name, record.hash), names(name));
    }
    Some(table)
}

/// LLVM's tool `name` of `setting`, handed `arguments`, run to its end:
/// what it wrote.
fn tool(
    setting: &Setting,
    name: &str,
    arguments: &[&std::ffi::OsStr],
    within: Duration,
) -> Result<Vec<u8>, Error> {
    let program = Program::new(setting.tools.join(name)).args(arguments);
    let said = program.output(within)?;
    if !said.exit.success() {
        return Err(Error::Refused {
            tool: program.said(),
            said: String::from_utf8_lossy(&said.errors)
                .lines()
                .take(3)
                .collect::<Vec<_>>()
                .join("; "),
        });
    }
    Ok(said.output)
}

/// The tests of `recorded`'s programs the stages run -- every one listed
/// that is not ignored -- each with the network `machine_bound` gives it.
fn asked_of(
    recorded: &[Recorded],
    machine_bound: &MachineBound,
    output: &Output,
) -> Result<(Vec<Asked>, Vec<String>), Error> {
    let mut found = Vec::new();
    let mut unlisted = Vec::new();
    for (at, program) in recorded.iter().enumerate() {
        let (Some(crate_name), Some(target)) = (
            program.environment.get("CARGO_PKG_NAME").cloned(),
            program.target.clone(),
        ) else {
            return Err(Error::Untargeted(program.program.clone()));
        };
        let list = |ignored: bool| -> Result<String, Error> {
            let mut arguments = vec!["--list", "--format", "terse"];
            if ignored {
                arguments.push("--ignored");
            }
            let said = Program::new(&program.program)
                .args(&arguments)
                .current_dir(&program.directory)
                .environment(&program.environment)
                .output(LISTING)?;
            Ok(String::from_utf8_lossy(&said.output).into_owned())
        };
        let (listed, ignored) = (list(false)?, list(true)?);
        let tests = match crate::listing::gating(&listed, &ignored) {
            Ok(tests) => tests,
            Err(source) => {
                output.note(&format!(
                    "{}'s tests run whole: its listing is not libtest's ({})",
                    program.program,
                    atomos_error::said(&source)
                ));
                unlisted.push(format!("{crate_name}/{target}"));
                continue;
            }
        };
        for test in tests {
            // Only the network a test runs in is asked here, in a step on
            // a network of its own: no test is set apart as one that starts
            // a process (an empty list), so the program's listing is never
            // asked for, and no run is refused.
            let runs = machine_bound
                .runs(
                    &Forking::default(),
                    &Recorded {
                        arguments: vec![test.to_owned(), "--exact".to_owned()],
                        ..program.clone()
                    },
                    Network::Own,
                    || Err(Unlisted::Uncounted),
                )
                .unwrap_or_default();
            let network = runs
                .iter()
                .find(|run| !asked(&run.arguments, &[test.to_owned()]).is_empty())
                .map_or(Network::Own, |run| run.network);
            found.push(Asked {
                program: at,
                identity: TestIdentity {
                    crate_name: crate_name.clone(),
                    target: target.clone(),
                    test: test.to_owned(),
                },
                network,
            });
        }
    }
    Ok((found, unlisted))
}

/// What the runs met that kept a test's run from being whole, or a
/// program's names from being read: how often each, and the first time's
/// detail -- said once the runs end, so that a map with fewer whole runs
/// than tests says why.
#[derive(Debug, Default)]
struct Tally {
    /// Each kind's count and first detail.
    counted: Mutex<BTreeMap<&'static str, (u64, String)>>,
}

impl Tally {
    /// One more of `what`, `detail` kept where it is the first.
    fn note(&self, what: &'static str, detail: impl FnOnce() -> String) {
        let mut counted = self
            .counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = counted.entry(what).or_insert_with(|| (0, detail()));
        entry.0 += 1;
    }

    /// Each kind on a line: how often, and the first time's detail.
    fn said(&self) -> String {
        let counted = self
            .counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        counted
            .iter()
            .fold(String::new(), |mut said, (what, (count, first))| {
                let _ = writeln!(said, "{what}: {count}, the first: {first}");
                said
            })
    }
}

/// What every test's run shares.
struct Shared<'a> {
    /// The programs, as cargo starts them.
    recorded: &'a [Recorded],
    /// The measurement's setting.
    setting: &'a Setting,
    /// The build IDs of the map's programs.
    known: &'a BTreeSet<Vec<u8>>,
    /// The build ID of the driver's own program, where it has one: what
    /// starts each test, never what a test runs.
    driver: Option<&'a [u8]>,
    /// Each program's table, once asked.
    tables: &'a Tables,
    /// Every name seen.
    names: &'a Mutex<Names>,
    /// Where a profile of each program is kept for llvm-cov's export.
    kept: &'a Path,
    /// What the runs met.
    tally: &'a Tally,
}

/// The test `asked`, run alone with its profiles kept in `directory`,
/// read: what it ran.
fn run_one(asked: &Asked, directory: &Path, shared: &Shared<'_>) -> Ran {
    let Shared {
        recorded,
        setting,
        tally,
        ..
    } = *shared;
    let program = &recorded[asked.program];
    // A directory that cannot be made keeps no profile, and the run is not
    // whole for it.
    let _ = std::fs::remove_dir_all(directory);
    let _ = std::fs::create_dir_all(directory);
    let arguments = vec![asked.identity.test.clone(), "--exact".to_owned()];
    let words = network::command(
        &setting.driver,
        None,
        asked.network,
        None,
        &program.program,
        &arguments,
    );
    // The command's first word is the program it starts; the rest its
    // arguments.
    let first = words.first().map_or(OsStr::new(""), OsString::as_os_str);
    let rest = words.iter().skip(1);
    // The recorded environment exactly, but where its processes' profiles
    // go: the build's own pattern is the one name it holds for it.
    let profiles = directory.join("%p-%m%c.profraw");
    let environment = program
        .environment
        .iter()
        .filter(|(name, _)| *name != "LLVM_PROFILE_FILE")
        .map(|(name, value)| (OsStr::new(name), OsStr::new(value)))
        .chain([(OsStr::new("LLVM_PROFILE_FILE"), profiles.as_os_str())]);
    let began = Instant::now();
    let ended = Program::new(first)
        .args(rest)
        .current_dir(&program.directory)
        .environment(environment)
        .output(setting.bound);
    let mut ran = Ran {
        seconds: began.elapsed().as_secs_f64(),
        whole: ended.as_ref().is_ok_and(|said| said.exit.success()),
        names: BTreeSet::new(),
    };
    match &ended {
        Ok(said) if !said.exit.success() => tally.note("tests that failed", || {
            format!(
                "{} ({})",
                asked.identity,
                String::from_utf8_lossy(&said.errors)
                    .lines()
                    .last()
                    .unwrap_or_default()
            )
        }),
        Ok(_) => {}
        Err(error) => tally.note("tests that did not end by themselves", || {
            format!("{}: {}", asked.identity, atomos_error::said(error))
        }),
    }
    if !read_profiles(asked, directory, shared, &mut ran.names) {
        ran.whole = false;
    }
    let _ = std::fs::remove_dir_all(directory);
    ran
}

/// The functions the profiles the test `asked` left in `directory` ran,
/// added to `ran`: whether there was a profile and every one was read
/// whole, each thing that kept one from it counted.
fn read_profiles(
    asked: &Asked,
    directory: &Path,
    shared: &Shared<'_>,
    ran: &mut BTreeSet<u32>,
) -> bool {
    let Shared {
        known,
        driver,
        tally,
        ..
    } = *shared;
    // A directory that cannot be read holds no profile, which says so.
    let entries = std::fs::read_dir(directory).into_iter().flatten();
    let mut whole = true;
    let mut profiles = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let read = std::fs::read(&path).ok();
        let profile = read.as_deref().map(profile::read);
        let (Some(bytes), Some(Ok(profile))) = (read.as_deref(), &profile) else {
            tally.note("profiles that could not be read", || {
                format!("{}: {profile:?}", path.display())
            });
            whole = false;
            continue;
        };
        // The driver's own, where its build counts in LLVM's continuous
        // mode, as the coverage stage's does: its profile is mapped before
        // it starts the test, which it becomes, and is the stage's, not the
        // test's.
        if profile.binary_ids.first().map(Vec::as_slice) == driver && driver.is_some() {
            continue;
        }
        profiles += 1;
        let Some(id) = profile.binary_ids.first().filter(|id| known.contains(*id)) else {
            tally.note("profiles of no program of the map", || {
                format!("{}: binary IDs {:02x?}", asked.identity, profile.binary_ids)
            });
            whole = false;
            continue;
        };
        let cell = table_of(id, &path, profile, shared);
        // A program whose names could not be read names none of what it
        // ran; a function its table lacks -- no record of the build it was
        // read of -- is none the map can name.
        let table = cell.get().and_then(Option::as_ref);
        let executed: Vec<&profile::Function> = profile
            .functions
            .iter()
            .filter(|function| {
                function
                    .counters
                    .values(bytes)
                    .iter()
                    .any(|counter| *counter != 0)
            })
            .collect();
        let named: Vec<u32> = executed
            .iter()
            .filter_map(|function| table?.get(&(function.name, function.hash)).copied())
            .collect();
        whole &= table.is_some() && named.len() == executed.len();
        ran.extend(named);
    }
    if profiles == 0 {
        tally.note("tests that left no profile", || asked.identity.to_string());
        whole = false;
    }
    whole
}

/// The table of the program of the build ID `id`, asked of LLVM's
/// listing of the profile at `path` the first time it is asked for, that
/// profile kept for llvm-cov's export; what kept it from being read
/// counted.
fn table_of(
    id: &[u8],
    path: &Path,
    profile: &profile::Profile,
    shared: &Shared<'_>,
) -> Arc<OnceLock<Table>> {
    let cell = {
        let mut held = shared
            .tables
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(held.entry(id.to_vec()).or_default())
    };
    cell.get_or_init(|| {
        let table = listed(path, profile, shared);
        if let Err(error) = &table {
            let why = format!("{}: {}", path.display(), atomos_error::said(error));
            shared
                .tally
                .note("programs whose names could not be read", || why);
        }
        table.ok()
    });
    cell
}

/// The per-test function map of the tests of `recorded`, whose programs --
/// and every program a test starts -- are `programs`, measured as
/// `setting` says, said as it goes to `output`.
///
/// # Errors
///
/// The scratch directory could not be made, a program's tests could not
/// be listed, the tree's files could not be read, or LLVM's tools refused
/// the export of every program's functions.
pub fn measure(
    recorded: &[Recorded],
    programs: &[PathBuf],
    machine_bound: &MachineBound,
    setting: &Setting,
    output: &Output,
) -> Result<Map, Error> {
    // Its own: a directory already there -- a path mistyped -- is never
    // emptied.
    let made = |path: &Path| {
        std::fs::create_dir(path).map_err(|source| Error::File {
            path: path.to_owned(),
            what: "made, new",
            source,
        })
    };
    made(&setting.run)?;
    let kept = setting.run.join("kept");
    made(&kept)?;
    // The tree as it is before any test runs, named and read as the build
    // compiled it -- the working tree, each file not ignored, staged or
    // not: a test that writes into it -- a profile where no pattern sent
    // it -- would change both.
    let tree_name = crate::repository::tree_name(&setting.root, &setting.run)?;
    let tree = crate::repository::working(&setting.root, &["crates/"])?;
    let before = strays(recorded);
    if let Some(first) = before.first() {
        output.note(&format!(
            "{} profile(s) where no test's pattern sent them were there before \
             any test ran, and are left out; the first: {}",
            before.len(),
            first.display()
        ));
    }
    let known = build_ids(programs);
    let driver = build_ids(std::slice::from_ref(&setting.driver));
    let (tests, unlisted) = asked_of(recorded, machine_bound, output)?;
    output.note(&format!(
        "{} test(s) of {} program(s), each run alone, {} at a time",
        tests.len(),
        recorded.len(),
        setting.jobs
    ));
    let tables = Tables::default();
    let names = Mutex::new(Names::default());
    let tally = Tally::default();
    let shared = Shared {
        recorded,
        setting,
        known: &known,
        driver: driver.first().map(Vec::as_slice),
        tables: &tables,
        names: &names,
        kept: &kept,
        tally: &tally,
    };
    let results = run_all(&tests, &shared, output);
    for line in tally.said().lines() {
        output.note(line);
    }
    // A profile a process left where no test's pattern sent it -- one
    // that cleared its environment -- names no test; every test started
    // where it lies may have run what it holds, and none of them is whole.
    let gained: Vec<PathBuf> = strays(recorded)
        .into_iter()
        .filter(|path| !before.contains(path))
        .collect();
    let unwhole: BTreeSet<&Path> = gained.iter().filter_map(|path| path.parent()).collect();
    if let Some(first) = gained.first() {
        output.note(&format!(
            "{} profile(s) where no test's pattern sent them -- a process that \
             cleared its environment, whose functions the map lacks -- so no \
             test started where they lie runs whole; the first: {}",
            gained.len(),
            first.display()
        ));
    }
    let names = names
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let export = exported(setting, programs, &kept)?;
    let Placed {
        functions,
        by_name,
        properties,
        drawing,
    } = placed(&tree, &export);
    let tests = tests
        .iter()
        .zip(results)
        .map(|(asked, ran)| {
            let mut ran = ran.unwrap_or_default();
            ran.whole &= !unwhole.contains(Path::new(&recorded[asked.program].directory));
            mapped(asked, &ran, &names, &by_name, (&properties, &drawing))
        })
        .collect();
    Ok(Map {
        tree: tree_name,
        functions,
        tests,
        unlisted,
    })
}

/// The profiles in the directories `recorded` programs start in: what a
/// process writes where `LLVM_PROFILE_FILE` does not reach it -- one that
/// cleared its environment -- by LLVM's default name, in its own.
fn strays(recorded: &[Recorded]) -> Vec<PathBuf> {
    let directories: BTreeSet<&str> = recorded
        .iter()
        .map(|program| program.directory.as_str())
        .collect();
    let mut found = Vec::new();
    for directory in directories {
        found.extend(
            std::fs::read_dir(directory)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|end| end == "profraw")),
        );
    }
    found.sort();
    found
}

/// Every test of `tests` run, `shared.setting.jobs` at a time, each by a
/// worker of its own directory: what each ran, by its index.
fn run_all(tests: &[Asked], shared: &Shared<'_>, output: &Output) -> Vec<Option<Ran>> {
    let setting = shared.setting;
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Ran>>> = Mutex::new(vec![None; tests.len()]);
    std::thread::scope(|scope| {
        for worker in 0..setting.jobs.max(1) {
            let (next, results) = (&next, &results);
            scope.spawn(move || {
                let directory = setting.run.join(format!("worker-{worker}"));
                loop {
                    let at = next.fetch_add(1, Ordering::SeqCst);
                    let Some(asked) = tests.get(at) else {
                        break;
                    };
                    let ran = run_one(asked, &directory, shared);
                    results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)[at] = Some(ran);
                    // Said every thousand, and when the last has started and ended.
                    if (at + 1) % 1000 == 0 || at + 1 == tests.len() {
                        output.note(&format!("{} of {} test(s) run", at + 1, tests.len()));
                    }
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The table of the program whose profile at `path` is `profile`: LLVM's
/// listing of the profile's names, paired with its records; that profile
/// kept for llvm-cov's export.
///
/// # Errors
///
/// LLVM's tool could not be asked or refused, its listing is out of its
/// form or does not pair with the records, or the profile could not be
/// kept.
fn listed(
    path: &Path,
    profile: &profile::Profile,
    shared: &Shared<'_>,
) -> Result<BTreeMap<(u64, u64), u32>, Error> {
    let arguments = [
        "show".as_ref(),
        "--all-functions".as_ref(),
        path.as_os_str(),
    ];
    let listing = tool(shared.setting, "llvm-profdata", &arguments, TOOL)?;
    let listed =
        names_in_order(&String::from_utf8_lossy(&listing)).ok_or(Error::NameWithoutHash)?;
    let mut held = shared
        .names
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let table = paired(&profile.functions, &listed, &mut |name| held.number(name))
        .ok_or(Error::Unpaired)?;
    let number = shared.tables.kept.fetch_add(1, Ordering::SeqCst);
    let kept = shared.kept.join(format!("{number}.profraw"));
    std::fs::copy(path, &kept).map_err(Error::Kept)?;
    Ok(table)
}

/// The build IDs of `programs`, each that has one.
fn build_ids(programs: &[PathBuf]) -> BTreeSet<Vec<u8>> {
    programs
        .iter()
        .filter_map(|program| {
            crate::conservation::mapping::program(program)
                .ok()
                .and_then(|read| read.build_id)
        })
        .collect()
}

/// The test `asked` as the map holds it, from what it `ran` -- each of
/// its `names` by the function `placed` puts it in -- a property test
/// where its crate's `properties` name it, or it ran a function of
/// `drawing`.
fn mapped(
    asked: &Asked,
    ran: &Ran,
    names: &Names,
    placed: &BTreeMap<String, u32>,
    (properties, drawing): (&BTreeMap<String, BTreeSet<String>>, &BTreeSet<u32>),
) -> Test {
    let functions: BTreeSet<u32> = ran
        .names
        .iter()
        .filter_map(|number| {
            names
                .names
                .get(*number as usize)
                .and_then(|name| placed.get(name))
                .copied()
        })
        .collect();
    let short = asked
        .identity
        .test
        .rsplit("::")
        .next()
        .unwrap_or(&asked.identity.test);
    Test {
        identity: asked.identity.to_string(),
        seconds: ran.seconds,
        whole: ran.whole,
        property: properties
            .get(&asked.identity.crate_name)
            .is_some_and(|names| names.contains(short))
            || !functions.is_disjoint(drawing),
        ran: functions.into_iter().collect(),
    }
}

/// llvm-cov's export of every program of `programs`, by the profiles of
/// them `kept` holds merged: where each function lies, and every line the
/// build compiled.
fn exported(setting: &Setting, programs: &[PathBuf], kept: &Path) -> Result<lcov::Export, Error> {
    let merged = setting.run.join("kept.profdata");
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "merge".as_ref(),
        "-sparse".as_ref(),
        "-o".as_ref(),
        merged.as_os_str(),
    ];
    // A directory that cannot be read keeps no profile, which LLVM's merge
    // refuses, saying so.
    let profiles: Vec<PathBuf> = std::fs::read_dir(kept)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    arguments.extend(profiles.iter().map(|path| path.as_os_str()));
    tool(setting, "llvm-profdata", &arguments, EXPORT)?;
    let instr = format!("-instr-profile={}", merged.display());
    let mut arguments: Vec<&std::ffi::OsStr> =
        vec!["export".as_ref(), "-format=lcov".as_ref(), instr.as_ref()];
    // The first program, then each other after `-object`.
    let mut objects = programs.iter().map(|program| program.as_os_str());
    arguments.extend(objects.next());
    arguments.extend(objects.flat_map(|program| ["-object".as_ref(), program]));
    let text = tool(setting, "llvm-cov", &arguments, EXPORT)?;
    Ok(lcov::read(
        &String::from_utf8_lossy(&text),
        &setting.root,
        "every program",
    ))
}

/// What [`placed`] finds.
struct Placed {
    /// Every function with a body.
    functions: Vec<Function>,
    /// Each name of a profile by its function.
    by_name: BTreeMap<String, u32>,
    /// Each crate's property tests' names, by the crate's name.
    properties: BTreeMap<String, BTreeSet<String>>,
    /// The functions that name proptest's runner: a test that runs one
    /// draws its inputs anew on every run.
    drawing: BTreeSet<u32>,
}

/// Every function with a body of the Rust files of `tree`, each marked
/// compiled where `export` places a function of the build in it; each
/// name of `export`'s functions by the function of `tree` it is placed in;
/// each crate's property tests' names, by the crate's name; and the
/// functions that name proptest's runner.
fn placed(tree: &atomos_conformance::Tree, export: &lcov::Export) -> Placed {
    let mut functions = Vec::new();
    let mut by_file: BTreeMap<String, (usize, Bodies)> = BTreeMap::new();
    let mut properties: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut drawing = BTreeSet::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        if Path::new(path)
            .extension()
            .is_none_or(|extension| extension != "rs")
        {
            continue;
        }
        let found = bodies::properties(path, bytes);
        if let Some(crate_name) = crate_of(tree, path) {
            properties
                .entry(crate_name)
                .or_default()
                .extend(found.names);
        }
        let read = bodies::read(path, bytes);
        // Read, the file's syntax is held no more.
        bodies::forget_spans();
        let Ok(read) = read else {
            continue;
        };
        let first = functions.len();
        drawing.extend(
            found
                .runners
                .iter()
                .filter_map(|line| read.function_at(*line))
                .map(|at| u32::try_from(first + at).unwrap_or(u32::MAX)),
        );
        functions.extend(read.functions.iter().map(|function| Function {
            path: path.to_owned(),
            name: function.name.clone(),
            compiled: false,
        }));
        by_file.insert(path.to_owned(), (first, read));
    }
    let mut placed = BTreeMap::new();
    // A function of a file outside the tree's crates, or at a line no
    // function of the tree's syntax holds, is none of the map's.
    let found = export.functions.iter().filter_map(|(name, (path, line))| {
        let (first, read) = by_file.get(path)?;
        Some((name, first + read.function_at(*line)?))
    });
    for (name, index) in found {
        functions[index].compiled = true;
        placed.insert(name.clone(), u32::try_from(index).unwrap_or(u32::MAX));
    }
    Placed {
        functions,
        by_name: placed,
        properties,
        drawing,
    }
}

/// The name of the crate the file `path` of `tree` is of: the package
/// name of the nearest manifest in a directory above it.
fn crate_of(tree: &atomos_conformance::Tree, path: &str) -> Option<String> {
    Path::new(path).ancestors().skip(1).find_map(|directory| {
        let manifest = tree.file(&directory.join("Cargo.toml").to_string_lossy())?;
        atomos_cargo_workspace::manifest::read(&String::from_utf8_lossy(manifest))
            .ok()?
            .name
    })
}

#[cfg(test)]
mod tests {
    //! Verifies: M0.614 (a profile's functions are named by the
    //! names LLVM lists of it, paired by order and checked by hash).

    use super::{names_in_order, paired};
    use crate::conservation::profile::{Counters, Function};

    /// A listing as `llvm-profdata show --all-functions` writes it.
    const LISTING: &str = "\
Counters:
  _RNvCs1_1a5first:
    Hash: 0x00000000000000ff
    Counters: 2
    Function count: 1
  crates/a/src/lib.rs;_RNvCs1_1a6second:
    Hash: 0x0000000000000010
    Counters: 1
    Function count: 0
Instrumentation level: Front-end
Functions shown: 2
Total functions: 2
";

    // Technique: specification-based; oracle: the listing's form as
    // LLVM 23's llvm-profdata writes it.
    #[test]
    fn a_listing_says_each_function_s_name_and_hash_in_order() {
        assert_eq!(
            names_in_order(LISTING),
            Some(vec![
                ("_RNvCs1_1a5first".to_owned(), 0xff),
                ("crates/a/src/lib.rs;_RNvCs1_1a6second".to_owned(), 0x10),
            ])
        );
        // A name with no hash after it is no listing.
        assert_eq!(names_in_order("Counters:\n  f:\n    Counters: 1\n"), None);
        assert_eq!(names_in_order("Counters:\n  f:\n"), None);
    }

    /// A record of the name's hash `name` and the structural hash `hash`.
    fn record(name: u64, hash: u64) -> Function {
        Function {
            name,
            hash,
            counters: Counters { start: 0, count: 0 },
        }
    }

    // Technique: partition -- pairs that agree, a count that differs, a
    // hash that differs; oracle: a pairing is made only where every place
    // agrees.
    #[test]
    fn records_and_names_pair_only_where_every_hash_agrees() {
        let listed = names_in_order(LISTING).expect("listed");
        let mut numbers = Vec::new();
        let mut number = |name: &str| {
            numbers.push(name.to_owned());
            u32::try_from(numbers.len() - 1).expect("few")
        };
        let table =
            paired(&[record(1, 0xff), record(2, 0x10)], &listed, &mut number).expect("paired");
        assert_eq!(table.get(&(1, 0xff)), Some(&0));
        assert_eq!(table.get(&(2, 0x10)), Some(&1));
        assert_eq!(paired(&[record(1, 0xff)], &listed, &mut number), None);
        assert_eq!(
            paired(&[record(1, 0xff), record(2, 0x11)], &listed, &mut number),
            None
        );
    }

    // Technique: boundary on a name asked twice -- two programs that build
    // one function; oracle: one name, one number.
    #[test]
    fn a_name_asked_again_keeps_its_number() {
        let mut names = super::Names::default();
        let first = names.number("first");
        assert_eq!(names.number("second"), first + 1);
        assert_eq!(names.number("first"), first);
    }
}
