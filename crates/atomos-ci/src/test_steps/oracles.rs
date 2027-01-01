// SPDX-License-Identifier: Apache-2.0

//! The oracle groups of `ci/oracles.tsv` (§5d rule 33), each a step of the
//! tests' run, chosen by what the crate's programs list (REQ-CI-6157):
//! ported from `ci/legacy.sh`'s `oracle_tests` and
//! `oracle_group_resolved`, which built each group's targets again with
//! cargo, and named its tests to a whole target whether or not it held one.
//!
//! **What a group needs** ([`resolved`]): each program, file and module of
//! Python's its row names, found as the preflight finds it
//! ([`crate::oracle_tools::had`]) -- where the group is `pinned`, first in
//! the environment of Debian's pinned packages, laid out once a run by the
//! tasks' program's `build oracles` (decision 0077; `layer`) and handed to
//! its programs as
//! `ATOMOS_ORACLES`. A need the machine lacks skips the group by name; one
//! a pinned group's environment and the machine both lack fails it, as
//! nothing of it is the machine's to install.
//!
//! **Its programs, by listing.** A crate's programs of the ordinary suite
//! -- and of the network's, for a group whose row names `network`, on the
//! machine's network -- are each asked what they hold ignored
//! (`--list --ignored`, [`crate::listing`]); a program of `harness =
//! false` is asked nothing, and every group of its crate runs it handed
//! the group's words, as the script's `cargo test --tests -- --ignored`
//! did -- `atomos-test-harness` reads them as libtest does, and a window
//! test's oracles are in such programs alone. A group that names its tests (its
//! filter, a part of a name, as libtest matches it) runs the programs
//! that list one, handed `--ignored` and the filter; a group that names
//! none runs the programs that list an ignored test no other group of its
//! crate names, handed `--ignored` and a `--skip` for each other group's
//! filter. Every group skips the crate's tests ignored as a measurement,
//! by name (§5d rule 33, [`atomos_conformance::measured`]), which are run
//! by hand. A group that names its tests and finds none fails: a test
//! renamed, or moved where no program holds it; one that names none and
//! finds none is a skip, said as the shell said it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_conformance::Tree;
use atomos_conformance::oracles::groups::{self, Group, Need, Row};

use super::{Scope, Step};
use crate::process::Program;
use crate::programs::bound::Network;
use crate::programs::recorded::{self, Recorded};
use crate::suites::{self, Suite};

/// The list of the oracle groups, from the repository's root.
pub const LIST: &str = "ci/oracles.tsv";

/// The variable a pinned group's programs are handed the environment in.
pub const ORACLES: &str = "ATOMOS_ORACLES";

/// How long a program may take to list its tests.
const LISTED_WITHIN: Duration = Duration::from_mins(2);

/// How long the pinned environment may take to be laid out: its packages
/// fetched from Debian's archive or its snapshots where the cache lacks
/// them.
const LAID_WITHIN: Duration = Duration::from_mins(30);

/// What the groups are chosen with.
#[derive(Debug)]
pub struct Setting<'a> {
    /// The repository's root.
    pub root: &'a Path,
    /// The crates the run tests.
    pub scope: &'a Scope,
    /// Every program the run built, as cargo starts it.
    pub programs: &'a [Recorded],
    /// The suite of each target.
    pub inventory: &'a suites::Inventory,
    /// The files under `crates/`, as the working tree holds them.
    pub crates: &'a Tree,
    /// The words every program is handed: the tests left out.
    pub left_out: &'a [String],
    /// Cargo, as the run starts it, in the job's own build directory: the
    /// pinned environment is laid out by the tasks' program it runs where
    /// the build holds none (`layer`).
    pub cargo: &'a Program,
}

atomos_error::error! {
    /// Why the groups could not be chosen.
    #[derive(Debug)]
    pub enum Error {
        /// The list could not be read.
        #[error("{LIST}, the oracle groups, could not be read: restore it, the stages run its groups")]
        Unread(#[source] std::io::Error),
        /// The list is out of its form.
        #[error("{LIST} is no list of oracle groups: {0}")]
        Malformed(String),
        /// A program could not list its tests.
        #[error("{program} could not list its ignored tests: {why}")]
        Unlisted {
            /// The program.
            program: String,
            /// Why.
            why: String,
        },
        /// A crate's file is no Rust the compiler lexes.
        #[error("{path} is no Rust the compiler lexes: {why}")]
        Unlexed {
            /// The file.
            path: String,
            /// Why.
            why: String,
        },
        /// A manifest could not be read.
        #[error("{} could not be read", path.display())]
        Manifest {
            /// The manifest.
            path: PathBuf,
            /// Why.
            why: String,
        },
    }
}

/// The groups of the list's `text` -- each a row of its own -- or why it is
/// no list.
///
/// # Errors
///
/// [`Error::Malformed`]: its header, or a row.
pub fn listed(text: &str) -> Result<Vec<Group>, Error> {
    let rows = groups::rows(text).map_err(|error| Error::Malformed(atomos_error::said(&error)))?;
    rows.into_iter()
        .map(|row| match row {
            Row::Group(group) => Ok(group),
            Row::Malformed(line) => Err(Error::Malformed(format!("line {line} is no group"))),
        })
        .collect()
}

/// What a group is called in the run: `<crate> oracle tests`, and its
/// filter after it where it names its tests.
#[must_use]
pub fn label(group: &Group) -> String {
    if group.filter.is_empty() {
        format!("{} oracle tests", group.crate_name)
    } else {
        format!("{} oracle tests ({})", group.crate_name, group.filter)
    }
}

/// How a group's needs came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// Each is had: the group runs, handed the pinned environment where it
    /// is one.
    Had {
        /// The pinned environment's directory, where the group is pinned.
        pinned: Option<PathBuf>,
    },
    /// The machine lacks these: the group is skipped, named.
    Lacking(Vec<String>),
    /// A pinned group's environment could not be laid out, or neither it
    /// nor the machine has these: the group fails, said.
    Failed(String),
}

/// The needs of `group`, each looked for by `had`, a pinned group's first
/// in the environment `pinned` lays out -- asked once a run, where a group
/// is pinned.
pub fn resolved(
    group: &Group,
    pinned: &mut dyn FnMut() -> Option<PathBuf>,
    had: &dyn Fn(Need<'_>) -> bool,
) -> Resolved {
    let environment = if group.pinned() {
        match pinned() {
            Some(environment) => Some(environment),
            None => {
                return Resolved::Failed(format!(
                    "{}: the packages ci/oracles/packages.lock pins could not be laid out; run \
                     `cargo xtask build oracles` and read what it says",
                    label(group)
                ));
            }
        }
    } else {
        None
    };
    let mut missing = Vec::new();
    for need in group.needs() {
        if let (Some(environment), Need::Program(program)) = (&environment, need) {
            let inside = |path: &str| environment.join(path.trim_start_matches('/')).exists();
            let laid = if program.starts_with('/') {
                inside(program)
            } else {
                inside(&format!("usr/bin/{program}")) || inside(&format!("usr/sbin/{program}"))
            };
            if laid {
                continue;
            }
        }
        if !had(need) {
            missing.push(match need {
                Need::Module(module) => format!("python3's {module}"),
                Need::File(file) | Need::Program(file) => file.to_owned(),
                Need::Pinned | Need::Network => continue,
            });
        }
    }
    if missing.is_empty() {
        Resolved::Had {
            pinned: environment,
        }
    } else if environment.is_some() {
        Resolved::Failed(format!(
            "{}: {} neither in the pinned environment nor installed; name its package in \
             ci/oracles/packages, and run `cargo xtask oracle update`",
            label(group),
            missing.join(" ")
        ))
    } else {
        Resolved::Lacking(missing)
    }
}

/// The names of the targets of the crate whose manifest, at `path`, is
/// `text` that take no harness of libtest's (`harness = false`), as cargo
/// names its targets: the library by `[lib] name`, else the package's name
/// with `_` for `-`.
///
/// # Errors
///
/// [`Error::Manifest`]: the manifest is no TOML.
pub fn unharnessed(path: &Path, text: &str) -> Result<BTreeSet<String>, Error> {
    let manifest: toml::Table = toml::from_str(text).map_err(|error| Error::Manifest {
        path: path.to_owned(),
        why: atomos_error::said(&error),
    })?;
    let mut names = BTreeSet::new();
    let unharnessed =
        |target: &toml::Value| target.get("harness") == Some(&toml::Value::Boolean(false));
    if let Some(library) = manifest.get("lib")
        && unharnessed(library)
    {
        let name = library
            .get("name")
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                manifest
                    .get("package")
                    .and_then(|package| package.get("name"))
                    .and_then(toml::Value::as_str)
                    .map(|name| name.replace('-', "_"))
            });
        names.extend(name);
    }
    for kind in ["bin", "test"] {
        for target in manifest
            .get(kind)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            if unharnessed(target)
                && let Some(name) = target.get("name").and_then(toml::Value::as_str)
            {
                names.insert(name.to_owned());
            }
        }
    }
    Ok(names)
}

/// Whether libtest's filter `filter` names `test`: a part of its name.
fn names(filter: &str, test: &str) -> bool {
    test.contains(filter)
}

/// A group's programs and what each is handed, from `listed` -- each
/// candidate program with the ignored tests it lists -- the filters of the
/// crate's other groups `others` and its `measurements` by name: the
/// programs that hold a test of the group, and the words each is handed
/// before the run's own; none where none holds one.
#[must_use]
pub fn chosen_programs(
    group: &Group,
    listed: &[(Recorded, Vec<String>)],
    others: &[&str],
    measurements: &[String],
) -> (Vec<Recorded>, Vec<String>) {
    let measured = |test: &str| measurements.iter().any(|name| names(name, test));
    let held = |test: &str| {
        !measured(test)
            && if group.filter.is_empty() {
                !others.iter().any(|filter| names(filter, test))
            } else {
                names(&group.filter, test)
            }
    };
    let programs: Vec<Recorded> = listed
        .iter()
        .filter(|(_, tests)| tests.iter().any(|test| held(test)))
        .map(|(program, _)| program.clone())
        .collect();
    let mut words = vec!["--ignored".to_owned()];
    if group.filter.is_empty() {
        for filter in others {
            words.extend(["--skip".to_owned(), (*filter).to_owned()]);
        }
    } else {
        words.push(group.filter.clone());
    }
    for name in measurements {
        words.extend(["--skip".to_owned(), name.clone()]);
    }
    (programs, words)
}

/// The tests ignored as a measurement in the Rust of the crate in
/// `directory`, from the root, among `crates`, by their names.
///
/// # Errors
///
/// A file of it is no Rust the compiler lexes.
pub fn measurements(crates: &Tree, directory: &str) -> Result<Vec<String>, Error> {
    let place = format!("{directory}/");
    let places = [place.as_str()];
    let mut names: Vec<String> = Vec::new();
    for (path, bytes) in crates.under(&places) {
        if Path::new(path)
            .extension()
            .is_none_or(|extension| extension != "rs")
        {
            continue;
        }
        let unread = |why: String| Error::Unlexed {
            path: path.to_owned(),
            why,
        };
        let text = std::str::from_utf8(bytes).map_err(|why| unread(why.to_string()))?;
        for name in
            atomos_conformance::measured(text).map_err(|why| unread(atomos_error::said(&why)))?
        {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    Ok(names)
}

/// The ignored tests `program` lists, as it lists them in libtest's terse
/// form, started as cargo starts it but for its arguments.
///
/// # Errors
///
/// [`Error::Unlisted`]: it could not be started, failed, or listed out of
/// that form.
pub fn ignored_of(program: &Recorded) -> Result<Vec<String>, Error> {
    let unlisted = |why: String| Error::Unlisted {
        program: program.program.clone(),
        why,
    };
    let said = Program::new(&program.program)
        .environment(&program.environment)
        .current_dir(&program.directory)
        .args(["--list", "--ignored", "--format", "terse"])
        .output(LISTED_WITHIN)
        .map_err(|error| unlisted(atomos_error::said(&error)))?;
    if !said.exit.success() {
        return Err(unlisted(format!(
            "it ended with status {}",
            said.exit.status()
        )));
    }
    let listing = String::from_utf8_lossy(&said.output);
    crate::listing::tests(&listing)
        .map(|tests| tests.into_iter().map(str::to_owned).collect())
        .map_err(|error| unlisted(atomos_error::said(&error)))
}

/// Programs, each with the ignored tests it lists.
type Listed = Vec<(Recorded, Vec<String>)>;

/// Each program of `group`'s candidates ([`candidates`]) with a harness
/// of libtest's, with the tests it ignores, each program listed once a
/// run, in `lists`; and its programs of `harness = false`.
///
/// # Errors
///
/// A manifest could not be read, or a program not listed.
fn listed_of(
    setting: &Setting<'_>,
    group: &Group,
    lists: &mut BTreeMap<String, Vec<String>>,
) -> Result<(Listed, Vec<Recorded>), Error> {
    let network = group.needs().contains(&Need::Network);
    let (harnessed, whole) = candidates(setting, &group.crate_name, network)?;
    let mut listed = Vec::new();
    for program in harnessed {
        let tests = if let Some(tests) = lists.get(&program.program) {
            tests.clone()
        } else {
            let tests = ignored_of(&program)?;
            lists.insert(program.program.clone(), tests.clone());
            tests
        };
        listed.push((program, tests));
    }
    Ok((listed, whole))
}

/// The tests the sources of `group`'s crate ignore as measurements
/// ([`measurements`]); none where the run built no program of it.
///
/// # Errors
///
/// A source of the crate could not be lexed.
fn measured_of(setting: &Setting<'_>, group: &Group) -> Result<Vec<String>, Error> {
    let directory = setting
        .programs
        .iter()
        .find(|program| program.package() == Some(group.crate_name.as_str()))
        .and_then(|program| {
            Path::new(&program.directory)
                .strip_prefix(setting.root)
                .ok()
                .map(|within| within.to_string_lossy().into_owned())
        });
    match &directory {
        Some(directory) => measurements(setting.crates, directory),
        None => Ok(Vec::new()),
    }
}

/// Each oracle group of the scope's crates a step, as the module says.
///
/// # Errors
///
/// The list could not be read; a program could not list its tests; a
/// crate's file or manifest could not be read.
pub fn steps(setting: &Setting<'_>, say: &mut dyn FnMut(&str)) -> Result<Vec<Step>, Error> {
    let text = std::fs::read_to_string(setting.root.join(LIST)).map_err(Error::Unread)?;
    let groups = listed(&text)?;
    let in_scope = |name: &str| match setting.scope {
        Scope::Every => true,
        Scope::Crates(crates) => crates.contains(name),
    };
    let path: Vec<PathBuf> = std::env::var_os("PATH")
        .map_or_else(Vec::new, |path| std::env::split_paths(&path).collect());
    let look = crate::oracle_tools::ThisMachine;
    let had = |need: Need<'_>| crate::oracle_tools::had(need, &path, &look);
    let laying = layer(setting.programs, setting.cargo);
    let mut laid: Option<Option<PathBuf>> = None;
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut steps = Vec::new();
    for group in groups.iter().filter(|group| in_scope(&group.crate_name)) {
        let name = label(group);
        let mut pinned = || {
            laid.get_or_insert_with(|| lay(setting.root, &laying, say))
                .clone()
        };
        let environment = match resolved(group, &mut pinned, &had) {
            Resolved::Had { pinned } => pinned,
            Resolved::Lacking(missing) => {
                let mut step = Step::of(name.clone(), "", Network::Own, Vec::new());
                step.skipped = Some(format!("{name}: {} not installed", missing.join(" ")));
                steps.push(step);
                continue;
            }
            Resolved::Failed(why) => {
                let mut step = Step::of(name, "", Network::Own, Vec::new());
                step.refused = Some(why);
                steps.push(step);
                continue;
            }
        };
        let network = group.needs().contains(&Need::Network);
        let (listed, whole) = listed_of(setting, group, &mut lists)?;
        // The other groups of its crate that name their tests, skipped by
        // a group that names none.
        let others: Vec<&str> = groups
            .iter()
            .filter(|other| {
                group.filter.is_empty()
                    && other.crate_name == group.crate_name
                    && !other.filter.is_empty()
                    && other.filter != group.filter
            })
            .map(|other| other.filter.as_str())
            .collect();
        let measured = measured_of(setting, group)?;
        let (mut programs, mut words) = chosen_programs(group, &listed, &others, &measured);
        // A program of `harness = false` lists nothing it is asked: it is
        // handed the group's words whole, as the script's `cargo test
        // --tests -- --ignored` handed every test target of the crate --
        // in the groups on a network of their own: on the machine's, such
        // programs of atomos-modules waited out their deadline in each
        // group (stage 2 of 2026-12-29 07:30), which runs none of theirs.
        programs.extend(whole.into_iter().filter(|_| !network));
        words.extend(setting.left_out.iter().cloned());
        let Some(handed) = recorded::again(&programs, setting.left_out, &words) else {
            let mut step = Step::of(name.clone(), "", Network::Own, Vec::new());
            step.refused = Some(format!(
                "{name}: a binary its programs start was built again since they were recorded"
            ));
            steps.push(step);
            continue;
        };
        let handed: Vec<Recorded> = handed
            .into_iter()
            .map(|mut program| {
                if let Some(environment) = &environment {
                    program.environment.insert(
                        ORACLES.to_owned(),
                        environment.to_string_lossy().into_owned(),
                    );
                }
                program
            })
            .collect();
        let nothing = if group.filter.is_empty() {
            "none are marked #[ignore] yet".to_owned()
        } else {
            format!("no ignored test is named {} any more", group.filter)
        };
        let mut step = Step::of(
            name.clone(),
            &nothing,
            if network {
                Network::Machine
            } else {
                Network::Own
            },
            handed,
        );
        step.nothing_fails = !group.filter.is_empty();
        if step.programs.is_empty() {
            if step.nothing_fails {
                step.refused = Some(format!("{name}: {nothing}"));
            } else {
                step.skipped = Some(format!("{name}: {nothing}"));
            }
        }
        steps.push(step);
    }
    Ok(steps)
}

/// The programs of `krate` a group of it may run: those of the ordinary
/// suite, and of the network's where the group reaches it -- those with a
/// harness of libtest's, which list what they ignore, and apart from them
/// those of `harness = false`, which no listing is asked of.
fn candidates(
    setting: &Setting<'_>,
    krate: &str,
    network: bool,
) -> Result<(Vec<Recorded>, Vec<Recorded>), Error> {
    let mut unharnessed_of: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut found = Vec::new();
    let mut whole = Vec::new();
    for program in setting
        .programs
        .iter()
        .filter(|program| program.package() == Some(krate))
    {
        let suite = super::suite_of(setting.inventory, program);
        let wanted = suite == Some(Suite::Ordinary) || (network && suite == Some(Suite::Network));
        if !wanted {
            continue;
        }
        let manifest = Path::new(&program.directory).join("Cargo.toml");
        let unharnessed = if let Some(names) = unharnessed_of.get(&program.directory) {
            names.clone()
        } else {
            let text = std::fs::read_to_string(&manifest).map_err(|error| Error::Manifest {
                path: manifest.clone(),
                why: atomos_error::said(&error),
            })?;
            let names = unharnessed(&manifest, &text)?;
            unharnessed_of.insert(program.directory.clone(), names.clone());
            names
        };
        let name = program
            .target
            .as_ref()
            .map_or_else(String::new, |target| target.name.clone());
        if unharnessed.contains(&name) {
            whole.push(program.clone());
        } else {
            found.push(program.clone());
        }
    }
    Ok((found, whole))
}

/// The program of the workspace's tasks whose `build oracles` lays out the
/// pinned environment (decision 0077).
pub const TASKS: &str = "atomos-manual-build";

/// What lays out the pinned environment for a run of `programs`: the
/// tasks' program the one build built, where a program of it starts it
/// (`CARGO_BIN_EXE_atomos-manual-build`) and it is there; else that
/// program run by `cargo` in the job's own build directory -- never by
/// `cargo xtask`, which would build the driver and the tasks' program
/// again in another's (the review of 6b, finding 5), and never with other
/// features over a program a test starts: where the build holds none of
/// the tasks' program's, no test starts it.
pub(super) fn layer(programs: &[Recorded], cargo: &Program) -> Program {
    let built = format!("{}{TASKS}", recorded::BINARY);
    programs
        .iter()
        .filter_map(|program| program.environment.get(&built))
        .find(|binary| Path::new(binary).is_file())
        .map_or_else(
            || {
                cargo
                    .clone()
                    .args(["run", "--quiet", "--package", TASKS, "--"])
            },
            Program::new,
        )
}

/// The pinned environment laid out by `layer`'s `build oracles` at `root`
/// (`layer`), its directory as the task says it; none, said to `say`,
/// where it could not be.
pub(super) fn lay(root: &Path, layer: &Program, say: &mut dyn FnMut(&str)) -> Option<PathBuf> {
    let said = layer
        .clone()
        .args(["build", "oracles"])
        .current_dir(root)
        .output(LAID_WITHIN);
    match said {
        Ok(said) if said.exit.success() => {
            let directory = PathBuf::from(String::from_utf8_lossy(&said.output).trim());
            directory.is_dir().then_some(directory)
        }
        Ok(said) => {
            say(String::from_utf8_lossy(&said.errors).trim_end());
            None
        }
        Err(error) => {
            say(&format!(
                "        the pinned environment could not be laid out: {}",
                atomos_error::said(&error)
            ));
            None
        }
    }
}
