// SPDX-License-Identifier: Apache-2.0

//! `effect/repeated`: the programs a release ships built twice on one
//! machine and compared byte for byte, and every program that answers asked
//! the revision it was built from -- the repetition of the release programs'
//! build the owner keeps (D-20261225-0413-5: "the same image built twice on
//! the same machine and compared, in our tests and before a release"; Q-328;
//! roadmap M2.8, M2.36; REQ-BUILD-199), a job of the driver's own in the
//! stage that builds them (decision 0200).
//!
//! - **The first build** is the release's own: the set built by the one
//!   entry ([`super::programs::build`]) with the release's arguments, into
//!   the target directory cargo names for the checkout, as the effect stage
//!   builds it -- where the effect stage built the set already, cargo
//!   compiles nothing anew.
//! - **The second** is the same revision in a checkout of its own, the
//!   witness `ci/revision.py` makes and holds to be that revision (decision
//!   0068), built by the same entry into a target directory of its own in
//!   the surroundings changed on purpose
//!   ([`Environment::Changed`]): the checkout's files made
//!   under the mask `077`, half the cores, another home and user's name,
//!   and other paths for the checkout and the target directory, a level
//!   deeper and named otherwise. A program that takes in any of these is
//!   not repeatable, and the comparison says which.
//! - **Compared** by the release's one comparison of two lists of sums
//!   ([`super::compare`]), a program a line, named as the release names
//!   it -- every program the release ships: the tools the release is made
//!   with ([`super::set::Kind::ReleaseTool`]) are built by both, as the
//!   Desktop's tree needs them, but never shipped, and so not compared
//!   (`atomos-manual-build` holds the path of the checkout it was built in,
//!   whose manual it reads) -- the first difference fails the job; every
//!   program that differs is named with both its digests; and the two
//!   lists are kept in the job's directory -- and, where the builds differ,
//!   the second checkout and its target beside them, for `diffoscope`;
//!   where they agree, those are removed, as a run keeps its directory.
//! - **Read back**: every program the release ships -- the command line,
//!   the programs beside it and the Desktop's -- says the workspace's
//!   version and the revision stated when asked `--version`, in decision
//!   0068's one line, `<program> <version> (<commit> <day>)`; but those
//!   [`UNASKED`] names, each with why (`atomos-init`, whose arguments,
//!   PID 1's, are the kernel's, says the line in its journal instead), the
//!   one list the docbuild stage's check of the version
//!   ([`crate::docbuild::identity`]) reads too, by [`unasked`]. A program
//!   it names that the release does not ship fails the job.
//!
//! The job's directory is the run's, `<run>/repeated/`; a run is new each
//! time, and the runs before it are pruned with their directories.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_output::Output;
use atomos_release_record::provenance::Environment;
use atomos_release_record::sums::Digest;

use super::build::{self, Homes};
use super::compare::{self, Disagreement};
use super::programs::{self, Asked as Built, Stating};
use super::set::{self, Kind};
use crate::model::Tier;
use crate::process::Program;
use crate::repository;
use crate::run::Outcome;
use crate::task::Within;

/// The list of the programs a release ships that take no `--version`,
/// each with why, under the checkout: a row a program and why, a tab
/// between ([`unasked`]).
pub const UNASKED: &str = "ci/unasked-versions.tsv";

/// The longest a program may take to say its version.
const ASKED_WITHIN: Duration = Duration::from_mins(1);

/// The longest `ci/revision.py` may take to make the witness: a clone of
/// the repository, shared, and its files laid.
const WITNESS_WITHIN: Duration = Duration::from_mins(30);

/// The names the two lists of sums are kept under in the job's directory.
pub const LISTS: [&str; 2] = ["first.SHA256SUMS", "second.SHA256SUMS"];

atomos_error::error! {
    /// Why the release programs could not be built twice and compared.
    #[derive(Debug)]
    pub enum Error {
        /// A build of the set failed, or its set, revision or paths could not
        /// be read.
        #[error("the {which} build")]
        Built {
            /// `first` or `second`.
            which: &'static str,
            /// Why.
            #[source]
            why: programs::Error,
        },
        /// No second checkout of the revision could be made.
        #[error("no second checkout of this revision could be made: {said}")]
        Unwitnessed {
            /// What `ci/revision.py` said.
            said: String,
        },
        /// A program could not be started or waited for.
        #[error(transparent)]
        Program(#[from] atomos_syscall_process::supervision::Error),
        /// A program's SHA-256 could not be had: its file could not be read.
        #[error("{} could not be read for its sum", path.display())]
        Unsummed {
            /// The program's file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file or directory of the job's could not be made.
        #[error("{} could not be made", path.display())]
        Unmade {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The second build, which agreed with the first, could not be removed.
        #[error("{} could not be removed", path.display())]
        Unremoved {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The list of the programs not asked could not be read.
        #[error("{} could not be read", path.display())]
        Unlisted {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A line of the list of the programs not asked is no row of its form,
        /// a program and why ([`UNASKED_FORM`]).
        #[error("{UNASKED} holds a line that is no row of its form")]
        Misread(#[source] atomos_tsv::Refused),
        /// A program the list leaves unasked that the release does not ship.
        #[error(
            "{program} is left unasked by {UNASKED}, and the release ships no program of that name: take it out"
        )]
        Unshipped {
            /// It.
            program: String,
        },
        /// What the release set is built from, or what the change touches,
        /// could not be read.
        #[error(
            "what the change since the run's base reaches of the release set could not be said: {why}"
        )]
        Unreachable {
            /// Why.
            why: String,
        },
        /// The workspace's manifest names no version.
        #[error("the workspace's Cargo.toml names no version of [workspace.package]")]
        Unversioned,
    }
}

/// What reads the release set of a checkout.
pub type Choosing = dyn Fn(&Path) -> Result<Vec<set::Program>, programs::Error>;

/// What the job is given: the checkout, the target directory of the first
/// build, the job's own directory, the machine's cores, and how the
/// witness is made, a checkout's release set read and its revision stated.
pub struct Asked<'a> {
    /// The checkout.
    pub root: &'a Path,
    /// The first build's target directory: the one cargo names for the
    /// checkout, the effect stage's.
    pub first: &'a Path,
    /// The job's directory, which the second checkout and its target
    /// directory are made in.
    pub work: &'a Path,
    /// The cores of the machine, half of which the second build is given.
    pub cores: usize,
    /// Cargo's and rustup's homes, the machine's, which both builds keep.
    pub homes: &'a Homes,
    /// Makes the second checkout of the revision of the first argument at
    /// the second.
    pub witness: &'a dyn Fn(&Path, &Path) -> Result<(), Error>,
    /// Reads the release set of a checkout.
    pub chosen: &'a Choosing,
    /// States the revision of a checkout.
    pub stated: &'a Stating,
}

/// Its places and cores; of the three ways, that each is there.
impl std::fmt::Debug for Asked<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Asked")
            .field("root", &self.root)
            .field("first", &self.first)
            .field("work", &self.work)
            .field("cores", &self.cores)
            .field("homes", &self.homes)
            .finish_non_exhaustive()
    }
}

/// What the two builds made, compared, and what the programs said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repeated {
    /// The two lists of sums, a program a line, as kept.
    pub lists: [Vec<u8>; 2],
    /// The comparison: the list both made, or the first difference.
    pub compared: Result<compare::Agreed, Disagreement>,
    /// Every program that differs, with its digest by each build, in the
    /// order of the names: empty where they agreed.
    pub differing: Vec<(String, String, String)>,
    /// The programs asked their version, each with what it said, where it
    /// is not the line the revision gives.
    pub misnamed: Vec<(String, String)>,
    /// How many programs were asked their version.
    pub asked: usize,
    /// The line each program asked was to say, its name aside: `<version>
    /// (<commit> <day>)`.
    pub expected: String,
}

impl Repeated {
    /// Whether the programs are repeatable and say their revision.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.compared.is_ok() && self.misnamed.is_empty()
    }
}

/// The job, in the checkout at `root`, in the run `within` names, what it
/// did written to `log`: in the release tier always; in another, only
/// where the change since the run's base reaches what the release set is
/// built from ([`reaching`]).
#[must_use]
pub fn run(root: &Path, log: File, within: &Within) -> Outcome {
    if within.tier != Tier::Release {
        match reached(root, within.base.as_deref()) {
            Ok(Some(_)) => {}
            Ok(None) => {
                crate::run::written(
                    log,
                    &[format!(
                        "        nothing the release set is built from changed since the run's \
                         base: its programs are not built twice in the {} tier (the release \
                         tier always builds them twice)",
                        within.tier.word()
                    )],
                );
                return Outcome::Passed;
            }
            Err(error) => {
                let (lines, outcome) = said(Err(error), &within.run.join("repeated"));
                crate::run::written(log, &lines);
                return outcome;
            }
        }
    }
    let run = &within.run;
    let cores = atomos_syscall_process::machine::cores_here().unwrap_or(1);
    let work = run.join("repeated");
    let first = match programs::target_of(root, None) {
        Ok(first) => first,
        Err(error) => {
            let (lines, outcome) = said(
                Err(Error::Built {
                    which: "first",
                    why: error,
                }),
                &work,
            );
            crate::run::written(log, &lines);
            return outcome;
        }
    };
    let homes = Homes::from_environment();
    let asked = Asked {
        root,
        first: &first,
        work: &work,
        cores,
        homes: &homes,
        witness: &witnessed,
        chosen: &|root| {
            programs::chosen(root, &atomos_programs::built_by::Request::default())
                .map(|chosen| chosen.set)
        },
        stated: &programs::stated,
    };
    let (lines, outcome) = said(repeated(&asked, &Output::new(false)), &work);
    crate::run::written(log, &lines);
    outcome
}

/// The files every program of the release set is built from beyond its
/// crates': the workspace's manifest and lock, the toolchain's pin, cargo's
/// configuration, the neutral paths and the release set itself.
pub const BUILT_FROM: [&str; 6] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    programs::PLACES,
    "crates/atomos-epoch/data/release-set.tsv",
];

/// The paths the change since `named`'s base -- or the repository's own,
/// as the one resolver finds it ([`crate::base::resolved`]) -- touches that
/// the release set is built from, in the checkout at `root`: `Some` where
/// one does (every path, where nothing is before the change), `None` where
/// none does.
///
/// # Errors
///
/// [`Error::Unreachable`]: no base, or Git, the workspace or what cargo
/// resolves could not be read.
pub fn reached(root: &Path, named: Option<&str>) -> Result<Option<Vec<String>>, Error> {
    let touched = crate::base::resolved(root, named)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|base| {
            base.commit()
                .map(|commit| {
                    repository::touched(root, commit).map_err(|error| atomos_error::said(&error))
                })
                .transpose()
        })
        .map_err(|why| Error::Unreachable { why })?;
    let Some(touched) = touched else {
        return Ok(Some(Vec::new()));
    };
    let reaching = reaching(root, &touched)?;
    Ok((!reaching.is_empty()).then_some(reaching))
}

/// Which of the paths `touched`, from the checkout at `root`, the release
/// set is built from: those of [`BUILT_FROM`], and those under a member of
/// the workspace that the release's build root of what cargo resolves
/// ([`atomos_cargo::resolved`]) builds -- a crate of the set, or one the
/// set links.
///
/// # Errors
///
/// [`Error::Unreachable`]: the workspace's manifest, a member's, or what
/// cargo resolves could not be read.
pub fn reaching(root: &Path, touched: &BTreeSet<String>) -> Result<Vec<String>, Error> {
    let unreachable = |why: String| Error::Unreachable { why };
    let text = |path: &Path| {
        std::fs::read_to_string(root.join(path)).map_err(|error| {
            unreachable(format!(
                "{}: {}",
                path.display(),
                atomos_error::said(&error)
            ))
        })
    };
    let manifest = |path: &Path| {
        atomos_cargo_workspace::manifest::read(&text(path)?).map_err(|error| {
            unreachable(format!(
                "{}: {}",
                path.display(),
                atomos_error::said(&error)
            ))
        })
    };
    let resolved = atomos_cargo::resolved::read(&text(Path::new(atomos_cargo::resolved::PATH))?)
        .map_err(|error| {
            unreachable(format!(
                "{}: {}",
                atomos_cargo::resolved::PATH,
                atomos_error::said(&error)
            ))
        })?;
    let built: BTreeSet<&str> = resolved
        .roots
        .iter()
        .filter(|(name, _)| name == "release")
        .flat_map(|(_, rows)| rows.iter())
        .map(|(package, _)| package.split(' ').next().unwrap_or_default())
        .collect();
    if built.is_empty() {
        return Err(unreachable(format!(
            "{} has no release root",
            atomos_cargo::resolved::PATH
        )));
    }
    let workspace = manifest(Path::new("Cargo.toml"))?;
    let members = atomos_cargo_workspace::members::found(root, &workspace)
        .map_err(|error| unreachable(atomos_error::said(&error)))?;
    let mut directories = Vec::new();
    for member in members {
        let name = manifest(&member.join("Cargo.toml"))?.name;
        if name.is_some_and(|name| built.contains(name.as_str())) {
            directories.push(format!("{}/", member.display()));
        }
    }
    Ok(touched
        .iter()
        .filter(|path| {
            BUILT_FROM.contains(&path.as_str())
                || directories
                    .iter()
                    .any(|directory| path.starts_with(directory.as_str()))
        })
        .cloned()
        .collect())
}

/// What the job writes of `repeated`, made in `work`, and how it comes
/// out.
fn said(repeated: Result<Repeated, Error>, work: &Path) -> (Vec<String>, Outcome) {
    let repeated = match repeated {
        Ok(repeated) => repeated,
        Err(error) => {
            let why = atomos_error::said(&error);
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    let mut lines = Vec::new();
    for (name, first, second) in &repeated.differing {
        lines.push(format!(
            "  FAIL  {name} differs: the first build made SHA-256 {first}, the second {second}"
        ));
    }
    if let Err(disagreement) = &repeated.compared
        && repeated.differing.is_empty()
    {
        lines.push(format!("  FAIL  {}", atomos_error::said(disagreement)));
    }
    for (program, line) in &repeated.misnamed {
        lines.push(format!(
            "  FAIL  {program} --version says \"{line}\", not \"{program} {}\" (decision 0068)",
            repeated.expected
        ));
    }
    let programs = match &repeated.compared {
        Ok(agreed) => agreed.entries().len(),
        Err(_) => repeated.differing.len(),
    };
    lines.push(format!(
        "        {programs} program(s) {}; {} asked their version, each to say {}; the two \
         lists of sums in {}",
        if repeated.compared.is_ok() {
            "built twice, the same bytes"
        } else {
            "not repeated"
        },
        repeated.asked,
        repeated.expected,
        work.display()
    ));
    let outcome = if repeated.holds() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} program(s) not repeated, {} misnamed",
            repeated
                .differing
                .len()
                .max(usize::from(repeated.compared.is_err())),
            repeated.misnamed.len()
        ))
    };
    (lines, outcome)
}

/// The release programs of the checkout `asked` names built twice, as the
/// module says, compared, and asked their version.
///
/// # Errors
///
/// [`Error`]: a build could not be made, the witness not made, a program
/// not summed or not started.
pub fn repeated(asked: &Asked<'_>, output: &Output) -> Result<Repeated, Error> {
    let path = asked.root.join(UNASKED);
    let unasked = unasked(
        &std::fs::read_to_string(&path).map_err(|source| Error::Unlisted { path, source })?,
    )?;
    let first =
        built(asked, (asked.root, asked.first), &[], output).map_err(|why| Error::Built {
            which: "first",
            why,
        })?;
    if let Some((program, _)) = unasked.iter().find(|(name, _)| {
        !first
            .set
            .iter()
            .any(|program| shipped(program) && program.program == *name)
    }) {
        return Err(Error::Unshipped {
            program: program.clone(),
        });
    }
    let (checkout, target) = build::places(Environment::Changed, asked.root, asked.work);
    let target = target.unwrap_or_else(|| build::rebuilt_target(asked.work));
    for directory in [asked.work.join("home"), asked.work.join("elsewhere")] {
        std::fs::create_dir_all(&directory).map_err(|source| Error::Unmade {
            path: directory.clone(),
            source,
        })?;
    }
    let surroundings =
        build::surroundings(Environment::Changed, asked.cores, asked.homes, asked.work);
    output.note(&format!(
        "the second build, in the changed surroundings: {}",
        surroundings.said().join(" ")
    ));
    // The witness and what its build makes, under the changed mask; the
    // driver's own again after, whatever happened.
    let mask = atomos_syscall_process::process::umask(surroundings.mask);
    let second = (asked.witness)(asked.root, &checkout).and_then(|()| {
        built(asked, (&checkout, &target), &surroundings.variables, output).map_err(|why| {
            Error::Built {
                which: "second",
                why,
            }
        })
    });
    let _ = atomos_syscall_process::process::umask(mask);
    let second = second?;
    let lists = [
        summed(asked.first, &first.set)?,
        summed(&target, &second.set)?,
    ];
    for (name, list) in LISTS.iter().zip(&lists) {
        let path = asked.work.join(name);
        std::fs::write(&path, list).map_err(|source| Error::Unmade { path, source })?;
    }
    let compared = compare::compare(&lists[0], &lists[1]);
    let differing = differing(&lists[0], &lists[1]);
    // The second checkout and its target directory, a release build's
    // size, are kept only where they are needed: for diffoscope, where the
    // builds differ. A run keeps its directory, and a machine many runs.
    if compared.is_ok() {
        for directory in [&checkout, &target] {
            std::fs::remove_dir_all(directory).map_err(|source| Error::Unremoved {
                path: directory.clone(),
                source,
            })?;
        }
    }
    let version = std::fs::read_to_string(asked.root.join("Cargo.toml"))
        .ok()
        .and_then(|manifest| atomos_cargo_workspace::manifest::read(&manifest).ok())
        .and_then(|manifest| manifest.version)
        .ok_or(Error::Unversioned)?;
    let expected = format!("{version} ({})", first.revision);
    let mut misnamed = Vec::new();
    let mut asked_their_version = 0;
    for program in first
        .set
        .iter()
        .filter(|program| answers(program, &unasked))
    {
        asked_their_version += 1;
        let path = asked.first.join(&program.profile).join(&program.program);
        let said = Program::new(&path).arg("--version").output(ASKED_WITHIN)?;
        let line = String::from_utf8_lossy(&said.output).trim_end().to_owned();
        if !said.exit.success() || line != format!("{} {expected}", program.program) {
            misnamed.push((program.program.clone(), line));
        }
    }
    Ok(Repeated {
        lists,
        compared,
        differing,
        misnamed,
        asked: asked_their_version,
        expected,
    })
}

/// Whether the release ships `program`: every kind but the tools it is
/// made with.
fn shipped(program: &set::Program) -> bool {
    program.kind != Kind::ReleaseTool
}

/// Whether `program` answers `--version`: every program the release
/// ships, but those `unasked` names.
fn answers(program: &set::Program, unasked: &[(String, String)]) -> bool {
    shipped(program) && !unasked.iter().any(|(name, _)| *name == program.program)
}

/// The form of [`UNASKED`]'s rows, read by the one reader of a table's
/// rows (atomos-tsv): a program and why.
pub const UNASKED_FORM: atomos_tsv::Form<2> = atomos_tsv::Form::new(["program", "why"]);

/// The programs [`UNASKED`]'s `text` names, each with why: every row of
/// [`UNASKED_FORM`], a line blank or of a `#` none.
///
/// # Errors
///
/// [`Error::Misread`], at the first line that is no row.
pub fn unasked(text: &str) -> Result<Vec<(String, String)>, Error> {
    UNASKED_FORM
        .rows(text)
        .map(|row| {
            let [program, why] = row.map_err(Error::Misread)?.values;
            Ok((program.to_owned(), why.to_owned()))
        })
        .collect()
}

/// One build of the set, as made: the set built, and the revision it
/// states, `<commit> <day>`.
struct Made {
    set: Vec<set::Program>,
    revision: String,
}

/// The release set of the checkout at `root` built into `target` with the
/// release's arguments, `variables` set over the caller's, the set read
/// and the revision stated as `asked` says.
fn built(
    asked: &Asked<'_>,
    (root, target): (&Path, &Path),
    variables: &[(String, String)],
    output: &Output,
) -> Result<Made, programs::Error> {
    let set = (asked.chosen)(root)?;
    let statement = (asked.stated)(root)?;
    let remaps = programs::remaps(root)?;
    let configured = programs::configured(&statement, Some(&remaps));
    programs::build(
        &Built {
            root,
            set: &set,
            tested: &[],
            configured: &configured,
            target,
            unchanged: false,
            messages: None,
            measured: false,
            surroundings: variables,
        },
        output,
    )?;
    let value = |name: &str| {
        statement
            .iter()
            .find(|(stated, _)| stated == name)
            .map_or("", |(_, value)| value.as_str())
    };
    Ok(Made {
        set,
        revision: format!("{} {}", value("ATOMOS_COMMIT"), value("ATOMOS_COMMIT_DATE")),
    })
}

/// The list of sums of the programs of `set` the release ships in
/// `target`, each in the directory of its profile, a line a program by its
/// name, in the order of the names: the form the release's comparison
/// reads.
fn summed(target: &Path, set: &[set::Program]) -> Result<Vec<u8>, Error> {
    let mut programs: Vec<(&str, String)> = set
        .iter()
        .filter(|program| shipped(program))
        .map(|program| {
            (
                program.program.as_str(),
                format!("{}/{}", program.profile, program.program),
            )
        })
        .collect();
    programs.sort();
    programs.dedup();
    let mut list = String::new();
    for (name, place) in &programs {
        let path = target.join(place);
        let digest = Digest::of_file(&path).map_err(|source| Error::Unsummed { path, source })?;
        // Writing into a String cannot fail.
        let _ = writeln!(list, "{digest}  {name}");
    }
    Ok(list.into_bytes())
}

/// Every name the two lists of sums give two digests, or one alone, in the
/// order of the names, with the first list's digest and the second's
/// (`-` where a list has none).
fn differing(first: &[u8], second: &[u8]) -> Vec<(String, String, String)> {
    let read = |bytes: &[u8]| -> std::collections::BTreeMap<String, String> {
        String::from_utf8_lossy(bytes)
            .lines()
            .filter_map(|line| line.split_once("  "))
            .map(|(digest, name)| (name.to_owned(), digest.to_owned()))
            .collect()
    };
    let (first, second) = (read(first), read(second));
    let mut names: Vec<&String> = first.keys().chain(second.keys()).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|name| first.get(*name) != second.get(*name))
        .map(|name| {
            let of = |list: &std::collections::BTreeMap<String, String>| {
                list.get(name).cloned().unwrap_or_else(|| "-".to_owned())
            };
            (name.clone(), of(&first), of(&second))
        })
        .collect()
}

/// The witness of the revision of the checkout at `root`, made at
/// `checkout` by `ci/revision.py`: the same commit, given every file of
/// the working tree that differs from it, and held to be the same revision
/// (decision 0068).
///
/// # Errors
///
/// [`Error::Unwitnessed`], with what it said; [`Error::Program`], where it
/// could not be started.
pub fn witnessed(root: &Path, checkout: &Path) -> Result<(), Error> {
    let said = Program::new("python3")
        .args(["-I", "ci/revision.py", "witness"])
        .arg(root)
        .arg(checkout)
        .current_dir(root)
        .output(WITNESS_WITHIN)?;
    if said.exit.success() {
        Ok(())
    } else {
        Err(Error::Unwitnessed {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs::File;
    use std::path::Path;

    use super::{
        BUILT_FROM, Error, Repeated, UNASKED, WITNESS_WITHIN, answers, differing, reaching, run,
        said, shipped, unasked, witnessed,
    };
    use crate::model::Tier;
    use crate::process::Program;
    use crate::release::compare;
    use crate::release::set::{self, Kind};
    use crate::run::Outcome;
    use crate::task::Within;

    /// A digest of 64 digits, each `digit`.
    fn digest(digit: char) -> String {
        std::iter::repeat_n(digit, 64).collect()
    }

    /// A list of sums of `programs`, each a name and its digest's digit.
    fn list(programs: &[(&str, char)]) -> Vec<u8> {
        let mut list = String::new();
        for (name, digit) in programs {
            list.push_str(&digest(*digit));
            list.push_str("  ");
            list.push_str(name);
            list.push('\n');
        }
        list.into_bytes()
    }

    /// Two builds' lists, compared and read back as the job does.
    fn repeated(first: &[(&str, char)], second: &[(&str, char)]) -> Repeated {
        let lists = [list(first), list(second)];
        Repeated {
            compared: compare::compare(&lists[0], &lists[1]),
            differing: differing(&lists[0], &lists[1]),
            lists,
            misnamed: Vec::new(),
            asked: 1,
            expected: "0.1.0 (abc 2026-12-27)".to_owned(),
        }
    }

    /// Requirement: every program two lists give two digests, or one
    /// alone, is named with both, in the order of the names, and nothing
    /// they agree on. Technique: equivalence partitioning -- the same, one
    /// changed, one in each list alone. Oracle: the lists, by hand.
    #[test]
    fn every_program_two_builds_made_otherwise_is_named_with_both_digests() {
        let same = list(&[("a", '1'), ("b", '2')]);
        assert_eq!(differing(&same, &same), []);
        let changed = list(&[("a", '1'), ("b", '3'), ("c", '4')]);
        let alone = list(&[("a", '1'), ("b", '2'), ("d", '5')]);
        assert_eq!(
            differing(&changed, &alone),
            [
                ("b".to_owned(), digest('3'), digest('2')),
                ("c".to_owned(), digest('4'), "-".to_owned()),
                ("d".to_owned(), "-".to_owned(), digest('5')),
            ]
        );
    }

    /// Requirement: the job passes where the two builds agree and every
    /// program said its revision; it fails, naming each program, where one
    /// differs or misnames itself, and where the builds could not be made.
    /// Technique: decision table. Oracle: the job's lines and outcome, as
    /// the module says them.
    #[test]
    fn the_job_passes_on_the_same_bytes_and_the_revision_said_alone() {
        let work = Path::new("/run/repeated");
        let (lines, outcome) = said(Ok(repeated(&[("a", '1')], &[("a", '1')])), work);
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            lines,
            [
                "        1 program(s) built twice, the same bytes; 1 asked their version, each to \
              say 0.1.0 (abc 2026-12-27); the two lists of sums in /run/repeated"
            ]
        );

        let (lines, outcome) = said(
            Ok(repeated(
                &[("a", '1'), ("b", '2')],
                &[("a", '1'), ("b", '3')],
            )),
            work,
        );
        assert_eq!(
            outcome,
            Outcome::Failed("1 program(s) not repeated, 0 misnamed".to_owned())
        );
        assert_eq!(
            lines.first().map(String::as_str),
            Some(
                format!(
                    "  FAIL  b differs: the first build made SHA-256 {}, the second {}",
                    digest('2'),
                    digest('3')
                )
                .as_str()
            )
        );

        let mut misnamed = repeated(&[("a", '1')], &[("a", '1')]);
        misnamed.misnamed = vec![("a".to_owned(), "a 0.1.0 (unknown)".to_owned())];
        let (lines, outcome) = said(Ok(misnamed), work);
        assert_eq!(
            outcome,
            Outcome::Failed("0 program(s) not repeated, 1 misnamed".to_owned())
        );
        assert_eq!(
            lines.first().map(String::as_str),
            Some(
                "  FAIL  a --version says \"a 0.1.0 (unknown)\", not \"a 0.1.0 (abc 2026-12-27)\" \
                 (decision 0068)"
            )
        );

        // A list that is no list is said by the comparison itself.
        let mut unread = repeated(&[("a", '1')], &[("a", '1')]);
        unread.lists[1] = b"broken".to_vec();
        unread.compared = compare::compare(&unread.lists[0], &unread.lists[1]);
        unread.differing = Vec::new();
        let (lines, outcome) = said(Ok(unread), work);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert_eq!(
            lines.first().map(String::as_str),
            Some(
                "  FAIL  the second build's SHA256SUMS is not a list of sums: its last line is \
                 not ended by a newline"
            )
        );

        let (lines, outcome) = said(Err(super::Error::Unversioned), work);
        let why = "the workspace's Cargo.toml names no version of [workspace.package]";
        assert_eq!(outcome, Outcome::Failed(why.to_owned()));
        assert_eq!(lines, [format!("  FAIL  {why}")]);
    }

    /// Requirement: every program the release ships -- the command line,
    /// the programs beside it and the Desktop's -- is asked its version,
    /// but those the list leaves unasked; the tools the release is made
    /// with are not; every program the release ships is compared, and the
    /// tools are not. Technique: equivalence
    /// partitioning by kind. Oracle: decision 0068's list of who says the
    /// line where; the set's kinds, as `release::set` defines them.
    #[test]
    fn the_programs_asked_and_compared_are_those_their_kind_names() {
        let program = |name: &str, kind| set::Program {
            package: name.to_owned(),
            manifest: format!("crates/{name}/Cargo.toml"),
            program: name.to_owned(),
            kind,
            profile: "release".to_owned(),
            schema: false,
            directory: None,
        };
        let init = [("atomos-init".to_owned(), "PID 1".to_owned())];
        assert!(answers(&program("atomos", Kind::CommandLine), &init));
        assert!(answers(&program("atomos-keyring", Kind::Beside), &init));
        assert!(answers(&program("atomos-files", Kind::Desktop), &init));
        assert!(!answers(
            &program("atomos-manual-build", Kind::ReleaseTool),
            &init
        ));
        assert!(!answers(&program("atomos-init", Kind::Beside), &init));
        assert!(answers(&program("atomos-init", Kind::Beside), &[]));
        // Every kind is compared but the tools, which no release ships.
        assert!(shipped(&program("atomos", Kind::CommandLine)));
        assert!(shipped(&program("atomos-init", Kind::Beside)));
        assert!(shipped(&program("atomos-files", Kind::Desktop)));
        assert!(!shipped(&program("atomos-manual-build", Kind::ReleaseTool)));
    }

    /// Requirement: the programs not asked their version are read from one
    /// list, the repository's, which both askers read: a program and why a
    /// line, comments and blank lines aside; a line that is not is refused
    /// by its number. Technique: equivalence partitioning, and the
    /// repository's own list. Oracle: decision 0068's one program that
    /// cannot be asked, `atomos-init`.
    #[test]
    fn the_programs_not_asked_are_read_from_the_one_list() {
        let list = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/unasked-versions.tsv");
        assert!(list.ends_with(UNASKED));
        let read =
            unasked(&std::fs::read_to_string(list).expect("the repository's list")).expect("read");
        assert_eq!(
            read.iter()
                .map(|(program, _)| program.as_str())
                .collect::<Vec<_>>(),
            ["atomos-init"]
        );
        assert_eq!(
            unasked("# a comment\n\nx\tits why\n").expect("read"),
            [("x".to_owned(), "its why".to_owned())]
        );
        for (text, line) in [
            ("x\n", 1),
            ("# c\nx\t\n", 2),
            ("\tits why\n", 1),
            ("x\ta\tb\n", 1),
        ] {
            assert!(
                matches!(unasked(text), Err(Error::Misread(refused)) if refused.line == line),
                "{text:?}"
            );
        }
    }

    /// `text` written at `path` beneath `root`, its directories made.
    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// What cargo resolves for the reach's workspace, the release root
    /// building `release` alone.
    fn resolved(release: &[&str]) -> String {
        let rows = |names: &[&str]| -> Vec<(String, String)> {
            names
                .iter()
                .map(|name| (format!("{name} 0.1.0"), "-".to_owned()))
                .collect()
        };
        let mut roots = vec![("workspace".to_owned(), rows(&["b"]))];
        if !release.is_empty() {
            roots.insert(0, ("release".to_owned(), rows(release)));
        }
        atomos_cargo::resolved::Resolved { inputs: 0, roots }
            .written()
            .expect("written")
    }

    /// The reach's workspace at `root`: members `a` and `b`, each a
    /// program, their lock, and what cargo resolves, the release root
    /// building `a` alone.
    fn reach_workspace(root: &Path) {
        write(
            root,
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"3\"\n",
        );
        for name in ["a", "b"] {
            write(
                root,
                &format!("crates/{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            );
            write(
                root,
                &format!("crates/{name}/src/main.rs"),
                "fn main() {}\n",
            );
        }
        write(
            root,
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"b\"\nversion = \"0.1.0\"\n",
        );
        write(root, atomos_cargo::resolved::PATH, &resolved(&["a"]));
    }

    /// Git asked in `root`, as the test, which must agree: what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = Program::new("git")
            .args(["-c", "user.name=the test", "-c", "user.email="])
            .args(["-c", "commit.gpgsign=false"])
            .args(arguments)
            .current_dir(root)
            .output(WITNESS_WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    }

    /// The tree at `root` made a repository of one commit: its hash.
    fn committed(root: &Path) -> String {
        git(root, &["init", "--quiet", "--initial-branch=main"]);
        git(root, &["add", "--all"]);
        git(
            root,
            &["commit", "--quiet", "--no-verify", "-m", "chore: the tree"],
        );
        git(root, &["rev-parse", "HEAD"])
    }

    /// Requirement: outside the release tier the release programs are
    /// built twice only where the change reaches what the release set is
    /// built from: a crate the release's build root of what cargo resolves
    /// builds, or a file every program is built from; a crate no program of
    /// the set links, and a file of none, do not reach it; where the
    /// workspace or what cargo resolves cannot be read, nothing is said
    /// reached, and why is said. Technique: equivalence partitioning over
    /// the touched paths, and over each file read: absent, malformed, of no
    /// release root. Oracle: the workspace's members and the release root,
    /// written by the test.
    #[test]
    fn the_change_reaches_the_release_set_through_its_crates_and_files() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path();
        reach_workspace(root);
        let touched = |paths: &[&str]| -> BTreeSet<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        };
        let reached = |paths: &[&str]| reaching(root, &touched(paths)).expect("read");
        assert_eq!(reached(&["crates/a/src/main.rs"]), ["crates/a/src/main.rs"]);
        assert_eq!(
            reached(&["crates/b/src/lib.rs", "docs/x.md"]),
            Vec::<String>::new()
        );
        assert_eq!(reached(&["crates/ab/src/lib.rs"]), Vec::<String>::new());
        for file in BUILT_FROM {
            assert_eq!(reached(&[file, "docs/x.md"]), [file], "{file}");
        }
        let why = |expected: &str| {
            let refused = reaching(root, &touched(&["crates/a/src/main.rs"]));
            assert!(
                matches!(&refused, Err(Error::Unreachable { why }) if why.contains(expected)),
                "{expected}: {refused:?}"
            );
        };
        // What cargo resolves: of no release root, malformed, absent.
        write(root, atomos_cargo::resolved::PATH, &resolved(&[]));
        why("has no release root");
        write(
            root,
            atomos_cargo::resolved::PATH,
            "no row of either form\n",
        );
        why(atomos_cargo::resolved::PATH);
        std::fs::remove_file(root.join(atomos_cargo::resolved::PATH)).expect("taken away");
        why(atomos_cargo::resolved::PATH);
        write(root, atomos_cargo::resolved::PATH, &resolved(&["a"]));
        // A member's manifest that is not one, and a member that has none.
        write(root, "crates/b/Cargo.toml", "[package]\nname = 1\n");
        why("crates/b/Cargo.toml");
        write(
            root,
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\", \"crates/c\"]\nresolver = \"3\"\n",
        );
        why("crates/c");
    }

    /// Requirement: the job, outside the release tier, passes saying so
    /// where nothing the release set is built from changed since the run's
    /// base, and builds where nothing is before the change; it fails,
    /// saying why, where the change or its base cannot be read, where the first build's
    /// directory cannot be asked of cargo, and where the list of the
    /// programs not asked is not there. Technique: decision table over the
    /// tier and the base. Oracle: the job's line and outcome; the errors'
    /// own words.
    #[test]
    fn the_job_builds_twice_where_the_change_reaches_the_set_and_says_why_not() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        reach_workspace(&root);
        let head = committed(&root);
        let ran = |root: &Path, tier: Tier, base: Option<&str>| {
            let path = scratch.path().join("log");
            let log = File::create(&path).expect("the job's log");
            let within = Within {
                tier,
                strict: false,
                run: scratch.path().join("run"),
                history: scratch.path().join("history"),
                driver: scratch.path().join("driver"),
                base: base.map(str::to_owned),
                handed: crate::base::Handed::default(),
                cores: None,
                record: None,
                built_only: false,
            };
            let outcome = run(root, log, &within);
            (outcome, std::fs::read_to_string(path).expect("the log"))
        };
        let (outcome, log) = ran(&root, Tier::Feature, Some(&head));
        assert_eq!(outcome, Outcome::Passed, "{log}");
        assert!(
            log.contains("nothing the release set is built from changed since the run's base"),
            "{log}"
        );
        assert!(log.contains("in the feature tier"), "{log}");
        let failed = |(outcome, log): (Outcome, String), expected: &str| {
            assert!(
                matches!(&outcome, Outcome::Failed(why) if why.contains(expected)),
                "{expected}: {outcome:?}, {log}"
            );
            assert!(log.starts_with("  FAIL  "), "{log}");
        };
        // A base that names no commit is none: the change cannot be read.
        failed(
            ran(&root, Tier::Feature, Some("no-such-base")),
            "what the change since the run's base reaches of the release set could not be said",
        );
        // Nothing before the change, a repository with no commit yet:
        // every path reaches, and the job goes on, to stop at the list it
        // reads first.
        let unborn = scratch.path().join("unborn");
        reach_workspace(&unborn);
        git(&unborn, &["init", "--quiet", "--initial-branch=main"]);
        failed(ran(&unborn, Tier::Feature, None), UNASKED);
        failed(ran(&root, Tier::Release, None), UNASKED);
        // The list there, the job goes on to the first build, which stops
        // at a checkout with no release set to build.
        write(&root, UNASKED, "# kind: data\n# columns:\tprogram\twhy\n");
        failed(ran(&root, Tier::Release, None), "the first build");
        // No checkout at all: neither Git nor cargo can be asked.
        let nowhere = scratch.path().join("nowhere");
        failed(
            ran(&nowhere, Tier::Feature, None),
            "what the change since the run's base reaches of the release set could not be said",
        );
        failed(ran(&nowhere, Tier::Release, None), "the first build");
    }

    /// Requirement: the second checkout is made by the repository's own
    /// witness, `ci/revision.py`, of the revision the first is, and a
    /// checkout it cannot witness is refused with what it said. Technique:
    /// equivalence partitioning -- a repository of one commit that holds
    /// the script, a directory that holds none. Oracle: the second
    /// checkout's files; the script's refusal.
    #[test]
    fn the_second_checkout_is_the_repository_s_own_witness() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        std::fs::create_dir_all(root.join("ci")).expect("ci/");
        std::fs::copy(
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/revision.py"),
            root.join("ci/revision.py"),
        )
        .expect("the witness");
        write(&root, "README.md", "a checkout\n");
        committed(&root);
        let second = scratch.path().join("second");
        witnessed(&root, &second).expect("witnessed");
        assert_eq!(
            std::fs::read_to_string(second.join("README.md")).expect("carried"),
            "a checkout\n"
        );
        let bare = scratch.path().join("bare");
        std::fs::create_dir_all(&bare).expect("made");
        let refused = witnessed(&bare, &scratch.path().join("third"));
        assert!(
            matches!(&refused, Err(Error::Unwitnessed { said }) if !said.is_empty()),
            "{refused:?}"
        );
    }
}
