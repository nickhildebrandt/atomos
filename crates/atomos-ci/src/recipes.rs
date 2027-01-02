// SPDX-License-Identifier: Apache-2.0

//! The recipes the acceptance tests' images need, built before the first
//! test starts, into the store every test shares -- and held there at the
//! stage's end.
//!
//! A recipe is what a step builds from source in the build facility
//! (decision 0056) -- the firmware releases' manifest, OpenZFS for the
//! image's kernel, the XDP ingress program -- kept under a key of its
//! inputs alone. The acceptance tests
//! share one store of them, `acceptance-recipes` in the target's `tmp/`
//! (`shared_with_every_test`): built by whichever test asked first, one of
//! them took minutes more than the others, and which one changed from run
//! to run (line I, 2026-12-23). So the effect stage builds them first, as a
//! job of its own with its own name, time and level:
//!
//! - **`__recipes warm`** runs `atomos build <project> --recipes-only` on
//!   every example project, side by side, each in a cache laid as each test
//!   lays its own -- its recipes and downloads the shared ones -- so that
//!   what a test's build asks for is there. Which projects build from
//!   source is their plans', not a list's: a project none of whose steps
//!   does says so and costs its plan. What it judges is what each recipe
//!   was -- `atomos` says it, kept or built, with the start of its key --
//!   and its time is written down in its history under `recipes` and
//!   shown, never judged: a run that builds a recipe and one that finds
//!   them all kept take two times by construction, and a level of them
//!   would fail the one it is there to remove. The store's entries are
//!   written down beside it, and so are the shared blob store's: the files
//!   a recipe keeps by their hashes besides its result -- the firmware
//!   releases' every file the kernel's step admits, which each test's build
//!   takes its own of (the coordinator's ruling of 2026-12-27, point 6).
//!   An example a test builds on a lock list of
//!   its own -- a state of Debian's archive held, which the example, with
//!   none, never resolves (`reproduced`, REQ-BUILD-710) -- is built once
//!   more on that list: the lists are the tests' own files, found in
//!   `HELD_STATES` in a folder named for the example each is held for,
//!   never named in a list here. A lock list whose folder names no
//!   example fails the job, named. What the held list's build asks for
//!   and the store has already is kept, never built again.
//! - **`__recipes held`**, at the stage's end, holds the store to what was
//!   written down: an entry more is a recipe something kept there that was
//!   not this job; and every file the job left in the blob store to its
//!   size, where the tests' own downloads may add more: one gone is a file
//!   a recipe's result names that a test's build would have to unpack
//!   again, which a store that is served only refuses.
//!
//! The job alone keeps: each test's cache holds the flag that its recipes
//! are served only (`atomos_engine::store::RECIPES_SERVED_ONLY`, laid by
//! the acceptance tests' `shared_with_every_test`), so that a recipe the
//! warming missed -- a configuration whose recipe no example's reaches --
//! fails the test that asked at once, by its key, and is never built there.
//! The caches this job builds in hold no such flag.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::recipes::RECIPES_HELD;

use crate::history::{self, Row};
use crate::process::Program;
use crate::task::{self, Misread};

/// What a project's recipes may take at most: OpenZFS compiled on a busy
/// build machine, with the steps before it, is minutes.
const WITHIN: Duration = Duration::from_mins(40);

/// The name the job's runs are kept under in its history.
const NAME: &str = "recipes";

/// The file a project is known by in its directory.
const PROJECT: &str = "atomos.project.yaml";

/// The store of recipes every test shares, in the target's `tmp/`.
const SHARED: &str = "acceptance-recipes";

/// The downloads every test shares, in the target's `tmp/`.
const DOWNLOADS: &str = "acceptance-downloads";

/// The cache the job builds in, in the target's `tmp/`: its own steps, the
/// shared recipes and downloads.
const WARMING: &str = "acceptance-warming";

/// The store's entries as the job left them, in the target's `tmp/`.
const WRITTEN: &str = "acceptance-recipes.held";

/// Where the acceptance tests keep the lock lists they build an example on,
/// beside the examples' folder in the repository: a folder each, named for
/// the example it is held for, holding the list as the test lays it in its
/// copy of the example.
const HELD_STATES: &str = "crates/atomos-cli/tests/fixtures/held-state";

/// The file a project's lock list is in.
const LOCK: &str = "atomos.project.lock";

/// The copies of the examples on their held lock lists, in the target's
/// `tmp/`: a folder each, laid again at each run.
const HELD_COPIES: &str = "acceptance-held";

/// The blob store's entries as the job left them, in the target's `tmp/`.
const BLOBS_WRITTEN: &str = "acceptance-blobs.held";

/// The blob store of the downloads every test shares, below [`DOWNLOADS`].
const BLOBS: &str = "blobs";

atomos_error::error! {
    /// What the job could not do.
    #[derive(Debug)]
    pub enum Error {
        /// A file or folder could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file or folder could not be made or written.
        #[error("{} could not be made or written", path.display())]
        Unmade {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// `atomos` could not be run.
        #[error("{program} could not be run")]
        Unrun {
            /// The command, as a person would type it.
            program: String,
            /// Why.
            #[source]
            source: atomos_syscall_process::supervision::Error,
        },
        /// A project's recipes were not built.
        #[error("the recipes of {} could not be built: {program} ended with {status}", project.display())]
        Unbuilt {
            /// The project.
            project: PathBuf,
            /// The command, as a person would type it.
            program: String,
            /// What it ended with.
            status: i32,
        },
        /// A held lock list's folder names no example project.
        #[error(
            "{} names no example project: a held lock list's folder is named for the example it is \
             held for",
            path.display()
        )]
        Unexampled {
            /// The folder.
            path: PathBuf,
        },
        /// A project's build ended in a panic of the thread that ran it.
        #[error("a project's build ended in a panic")]
        Panicked,
        /// The run's time could not be written down.
        #[error("the time of the run could not be written down")]
        Unkept(#[source] history::Error),
        /// An entry of the store is no line of the entries written down.
        #[error("the store's entry {key:?} could not be written down")]
        Unlisted {
            /// The entry's key.
            key: String,
            /// Its column no line may hold.
            #[source]
            source: atomos_tsv::Unwritable,
        },
        /// The stores are not as the job left them.
        #[error(
            "the stores of recipes and blobs are not as the recipes job left them -- a recipe the \
             tests needed and no example project's build reached, or a file a recipe kept that \
             went:\n{}", .0.join("\n")
        )]
        Changed(Vec<String>),
    }
}

/// A command of `__recipes`, as the tree read it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    /// `warm ATOMOS EXAMPLES SHARED HISTORY TIER`.
    Warm {
        /// The atomos program.
        atomos: PathBuf,
        /// The example projects' directory.
        examples: PathBuf,
        /// The target's `tmp/`.
        shared: PathBuf,
        /// The history.
        history: PathBuf,
        /// The tier.
        tier: String,
    },
    /// `held SHARED`.
    Held(PathBuf),
}

/// The command `invocation` names, read.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
fn asked(invocation: &Invocation) -> Result<Task, Misread> {
    Ok(
        if std::ptr::eq(invocation.command(), &raw const RECIPES_HELD) {
            Task::Held(task::operand(invocation, 0)?)
        } else {
            Task::Warm {
                atomos: task::operand(invocation, 0)?,
                examples: task::operand(invocation, 1)?,
                shared: task::operand(invocation, 2)?,
                history: task::operand(invocation, 3)?,
                tier: task::operand(invocation, 4)?,
            }
        },
    )
}

/// `cargo xtask __recipes warm|held`, as `invocation` asks, saying what it
/// does through `output`: what the process exits with.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let done = match asked(invocation)? {
        Task::Warm {
            atomos,
            examples,
            shared,
            history,
            tier,
        } => warm(&atomos, &examples, &shared, (&history, &tier), output),
        Task::Held(shared) => held(&shared, output),
    };
    Ok(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

/// Every example project's recipes built into the store the tests share in
/// `shared` by `atomos`, its time written down in `history` under `tier`,
/// and the store's entries written down.
///
/// # Errors
///
/// A project whose recipes failed, or a cache, history or
/// list that could not be read or written: what it was.
fn warm(
    atomos: &Path,
    examples: &Path,
    shared: &Path,
    (history, tier): (&Path, &str),
    output: &Output,
) -> Result<(), Error> {
    let projects = projects(examples)?;
    let held = held_states(examples, &projects)?;
    // Absolute, as each link of the cache names what it links to.
    let shared = &std::path::absolute(shared).map_err(|error| unread(shared, error))?;
    let started = Instant::now();
    // Side by side, each in a cache of its own as each test builds in its
    // own: a recipe two of them ask for at once is built by one while the
    // other waits for its key.
    let ran: Vec<(String, Result<(), Error>)> = std::thread::scope(|scope| {
        let running: Vec<_> = (projects.iter())
            .map(|project| scope.spawn(|| built(atomos, project, shared, timeline(project))))
            .chain((held.iter()).map(|state| scope.spawn(|| built_on_held(atomos, state, shared))))
            .collect();
        let ended = running.into_iter().map(std::thread::ScopedJoinHandle::join);
        ended.map(|ended| ended.unwrap_or_else(panicked)).collect()
    });
    for (said, _) in &ran {
        said.lines().for_each(|line| output.note(line));
    }
    ran.into_iter().try_for_each(|(_, done)| done)?;
    let seconds = started.elapsed().as_secs_f64();
    let entries = entries(&shared.join(SHARED))?;
    let written = shared.join(WRITTEN);
    std::fs::write(&written, listed(&entries)?).map_err(|error| unmade(&written, error))?;
    let blobs = self::entries(&shared.join(DOWNLOADS).join(BLOBS))?;
    let written = shared.join(BLOBS_WRITTEN);
    std::fs::write(&written, listed(&blobs)?).map_err(|error| unmade(&written, error))?;
    kept(history, NAME, tier, seconds).map_err(Error::Unkept)?;
    output.note(&format!(
        "recipes: {} projects and {} on a held lock list in {seconds:.1} s, {} entries in the \
         store and {} in the blob store; the time written down, never judged: a run that builds \
         a recipe and one that finds them all kept take two times by construction, and what each \
         recipe was is said above",
        projects.len(),
        held.len(),
        entries.len(),
        blobs.len(),
    ));
    Ok(())
}

/// What could not be made or written at `path`, and why.
fn unmade(path: &Path, source: std::io::Error) -> Error {
    Error::Unmade {
        path: path.to_owned(),
        source,
    }
}

/// What could not be read at `path`, and why.
fn unread(path: &Path, source: std::io::Error) -> Error {
    Error::Unread {
        path: path.to_owned(),
        source,
    }
}

/// The example projects in `examples`, in order: each directory with a
/// project file.
fn projects(examples: &Path) -> Result<Vec<PathBuf>, Error> {
    let read = std::fs::read_dir(examples).map_err(|error| unread(examples, error))?;
    let mut projects: Vec<PathBuf> = read
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.join(PROJECT).is_file())
        .collect();
    projects.sort();
    Ok(projects)
}

/// The held lock lists beside `examples` ([`HELD_STATES`]), each with the
/// example of `projects` its folder is named for, in order: none where
/// there is no such folder. A folder without a lock list holds none.
///
/// # Errors
///
/// [`Error::Unexampled`]: a lock list whose folder names no example; or
/// the folder could not be read.
fn held_states(examples: &Path, projects: &[PathBuf]) -> Result<Vec<(PathBuf, PathBuf)>, Error> {
    let folder = examples.parent().unwrap_or(examples).join(HELD_STATES);
    let read = match std::fs::read_dir(&folder) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(unread(&folder, error)),
    };
    let mut held = Vec::new();
    for entry in read {
        let path = entry.map_err(|error| unread(&folder, error))?.path();
        let lock = path.join(LOCK);
        if !lock.is_file() {
            continue;
        }
        let example = (projects.iter())
            .find(|project| project.file_name() == path.file_name())
            .ok_or_else(|| Error::Unexampled { path: path.clone() })?;
        held.push((example.clone(), lock));
    }
    held.sort();
    Ok(held)
}

/// The example `example`, copied anew into `shared` with the lock list
/// `lock`, its recipes built by `atomos` in a cache of their own
/// ([`built`]): what it said, with how long it took, and whether it did.
fn built_on_held(
    atomos: &Path,
    (example, lock): &(PathBuf, PathBuf),
    shared: &Path,
) -> (String, Result<(), Error>) {
    let name = example.file_name().unwrap_or(example.as_os_str());
    let copy = shared
        .join(HELD_COPIES)
        .join(format!("{}-held", name.to_string_lossy()));
    if let Err(error) = copied(example, &copy).and_then(|()| std::fs::copy(lock, copy.join(LOCK))) {
        return (String::new(), Err(unmade(&copy, error)));
    }
    let started = Instant::now();
    let (said, done) = built(atomos, &copy, shared, timeline(&copy));
    let took = format!(
        "recipes: {} on the held lock list {} in {:.1} s\n",
        example.display(),
        lock.display(),
        started.elapsed().as_secs_f64()
    );
    (said + &took, done)
}

/// The files of `from`, and of every folder in it, copied to `to`, laid
/// anew: what was there before is gone.
fn copied(from: &Path, to: &Path) -> Result<(), std::io::Error> {
    if let Err(error) = std::fs::remove_dir_all(to)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error);
    }
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let there = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copied(&entry.path(), &there)?;
        } else {
            std::fs::copy(entry.path(), there)?;
        }
    }
    Ok(())
}

/// What a thread that panicked leaves: no output, and its failure.
fn panicked(_: Box<dyn std::any::Any + Send>) -> (String, Result<(), Error>) {
    (String::new(), Err(Error::Panicked))
}

/// The cache the job builds `project`'s recipes in, in `shared`, laid as
/// each test lays its own (`shared_with_every_test`): its recipes and
/// downloads linked to the shared ones, its steps and its sandbox its own.
fn laid(shared: &Path, project: &Path) -> Result<PathBuf, std::io::Error> {
    let name = project.file_name().unwrap_or(project.as_os_str());
    let cache = shared.join(WARMING).join(name);
    std::fs::create_dir_all(&cache)?;
    let downloads = shared.join(DOWNLOADS);
    for (kept, there) in [
        ("blobs", downloads.join("blobs")),
        ("packages", downloads.join("packages")),
        ("recipes", shared.join(SHARED)),
    ] {
        std::fs::create_dir_all(&there)?;
        if std::fs::symlink_metadata(cache.join(kept)).is_err() {
            std::os::unix::fs::symlink(&there, cache.join(kept))?;
        }
    }
    Ok(cache)
}

/// Where the build of `project`'s recipes writes its timeline, where the
/// effect stage names a directory for them ([`crate::timelines`]):
/// `recipes.<project>.json`, its steps summed by phase with the tests'
/// once the stage ends.
fn timeline(project: &Path) -> Option<PathBuf> {
    let name = project.file_name().unwrap_or(project.as_os_str());
    crate::timelines::file(&format!("{NAME}.{}", name.to_string_lossy()))
}

/// `project`'s recipes built by `atomos` in a cache of its own in `shared`
/// ([`laid`]), its timeline written to `timeline` where there is one: what
/// it said, and whether it did.
fn built(
    atomos: &Path,
    project: &Path,
    shared: &Path,
    timeline: Option<PathBuf>,
) -> (String, Result<(), Error>) {
    let cache = match laid(shared, project) {
        Ok(cache) => cache,
        Err(error) => return (String::new(), Err(unmade(&shared.join(WARMING), error))),
    };
    let program = Program::new(atomos)
        .arg("build")
        .arg(project)
        .args(["--recipes-only", "--cache"])
        .arg(&cache);
    let program = match timeline {
        Some(timeline) => program.env("ATOMOS_TIMINGS", timeline),
        None => program,
    };
    let said = match program.output(WITHIN) {
        Ok(said) => said,
        Err(source) => {
            let program = program.said();
            return (String::new(), Err(Error::Unrun { program, source }));
        }
    };
    let text = [said.output, said.errors].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    if !said.exit.success() {
        let why = Error::Unbuilt {
            project: project.to_owned(),
            program: program.said(),
            status: said.exit.status(),
        };
        return (text, Err(why));
    }
    (text, Ok(()))
}

/// The run of `seconds` of the job `name` written down in `history` under
/// `tier`, as every run of the stages is: a job of the driver's own that a
/// stage runs before its tests, its time shown and never judged -- this
/// one's, and the pinned corpora's lay ([`crate::corpora`]).
///
/// # Errors
///
/// The history could not be written.
pub(crate) fn kept(
    history: &Path,
    name: &str,
    tier: &str,
    seconds: f64,
) -> Result<(), history::Error> {
    let row = Row {
        when: history::when(std::time::SystemTime::now()),
        tier: tier.to_owned(),
        tree: crate::inputs::handed(std::env::var(crate::inputs::TREE).ok()),
        seconds,
        result: "ok".to_owned(),
        name: name.to_owned(),
        // Counted with the job that built them, the processor's time of
        // the stage that asked: a row of the clock's alone.
        processor: None,
        work: None,
        load: None,
    };
    history::append(history, &row)
}

/// The store in `shared` held to the entries [`warm`] wrote down: one more,
/// or one fewer, is named and fails; and the blob store to its: one fewer,
/// or of another size, is named and fails.
///
/// # Errors
///
/// What differs, or a store or list that could not be read.
fn held(shared: &Path, output: &Output) -> Result<(), Error> {
    let written = shared.join(WRITTEN);
    let before = std::fs::read_to_string(&written).map_err(|error| unread(&written, error))?;
    let after = entries(&shared.join(SHARED))?;
    let blobs_written = shared.join(BLOBS_WRITTEN);
    let blobs_before =
        std::fs::read_to_string(&blobs_written).map_err(|error| unread(&blobs_written, error))?;
    let blobs_after = entries(&shared.join(DOWNLOADS).join(BLOBS))?;
    let mut differences = differences(&read(&before), &after);
    differences.extend(lost(&read(&blobs_before), &blobs_after));
    if differences.is_empty() {
        output.note(&format!(
            "recipes: the store holds the {} entries the recipes job left, and no test built \
             one; the blob store every one of the {} it left",
            after.len(),
            read(&blobs_before).len()
        ));
        return Ok(());
    }
    Err(Error::Changed(differences))
}

/// The entries of the store at `store`, each by its key -- its directory
/// and its file -- with its size: none where there is no store.
fn entries(store: &Path) -> Result<BTreeMap<String, u64>, Error> {
    let unread = |error: std::io::Error| unread(store, error);
    let mut entries = BTreeMap::new();
    let Ok(heads) = std::fs::read_dir(store) else {
        return Ok(entries);
    };
    for head in heads {
        let head = head.map_err(unread)?;
        let name = head.file_name().to_string_lossy().into_owned();
        if name.len() != 2 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        for entry in std::fs::read_dir(head.path()).map_err(unread)? {
            let entry = entry.map_err(unread)?;
            let size = entry.metadata().map_err(unread)?.len();
            let rest = entry.file_name().to_string_lossy().into_owned();
            entries.insert(format!("{name}{rest}"), size);
        }
    }
    Ok(entries)
}

/// The columns of a line of the entries written down: an entry's key and
/// its size in bytes.
const ENTRIES_FORM: atomos_tsv::Form<2> = atomos_tsv::Form::new(["entry", "bytes"]);

/// `entries` written down, a line each: its key, a tab, its size.
///
/// # Errors
///
/// [`Error::Unlisted`]: a key no row may hold.
fn listed(entries: &BTreeMap<String, u64>) -> Result<String, Error> {
    let mut written = String::new();
    for (key, size) in entries {
        let line = ENTRIES_FORM
            .write([key, &size.to_string()])
            .map_err(|source| Error::Unlisted {
                key: key.clone(),
                source,
            })?;
        let _ = writeln!(written, "{line}");
    }
    Ok(written)
}

/// Entries written down by [`listed`], read again: a line that is not one
/// is none.
fn read(text: &str) -> BTreeMap<String, u64> {
    ENTRIES_FORM
        .rows(text)
        .filter_map(Result::ok)
        .filter_map(|row| {
            let [key, size] = row.values;
            Some((key.to_owned(), size.parse().ok()?))
        })
        .collect()
}

/// How `after` differs from `before`, a line each: an entry more, one fewer,
/// or one of another size.
fn differences(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> Vec<String> {
    let mut said = Vec::new();
    for (key, size) in after {
        match before.get(key) {
            None => said.push(format!("  {key}: built by a test, {size} bytes")),
            Some(was) if was != size => {
                said.push(format!(
                    "  {key}: {was} bytes, now {size}: kept again by a test"
                ));
            }
            Some(_) => {}
        }
    }
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        said.push(format!("  {key}: gone while the tests ran"));
    }
    said
}

/// The entries of `before` that `after` lacks, or holds of another size, a
/// line each: a file a recipe kept, gone or changed. One `after` holds
/// beside them is a test's own download, and none of the job's.
fn lost(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> Vec<String> {
    before
        .iter()
        .filter_map(|(key, size)| match after.get(key) {
            None => Some(format!(
                "  blob {key}: kept by the recipes job, gone while the tests ran"
            )),
            Some(now) if now != size => Some(format!(
                "  blob {key}: {size} bytes, now {now}: changed while the tests ran"
            )),
            Some(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_arguments::{Asked, Environment, Refusal};
    use atomos_output::Output;

    use super::{
        Error, HELD_STATES, LOCK, Task, asked, built, differences, entries, held, held_states,
        laid, listed, lost, panicked, projects, read, unmade, unread, warm,
    };
    use crate::task::grammar::PROGRAM;

    /// `__recipes` asked as the effect stage asks it, through the driver's
    /// one entry, its display kept: what it exits with.
    fn task(words: &[&str]) -> ExitCode {
        let words = ["xtask", "__recipes"].iter().chain(words);
        crate::task::dispatch(words.map(Into::into).collect(), &Output::kept(false).0)
    }

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: the command this module's handler reads of them, or the
    /// refusal.
    fn read_words(words: &[&str]) -> Result<Task, Refusal> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => {
                Ok(asked(&invocation)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
            }
            Ok(other) => panic!("{words:?} asked {other:?}"),
            Err(error) => {
                assert_eq!(error.status, PROGRAM.usage, "{words:?}");
                Err(error.refusal)
            }
        }
    }

    /// Verifies: CLI-006, CLI-001. Technique: syntax, partition of each
    /// command's operands -- all, one too few, one too many, a path that is
    /// none -- and the former spelling. Oracle: specification (the tree:
    /// `__recipes warm ATOMOS EXAMPLES SHARED HISTORY TIER`, `__recipes
    /// held SHARED`).
    #[test]
    fn each_command_reads_its_operands_by_the_tree() {
        assert_eq!(
            read_words(&["__recipes", "warm", "a", "e", "s", "h", "feature"]),
            Ok(Task::Warm {
                atomos: PathBuf::from("a"),
                examples: PathBuf::from("e"),
                shared: PathBuf::from("s"),
                history: PathBuf::from("h"),
                tier: "feature".to_owned(),
            })
        );
        assert_eq!(
            read_words(&["__recipes", "held", "s"]),
            Ok(Task::Held(PathBuf::from("s")))
        );
        assert_eq!(
            read_words(&["__recipes", "warm", "a", "e", "s", "h"]),
            Err(Refusal::MissingOperand("TIER"))
        );
        assert_eq!(
            read_words(&["__recipes", "held", "s", "t"]),
            Err(Refusal::ExtraOperand(OsString::from("t")))
        );
        assert!(matches!(
            read_words(&["__recipes", "held", ""]),
            Err(Refusal::InvalidArgument { .. })
        ));
        assert!(matches!(
            read_words(&["recipes", "held", "s"]),
            Err(Refusal::UnknownCommand { .. })
        ));
    }

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-ci-recipes-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_project_is_a_directory_with_its_file_and_they_come_in_order() {
        let directory = scratch();
        for (name, project) in [("studio", true), ("lobby", true), ("notes", false)] {
            std::fs::create_dir(directory.path().join(name)).expect("made");
            if project {
                std::fs::write(directory.path().join(name).join("atomos.project.yaml"), "")
                    .expect("written");
            }
        }
        std::fs::write(directory.path().join("README.md"), "").expect("written");
        assert_eq!(
            projects(directory.path()).expect("listed"),
            [
                directory.path().join("lobby"),
                directory.path().join("studio")
            ]
        );
        let none = atomos_error::said(
            &projects(&directory.path().join("absent")).expect_err("no directory"),
        );
        assert!(
            none.ends_with("absent could not be read: No such file or directory (os error 2)"),
            "{none}"
        );
    }

    #[test]
    fn the_cache_is_laid_with_the_shared_recipes_and_downloads_once() {
        let shared = scratch();
        let cache = laid(shared.path(), Path::new("examples/office")).expect("laid");
        assert_eq!(cache, shared.path().join("acceptance-warming/office"));
        let target = |kept: &str| std::fs::read_link(cache.join(kept)).expect("a link");
        assert_eq!(target("recipes"), shared.path().join("acceptance-recipes"));
        assert_eq!(
            target("blobs"),
            shared.path().join("acceptance-downloads/blobs")
        );
        assert_eq!(
            target("packages"),
            shared.path().join("acceptance-downloads/packages")
        );
        let again = laid(shared.path(), Path::new("examples/office"));
        assert_eq!(again.expect("laid again"), cache);
    }

    #[test]
    fn the_store_s_entries_are_read_written_down_and_held_to_each_other() {
        let shared = scratch();
        let store = shared.path().join("acceptance-recipes");
        assert!(entries(&store).expect("none").is_empty(), "no store, none");
        for (head, rest, bytes) in [("ab", "cdef", 3), ("12", "3456", 5)] {
            std::fs::create_dir_all(store.join(head)).expect("made");
            std::fs::write(store.join(head).join(rest), vec![0; bytes]).expect("written");
        }
        std::fs::create_dir_all(store.join("staging")).expect("made");
        std::fs::write(store.join("staging/.making-abcd.lock"), "").expect("written");
        let found = entries(&store).expect("read");
        assert_eq!(
            found,
            BTreeMap::from([("123456".to_owned(), 5), ("abcdef".to_owned(), 3)])
        );
        let written = listed(&found).expect("written down");
        assert_eq!(written, "123456\t5\nabcdef\t3\n");
        assert_eq!(read(&format!("{written}not a line\nab\tno size\n")), found);
        // A key no line may hold -- a tab in a file's name -- is refused,
        // never written down to be read as another entry.
        let tabbed = BTreeMap::from([("ab\tcd".to_owned(), 1)]);
        assert!(matches!(
            listed(&tabbed),
            Err(Error::Unlisted {
                source: atomos_tsv::Unwritable::Separator("entry"),
                ..
            })
        ));
        assert_eq!(differences(&found, &found), Vec::<String>::new());
        let mut after = found.clone();
        after.insert("ff00".to_owned(), 9);
        after.insert("abcdef".to_owned(), 4);
        after.remove("123456");
        assert_eq!(
            differences(&found, &after),
            [
                "  abcdef: 3 bytes, now 4: kept again by a test",
                "  ff00: built by a test, 9 bytes",
                "  123456: gone while the tests ran",
            ]
        );
    }

    #[test]
    fn a_project_s_build_writes_its_timeline_where_the_stage_names_one() {
        // Technique: equivalence partition -- a timeline named, none.
        // Oracle: docs/cli.md "Its timeline": `ATOMOS_TIMINGS` names the
        // file the command writes its timeline to.
        let at = scratch();
        let atomos = at.path().join("atomos");
        atomos_testkit::executable::write(
            &atomos,
            "#!/bin/sh\nprintf '%s' \"${ATOMOS_TIMINGS:-none}\" > \"$0.timed\"\n",
            0o755,
        );
        let project = at.path().join("office");
        let timeline = at.path().join("recipes.office.json");
        let (_, done) = built(&atomos, &project, at.path(), Some(timeline.clone()));
        assert!(done.is_ok(), "{done:?}");
        assert_eq!(
            std::fs::read_to_string(at.path().join("atomos.timed")).expect("told"),
            timeline.display().to_string()
        );
        let (_, done) = built(&atomos, &project, at.path(), None);
        assert!(done.is_ok(), "{done:?}");
        assert_eq!(
            std::fs::read_to_string(at.path().join("atomos.timed")).expect("told"),
            "none"
        );
    }

    /// Two example projects in `at`, and the job's output.
    fn examples_in(at: &Path) -> (std::path::PathBuf, Output) {
        let examples = at.join("examples");
        for name in ["office", "lobby"] {
            std::fs::create_dir_all(examples.join(name)).expect("made");
            std::fs::write(examples.join(name).join("atomos.project.yaml"), "").expect("written");
        }
        (examples, Output::kept(false).0)
    }

    /// [`warm`] of `examples` by `atomos` into `shared`, kept in `history`.
    fn warmed(
        (atomos, examples): (&str, &Path),
        (shared, history): (&Path, &Path),
        output: &Output,
    ) -> Result<(), Error> {
        warm(
            Path::new(atomos),
            examples,
            shared,
            (history, "feature"),
            output,
        )
    }

    #[test]
    fn every_project_s_recipes_are_built_its_time_kept_and_the_store_held_to_what_it_left() {
        let at = scratch();
        let (examples, output) = examples_in(at.path());
        let shared = at.path().join("tmp");
        let history = at.path().join("times/recipes.tsv");
        // `true` for atomos: each project's recipes built, nothing said.
        warmed(("true", &examples), (&shared, &history), &output).expect("warmed");
        let rows = crate::history::read_file(&history).expect("kept").kept;
        let [row] = rows.as_slice() else {
            panic!("one run kept: {rows:?}");
        };
        assert_eq!(
            (row.tier.as_str(), row.result.as_str(), row.name.as_str()),
            ("feature", "ok", "recipes")
        );
        assert_eq!(
            std::fs::read_to_string(shared.join("acceptance-recipes.held")).expect("written"),
            "",
            "an empty store, written down"
        );
        held(&shared, &output).expect("as it was left");
        let named = shared.display().to_string();
        assert_eq!(task(&["held", &named]), ExitCode::SUCCESS);
        // And as the effect stage asks for both, through the driver's task.
        let (examples, history_named) = (examples.display().to_string(), history.display());
        let history_named = history_named.to_string();
        let warming = ["warm", "true", &examples, &named, &history_named, "feature"];
        assert_eq!(task(&warming), ExitCode::SUCCESS);
        assert_eq!(task(&["held", &named]), ExitCode::SUCCESS);
        let rows = crate::history::read_file(&history).expect("kept").kept;
        assert_eq!(rows.len(), 2, "a second run kept: {rows:?}");
        // A recipe a test built itself.
        let store = shared.join("acceptance-recipes/ab");
        std::fs::create_dir_all(&store).expect("made");
        std::fs::write(store.join("cdef"), "built").expect("written");
        let built = atomos_error::said(&held(&shared, &output).expect_err("an entry more"));
        assert!(
            built.ends_with("\n  abcdef: built by a test, 5 bytes"),
            "{built}"
        );
        assert_eq!(task(&["held", &named]), ExitCode::FAILURE);
    }

    /// Requirement: the blob store's files the warming left -- those a
    /// recipe kept by their hashes, the firmware releases' -- are written
    /// down and held to their sizes at the stage's end; a test's own
    /// download beside them is none of the job's (the coordinator's ruling
    /// of 2026-12-27, point 6). Technique: equivalence partitioning -- a
    /// file more, one changed, one gone. Oracle: the list written down.
    #[test]
    fn the_blobs_the_warming_left_are_written_down_and_held() {
        let at = scratch();
        let (examples, output) = examples_in(at.path());
        let shared = at.path().join("tmp");
        let history = at.path().join("times/recipes.tsv");
        let blobs = shared.join("acceptance-downloads/blobs");
        std::fs::create_dir_all(blobs.join("ab")).expect("made");
        std::fs::write(blobs.join("ab/cdef"), "kept").expect("written");
        warmed(("true", &examples), (&shared, &history), &output).expect("warmed");
        assert_eq!(
            std::fs::read_to_string(shared.join("acceptance-blobs.held")).expect("written"),
            "abcdef\t4\n"
        );
        // A test's own download: none of the job's.
        std::fs::create_dir_all(blobs.join("12")).expect("made");
        std::fs::write(blobs.join("12/3456"), "downloaded").expect("written");
        held(&shared, &output).expect("every blob the job left is there");
        std::fs::remove_file(blobs.join("ab/cdef")).expect("removed");
        let gone = atomos_error::said(&held(&shared, &output).expect_err("a blob gone"));
        assert!(
            gone.ends_with("\n  blob abcdef: kept by the recipes job, gone while the tests ran"),
            "{gone}"
        );
        let before = BTreeMap::from([("abcdef".to_owned(), 4)]);
        assert_eq!(
            lost(&before, &BTreeMap::from([("abcdef".to_owned(), 5)])),
            ["  blob abcdef: 4 bytes, now 5: changed while the tests ran"]
        );
        assert_eq!(lost(&before, &before), Vec::<String>::new());
        // A list not written down is named.
        std::fs::remove_file(shared.join("acceptance-blobs.held")).expect("removed");
        let unread = atomos_error::said(&held(&shared, &output).expect_err("not read"));
        assert!(
            unread.contains("acceptance-blobs.held could not be read"),
            "{unread}"
        );
    }

    #[test]
    fn a_store_named_relatively_is_linked_to_where_it_is() {
        let at = scratch();
        let (examples, output) = examples_in(at.path());
        let here = std::env::current_dir().expect("here");
        let relative = here
            .components()
            .skip(1)
            .fold(std::path::PathBuf::new(), |path, _| path.join(".."))
            .join(at.path().strip_prefix("/").expect("absolute"))
            .join("tmp");
        let history = at.path().join("times/recipes.tsv");
        warmed(("true", &examples), (&relative, &history), &output).expect("warmed");
        let link = at.path().join("tmp/acceptance-warming/lobby/recipes");
        let link = std::fs::read_link(link).expect("a link");
        assert!(link.is_absolute(), "{}", link.display());
        assert_eq!(
            link.canonicalize().expect("it leads somewhere"),
            at.path()
                .join("tmp/acceptance-recipes")
                .canonicalize()
                .expect("there")
        );
    }

    #[test]
    fn what_was_not_built_laid_written_or_kept_fails_the_job_named() {
        let at = scratch();
        let (examples, output) = examples_in(at.path());
        let shared = at.path().join("tmp");
        let history = at.path().join("times/recipes.tsv");
        let run = |atomos: &str, shared: &Path, history: &Path| {
            warmed((atomos, &examples), (shared, history), &output)
        };
        // `false`: no project's recipes were built; the first is named.
        let failed = atomos_error::said(&run("false", &shared, &history).expect_err("failed"));
        assert!(
            failed.starts_with(&format!(
                "the recipes of {} could not be built: ",
                examples.join("lobby").display()
            )) && failed.ends_with(" ended with 1"),
            "{failed}"
        );
        let absent =
            atomos_error::said(&run("/nonexistent/atomos", &shared, &history).expect_err("absent"));
        assert!(absent.contains("could not be started"), "{absent}");
        let a_file = at.path().join("a-file");
        std::fs::write(&a_file, "").expect("written");
        let unlaid = atomos_error::said(&run("true", &a_file, &history).expect_err("no cache"));
        assert!(
            unlaid.contains("acceptance-warming could not be made"),
            "{unlaid}"
        );
        let unkept = atomos_error::said(&run("true", &shared, at.path()).expect_err("no history"));
        assert!(unkept.contains("could not be"), "{unkept}");
        // Written down by the run before, whose history could not be kept.
        std::fs::remove_file(shared.join("acceptance-recipes.held")).expect("removed");
        std::fs::create_dir(shared.join("acceptance-recipes.held")).expect("made");
        let unwritten =
            atomos_error::said(&run("true", &shared, &history).expect_err("not written down"));
        assert!(
            unwritten.contains("acceptance-recipes.held could not be made"),
            "{unwritten}"
        );
        let unread = atomos_error::said(&held(&shared, &output).expect_err("not read"));
        assert!(
            unread.contains("acceptance-recipes.held could not be read"),
            "{unread}"
        );
        assert_eq!(
            task(&["warm"]),
            ExitCode::from(crate::task::USAGE),
            "the tree refuses a command line short of its operands"
        );
        let (said, done) = panicked(Box::new("a panic"));
        assert_eq!(said, "");
        assert_eq!(
            done.map_err(|error| atomos_error::said(&error)),
            Err("a project's build ended in a panic".to_owned())
        );
    }

    /// A lock list held for the example `name` beside `examples`, with
    /// `text`: its path.
    fn held_for(examples: &Path, name: &str, text: &str) -> std::path::PathBuf {
        let folder = examples
            .parent()
            .expect("the examples' parent")
            .join(HELD_STATES)
            .join(name);
        std::fs::create_dir_all(&folder).expect("made");
        std::fs::write(folder.join(LOCK), text).expect("written");
        folder.join(LOCK)
    }

    #[test]
    fn a_held_lock_list_is_found_by_the_example_its_folder_names() {
        let at = scratch();
        let (examples, _) = examples_in(at.path());
        let projects = projects(&examples).expect("listed");
        // No folder of held lists: none.
        assert_eq!(held_states(&examples, &projects).expect("none"), []);
        let lock = held_for(&examples, "office", "held\n");
        // A folder with no lock list in it holds none.
        let empty = lock
            .parent()
            .and_then(Path::parent)
            .expect("the folder")
            .join("lobby");
        std::fs::create_dir_all(&empty).expect("made");
        assert_eq!(
            held_states(&examples, &projects).expect("found"),
            [(examples.join("office"), lock)]
        );
        // A folder that cannot be read -- a file where it goes -- is named,
        // never taken for none.
        let unreadable = scratch();
        let (elsewhere, _) = examples_in(unreadable.path());
        let place = unreadable.path().join(HELD_STATES);
        std::fs::create_dir_all(place.parent().expect("its parent")).expect("made");
        std::fs::write(&place, "").expect("written");
        let unread = atomos_error::said(
            &held_states(&elsewhere, &projects).expect_err("a file where the folder goes"),
        );
        assert!(unread.contains("held-state could not be read"), "{unread}");
        // One whose folder names no example fails, named.
        let stray = held_for(&examples, "offices", "held\n");
        let unexampled = held_states(&examples, &projects).expect_err("no example");
        let folder = stray.parent().expect("its folder").to_owned();
        assert!(
            matches!(&unexampled, Error::Unexampled { path } if *path == folder),
            "{unexampled:?}"
        );
        assert!(
            atomos_error::said(&unexampled).ends_with(
                "offices names no example project: a held lock list's folder is named for the \
                 example it is held for"
            ),
            "{unexampled:?}"
        );
    }

    #[test]
    fn an_example_with_a_held_lock_list_is_built_once_more_on_it_in_a_copy_laid_anew() {
        let at = scratch();
        let (examples, output) = examples_in(at.path());
        std::fs::create_dir_all(examples.join("office/intranet")).expect("made");
        std::fs::write(examples.join("office/intranet/page.html"), "page").expect("written");
        held_for(&examples, "office", "held\n");
        let shared = at.path().join("tmp");
        let history = at.path().join("times/recipes.tsv");
        let copy = shared.join("acceptance-held/office-held");
        for _ in 0..2 {
            warmed(("true", &examples), (&shared, &history), &output).expect("warmed");
            // What a build left in the copy before is gone.
            assert!(!copy.join("left.txt").exists());
            assert_eq!(
                std::fs::read_to_string(copy.join(LOCK)).expect("its lock list"),
                "held\n"
            );
            assert_eq!(
                std::fs::read_to_string(copy.join("intranet/page.html")).expect("its folders"),
                "page"
            );
            assert!(copy.join("atomos.project.yaml").is_file());
            // Its own cache, beside the example's.
            assert!(
                shared
                    .join("acceptance-warming/office-held/recipes")
                    .is_symlink()
            );
            std::fs::write(copy.join("left.txt"), "").expect("written");
        }
        // A copy that cannot be laid -- a file where its folder goes -- is
        // named.
        std::fs::remove_dir_all(&copy).expect("removed");
        std::fs::write(&copy, "").expect("written");
        let unlaid = atomos_error::said(
            &warmed(("true", &examples), (&shared, &history), &output).expect_err("not laid"),
        );
        assert!(
            unlaid.contains("acceptance-held/office-held could not be made or written")
                && unlaid.ends_with("Not a directory (os error 20)"),
            "{unlaid}"
        );
    }

    #[test]
    fn a_store_whose_entries_cannot_be_read_is_named() {
        // Technique: error guessing -- a key's directory this account may
        // not read. Oracle: `entries`' documentation, the store named.
        use std::os::unix::fs::PermissionsExt as _;
        let shared = scratch();
        let store = shared.path().join("acceptance-recipes");
        let head = store.join("ab");
        std::fs::create_dir_all(&head).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&head, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let unread = entries(&store).map_err(|error| atomos_error::said(&error));
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the directory it made again"
        )]
        std::fs::set_permissions(&head, std::fs::Permissions::from_mode(0o700)).expect("opened");
        assert_eq!(
            unread,
            Err(format!(
                "{} could not be read: Permission denied (os error 13)",
                store.display()
            ))
        );
    }

    #[test]
    fn what_could_not_be_read_or_made_is_named_with_why() {
        let error = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            atomos_error::said(&unread(Path::new("/store"), error())),
            "/store could not be read: permission denied"
        );
        assert_eq!(
            atomos_error::said(&unmade(Path::new("/store"), error())),
            "/store could not be made or written: permission denied"
        );
    }
}
